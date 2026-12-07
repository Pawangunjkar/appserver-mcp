"""
CATEGORY 5: JVM Diagnostics (11 tools).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Optional

import anyio
from mcp.types import ToolAnnotations

from appserver_mcp.discovery import Target, format_bytes
from appserver_mcp.families import get_adapter
from appserver_mcp.safety import (
    _NAME_RE,
    _USER_RE,
    _clamp,
    _guarded,
    _p,
    _q,
    _valid,
    check_protected,
    check_read_only,
    redact_pairs,
    redact_text,
)
from appserver_mcp.ssh_manager import CommandResult
from appserver_mcp.threaddump import (
    analyze_hotspot_dump,
    analyze_openj9_javacore,
    compute_hot_threads,
    parse_openj9_meminfo,
    parse_proc_task_stats,
)

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext


def _find_jdk_tool_expr(target: Target, tool_name: str) -> str:
    """Return a shell snippet that resolves `tool_name` inside `target.java_home` (or ../bin for JREs)."""
    jhome = (target.java_home or "").rstrip("/")
    if not jhome:
        return ""
    qh = _p(jhome)
    return (
        f"if [ -x {qh}/bin/{tool_name} ]; then echo {qh}/bin/{tool_name}; "
        f"elif [ -x {qh}/../bin/{tool_name} ]; then echo {qh}/../bin/{tool_name}; fi"
    )


def _run_jcmd(
    ctx: "AppContext",
    target: Target,
    jcmd_args: str,
    session_name: str,
    timeout: int = 30,
    max_output: int = 8 * 1024 * 1024,
) -> tuple[CommandResult, Optional[str]]:
    """
    Run `jcmd <pid> <jcmd_args>` inside target's java_home as target.owner.

    Handles `PrivateTmp=yes` using `nsenter -t <pid> -m --` when SSH user is root.
    Returns (CommandResult, fallback_reason_if_blocked).
    """
    if not target.is_running:
        return CommandResult(error=f"❌ Target '{target.alias}' is not running (PID 0)."), "not_running"

    if any(tok == "-XX:+DisableAttachMechanism" for tok in target.argv):
        return (
            CommandResult(error="❌ -XX:+DisableAttachMechanism is enabled on this JVM; attach tools (jcmd/jstat) are disabled."),
            "disable_attach",
        )

    ssh_user = ctx.remote.get_ssh_user(session_name)
    if target.private_tmp and ssh_user != "root":
        return (
            CommandResult(
                error=(
                    f"❌ Unit '{target.systemd_unit}' has PrivateTmp=yes and SSH user '{ssh_user}' is not root; "
                    "HotSpot attach sockets in the private /tmp cannot be reached without root+nsenter."
                )
            ),
            "private_tmp",
        )

    if not target.java_home:
        return CommandResult(error=f"❌ Unknown java_home for '{target.alias}'; cannot locate matching jcmd."), "no_java_home"

    jh = _p(target.java_home.rstrip("/"))
    jcmd_exec = (
        f"jc=''; "
        f"if [ -x {jh}/bin/jcmd ]; then jc={jh}/bin/jcmd; "
        f"elif [ -x {jh}/../bin/jcmd ]; then jc={jh}/../bin/jcmd; fi; "
        f"[ -n \"$jc\" ] || {{ echo 'JCMD_MISSING' >&2; exit 127; }}; "
        f"\"$jc\" {int(target.pid)} {jcmd_args}"
    )

    if target.private_tmp and ssh_user == "root":
        owner = _valid(target.owner, _USER_RE, "owner")
        inner = _q(jcmd_exec)
        cmd = (
            f"if command -v runuser >/dev/null 2>&1; then "
            f"nsenter -t {int(target.pid)} -m -- runuser -u {_q(owner)} -- sh -c {inner}; "
            f"else nsenter -t {int(target.pid)} -m -- su -s /bin/sh -c {inner} {_q(owner)}; fi"
        )
        res = ctx.remote.run(cmd, session_name=session_name, timeout=timeout, max_output=max_output)
        return res, None

    res = ctx.remote.run_as(
        target.owner,
        jcmd_exec,
        session_name=session_name,
        timeout=timeout,
        max_output=max_output,
    )
    return res, None


def _extract_hotspot_dump_slice(text: str) -> str:
    idx = text.find("Full thread dump")
    if idx == -1:
        return text
    sub = text[idx:]
    end_m = re.search(r"\n(?:JNI global ref|Heap\b|Metaspace\b).*?(?:\n\n|\Z)", sub, re.DOTALL)
    if end_m:
        return sub[: end_m.end()]
    return sub


def _capture_thread_dump_signal(
    ctx: "AppContext",
    target: Target,
    session_name: str,
) -> tuple[str, str, Optional[str]]:
    """
    Capture a thread dump via `kill -3 <pid>` (HotSpot stdout or OpenJ9 javacore).

    Returns (raw_dump, note, error).
    """
    adapter = get_adapter(target.family)
    logs = adapter.log_files(ctx, target, session_name)
    stdout_log = logs.get("stdout") or logs.get("main") or ""

    if target.jvm_vendor == "openj9":
        marker_ts = int(time.time())
        sig_res = ctx.remote.run_as(target.owner, f"kill -3 {int(target.pid)}", session_name=session_name, timeout=15)
        if not sig_res.ok:
            return "", "", f"❌ Failed to send SIGQUIT (kill -3) to PID {target.pid}: {sig_res.format()}"
        # Find newest javacore.*.txt in cwd or profile root
        search_dirs = [d for d in (target.base, target.home, "/tmp") if d]
        for tok in target.argv:
            if tok.startswith("-Xdump:java:file="):
                p = tok.split("=", 1)[1]
                if "/" in p:
                    search_dirs.insert(0, p.rsplit("/", 1)[0])
        dirs_quoted = " ".join(_p(d) for d in dict.fromkeys(search_dirs))
        find_cmd = (
            f"sleep 2; "
            f"jc=$(ls -t $(for d in {dirs_quoted}; do echo \"$d\"/javacore.*.txt \"$d\"/*/javacore.*.txt; done) 2>/dev/null | head -n 1); "
            f"[ -n \"$jc\" ] || {{ echo 'NO_JAVACORE'; exit 1; }}; "
            f"echo \"@@JAVACORE=$jc\"; cat \"$jc\""
        )
        jres = ctx.remote.run_as(target.owner, find_cmd, session_name=session_name, timeout=30, max_output=16 * 1024 * 1024)
        if not jres.ok or "NO_JAVACORE" in jres.stdout:
            return "", "", f"❌ Sent kill -3 to OpenJ9 PID {target.pid} (marker {marker_ts}), but could not locate javacore.*.txt."
        first_nl = jres.stdout.find("\n")
        jc_path = jres.stdout[:first_nl].removeprefix("@@JAVACORE=").strip() if first_nl > 0 else "javacore"
        body = jres.stdout[first_nl + 1:] if first_nl > 0 else jres.stdout
        return body, f"OpenJ9 javacore captured from {jc_path} via kill -3.", None

    if not stdout_log:
        return "", "", f"❌ Cannot use kill -3 fallback: no stdout log path known for {target.alias}."

    if stdout_log.startswith("journal:"):
        unit = stdout_log.split(":", 1)[1]
        cur_res = ctx.remote.run(
            f"journalctl -u {_p(unit)} -n 1 --show-cursor --no-pager 2>/dev/null | awk '/-- cursor:/ {{print $NF}}'",
            session_name=session_name,
            timeout=10,
        )
        cursor = cur_res.stdout.strip()
        sig_res = ctx.remote.run_as(target.owner, f"kill -3 {int(target.pid)}", session_name=session_name, timeout=15)
        if not sig_res.ok:
            return "", "", f"❌ kill -3 failed: {sig_res.format()}"
        after_flag = f"--after-cursor={_q(cursor)}" if cursor else '-n 400'
        read_res = ctx.remote.run(
            f"sleep 3; journalctl -u {_p(unit)} {after_flag} --no-pager",
            session_name=session_name,
            timeout=20,
            max_output=16 * 1024 * 1024,
        )
        if not read_res.ok or not read_res.stdout.strip():
            return "", "", f"❌ Sent kill -3 to PID {target.pid}, but no dump appeared in {stdout_log}."
        return (
            _extract_hotspot_dump_slice(read_res.stdout),
            f"Captured via kill -3 from {stdout_log} (the thread dump was also written to {stdout_log}).",
            None,
        )

    size_before = ctx.remote.file_size(stdout_log, owner=target.owner, session_name=session_name) or 0
    sig_res = ctx.remote.run_as(target.owner, f"kill -3 {int(target.pid)}", session_name=session_name, timeout=15)
    if not sig_res.ok:
        return "", "", f"❌ kill -3 failed: {sig_res.format()}"

    offset = size_before + 1
    read_cmd = f"sleep 3; tail -c +{offset} {_p(stdout_log)}"
    read_res = ctx.remote.run_as(
        target.owner,
        read_cmd,
        session_name=session_name,
        timeout=20,
        max_output=16 * 1024 * 1024,
    )
    if not read_res.ok or "Full thread dump" not in read_res.stdout:
        return "", "", f"❌ Sent kill -3 to PID {target.pid}, but no thread dump appeared in {stdout_log}."
    return (
        _extract_hotspot_dump_slice(read_res.stdout),
        f"Captured via kill -3 from {stdout_log} (note: the dump was also written into {stdout_log}).",
        None,
    )


def _capture_thread_dump(
    ctx: "AppContext",
    target: Target,
    session_name: str,
    method: str = "auto",
) -> tuple[str, str, Optional[str]]:
    """Capture raw thread dump via jcmd or kill -3 fallback."""
    chosen = (method or "auto").strip().lower()
    if chosen not in ("auto", "jcmd", "signal"):
        return "", "", f"❌ Invalid method {method!r}. Use 'auto', 'jcmd', or 'signal'."

    if chosen in ("auto", "jcmd"):
        if target.jvm_vendor == "openj9":
            res, reason = _run_jcmd(ctx, target, "Dump.java", session_name, timeout=30, max_output=16 * 1024 * 1024)
            if res.ok and ("3XMTHREADINFO" in res.stdout or "javacore" in res.stdout.lower()):
                if "3XMTHREADINFO" in res.stdout:
                    return res.stdout, "Captured via OpenJ9 jcmd Dump.java.", None
                m = re.search(r"(/[^\s]+javacore[^\s]*\.txt)", res.stdout)
                if m:
                    cat = ctx.remote.read_file(m.group(1), owner=target.owner, session_name=session_name, max_output=16 * 1024 * 1024)
                    if cat.ok:
                        return cat.stdout, f"Captured via OpenJ9 jcmd Dump.java ({m.group(1)}).", None
            if chosen == "jcmd":
                return "", "", f"❌ OpenJ9 jcmd Dump.java failed: {res.format()}"
        else:
            res, reason = _run_jcmd(ctx, target, "Thread.print -l", session_name, timeout=30, max_output=16 * 1024 * 1024)
            if res.ok and res.stdout.strip():
                return res.stdout, "Captured via jcmd Thread.print -l.", None
            if chosen == "jcmd":
                return "", "", f"❌ jcmd Thread.print -l failed: {res.format()}"

    return _capture_thread_dump_signal(ctx, target, session_name)


def register_jvm_tools(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register Category 5 JVM diagnostic tools on `mcp`."""

    _last_jfr_path: dict[str, str] = {}

    # ============================================================
    # CATEGORY 5: JVM Diagnostics (11 tools)
    # ============================================================

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_thread_dump(
        target: str = "",
        method: str = "auto",
        top_stacks: int = 10,
        include_raw: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Capture and analyze a live JVM thread dump (HotSpot or OpenJ9 javacore).

        Detects deadlocks, lock contention, thread-pool saturation, identical stack
        groups, and WebLogic [STUCK] threads. Saves the raw dump locally and returns
        its path; falls back to `kill -3` when jcmd attach is unavailable.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            method: 'auto' (jcmd then signal fallback), 'jcmd', or 'signal'
            top_stacks: Number of identical-stack groups to display (default: 10)
            include_raw: Also include the first 40 KB of the raw dump (default: False)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        top_n = _clamp(top_stacks, 1, 50)

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."

            raw, note, cerr = _capture_thread_dump(ctx, tgt, clean_session, method=method)
            if cerr:
                return cerr

            redacted_raw = redact_text(raw)
            host, _ = ctx.session_meta(clean_session)
            safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", host or clean_session)
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            dumps_dir = ctx.settings.cache_dir / "dumps"
            dumps_dir.mkdir(parents=True, exist_ok=True)
            dump_file = dumps_dir / f"{safe_host}-{tgt.pid}-{ts}-threads.txt"
            dump_file.write_text(redacted_raw, encoding="utf-8")

            if tgt.jvm_vendor == "openj9" or "3XMTHREADINFO" in redacted_raw:
                analysis = analyze_openj9_javacore(redacted_raw, top_stacks=top_n)
            else:
                analysis = analyze_hotspot_dump(redacted_raw, top_stacks=top_n)

            parts = [
                analysis.format(top_stacks=top_n),
                f"\n📁 Raw dump saved locally: {dump_file}",
                f"ℹ️ {note}",
            ]
            if include_raw:
                raw_bytes = redacted_raw.encode("utf-8")[: 40 * 1024].decode("utf-8", errors="replace")
                parts.append(f"\n[Raw Thread Dump (first 40 KB)]\n{raw_bytes}")
            return "\n".join(parts)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_hot_threads(
        target: str = "",
        sample_seconds: int = 2,
        top: int = 10,
        session_name: str = "default",
    ) -> str:
        """
        Identify the highest-CPU threads by sampling `/proc/<pid>/task/*/stat` and joining with a thread dump.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            sample_seconds: Sampling interval in seconds (1-30, default: 2)
            top: Number of top threads to show (1-50, default: 10)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        secs = _clamp(sample_seconds, 1, 30)
        top_n = _clamp(top, 1, 50)

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if not tgt.is_running:
                return f"❌ Target '{tgt.alias}' is not running."

            pid = int(tgt.pid)
            script = (
                "echo CLKTICK=$(getconf CLK_TCK 2>/dev/null || echo 100); "
                "echo '@@SAMPLE1'; "
                f"cat /proc/{pid}/task/*/stat 2>/dev/null; "
                f"sleep {secs}; "
                "echo '@@SAMPLE2'; "
                f"cat /proc/{pid}/task/*/stat 2>/dev/null"
            )
            sres = ctx.remote.run_as(tgt.owner, script, session_name=clean_session, timeout=secs + 20)
            if not sres.ok or "@@SAMPLE2" not in sres.stdout:
                return f"❌ Failed to sample /proc/{pid}/task/*/stat: {sres.format()}"

            m_clk = re.search(r"CLKTICK=(\d+)", sres.stdout)
            clk_tck = int(m_clk.group(1)) if m_clk else 100
            _, _, after1 = sres.stdout.partition("@@SAMPLE1\n")
            s1_txt, _, s2_txt = after1.partition("@@SAMPLE2\n")
            sample1 = parse_proc_task_stats(s1_txt)
            sample2 = parse_proc_task_stats(s2_txt)

            raw, note, cerr = _capture_thread_dump(ctx, tgt, clean_session, method="auto")
            threads = []
            if not cerr and raw:
                if tgt.jvm_vendor == "openj9" or "3XMTHREADINFO" in raw:
                    threads = analyze_openj9_javacore(raw).threads
                else:
                    threads = analyze_hotspot_dump(raw).threads

            hot, gc_cpu = compute_hot_threads(sample1, sample2, clk_tck, secs, threads, top=top_n)
            lines = [f"🔥 Hot Threads for {tgt.alias} (PID {tgt.pid}, {secs}s sample):"]
            for idx, r in enumerate(hot, start=1):
                lines.append(
                    f"  [{idx}] {float(r['cpu_pct']):5.1f}% CPU | tid={r['tid']} ({r['nid_hex']}) | "
                    f"{redact_text(str(r['name']))} [{r['state']}]"
                )
                for fr in r["frames"]:
                    lines.append(f"       at {redact_text(str(fr))}")

            if gc_cpu >= 40.0 or (hot and re.search(r"^(GC |G1 |VM Thread|ParGC)", str(hot[0]["name"]), re.I)):
                lines.append(
                    f"\n⚠️ GC threads consumed {gc_cpu:.1f}% CPU — the JVM is busy with garbage collection; next: jvm_gc_stats."
                )
            elif cerr:
                lines.append(f"\n⚠️ Thread dump join unavailable ({cerr}); showing OS task names.")
            else:
                lines.append(f"\nℹ️ {note}")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_heap_summary(target: str = "", session_name: str = "default") -> str:
        """
        Inspect JVM heap usage, GC collector in use, RSS, and container limit with a plain-English verdict.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."

            if tgt.jvm_vendor == "openj9":
                raw, note, cerr = _capture_thread_dump(ctx, tgt, clean_session, method="auto")
                if cerr:
                    return cerr
                mem = parse_openj9_meminfo(raw)
                used = int(mem["used_bytes"]) if mem.get("used_bytes", "").isdigit() else None
                total = int(mem["total_bytes"]) if mem.get("total_bytes", "").isdigit() else None
                pct_str = f" ({(used / total) * 100:.1f}%)" if used and total else ""
                return (
                    f"🧠 Heap Summary (OpenJ9) for {tgt.alias} (PID {tgt.pid}):\n"
                    f"  • Heap used: {format_bytes(used) or '?'} / {format_bytes(total) or '?'}{pct_str}\n"
                    f"  • RSS: {tgt.rss or '-'} | Container limit: {tgt.container_limit or 'unlimited'}\n"
                    f"  ℹ️ {note}"
                )

            hres, _ = _run_jcmd(ctx, tgt, "GC.heap_info", clean_session, timeout=20)
            if not hres.ok:
                return f"❌ Failed to query GC.heap_info: {hres.format()}"
            fres, _ = _run_jcmd(ctx, tgt, "VM.flags", clean_session, timeout=15)
            flags_out = fres.stdout if fres.ok else ""

            gc_flag = ""
            m_gc = re.search(r"-XX:\+(Use\w+GC|UseShenandoahGC)", flags_out)
            if m_gc:
                gc_flag = m_gc.group(1)
            m_max = re.search(r"-XX:MaxHeapSize=(\d+)", flags_out)
            max_heap = int(m_max.group(1)) if m_max else tgt.xmx_bytes

            heap_txt = hres.stdout.strip()
            verdict = "Heap usage appears within normal bounds."
            # Check old gen / tenured / total used vs committed/max
            m_old = re.search(r"(?:ParOldGen|Tenured|PSOldGen|old).*?total\s+(\d+)K,\s+used\s+(\d+)K", heap_txt, re.I)
            if m_old:
                tot_k, used_k = int(m_old.group(1)), int(m_old.group(2))
                if tot_k > 0:
                    pct = (used_k / tot_k) * 100.0
                    if pct >= 85.0:
                        verdict = f"Old gen {pct:.0f}% used — likely leak or undersized heap; next: jvm_class_histogram."
            else:
                m_g1 = re.search(r"committed\s+(\d+)K,\s+used\s+(\d+)K", heap_txt)
                if m_g1 and max_heap:
                    used_b = int(m_g1.group(2)) * 1024
                    pct = (used_b / max_heap) * 100.0
                    if pct >= 85.0:
                        verdict = f"Heap {pct:.0f}% of MaxHeapSize used — check GC stats or run jvm_class_histogram."

            return (
                f"🧠 Heap Summary for {tgt.alias} (PID {tgt.pid}):\n"
                f"  • Collector: {gc_flag or 'default'} | MaxHeapSize: {format_bytes(max_heap) or tgt.xmx or '?'}\n"
                f"  • RSS: {tgt.rss or '-'} | Container limit: {tgt.container_limit or 'unlimited'}\n\n"
                f"{heap_txt}\n\n"
                f"💡 Verdict: {verdict}"
            )

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_gc_stats(
        target: str = "",
        samples: int = 5,
        interval_seconds: int = 1,
        session_name: str = "default",
    ) -> str:
        """
        Sample live GC utilization (`jstat -gcutil` or repeated `GC.heap_info`) and summarize recent GC log pauses.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            samples: Number of samples (1-20, default: 5)
            interval_seconds: Interval between samples in seconds (1-10, default: 1)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        n_samples = _clamp(samples, 1, 20)
        interval = _clamp(interval_seconds, 1, 10)

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if not tgt.is_running:
                return f"❌ Target '{tgt.alias}' is not running."

            lines = [f"♻️ GC Stats for {tgt.alias} (PID {tgt.pid}, {n_samples}x @ {interval}s):"]
            if tgt.jvm_vendor == "openj9":
                lines.append("  ℹ️ jstat is HotSpot-only; check verbose GC logs (-Xverbosegclog) for OpenJ9.")
            elif tgt.java_home:
                jh = _p(tgt.java_home.rstrip("/"))
                ms = interval * 1000
                cmd = (
                    f"js=''; "
                    f"if [ -x {jh}/bin/jstat ]; then js={jh}/bin/jstat; "
                    f"elif [ -x {jh}/../bin/jstat ]; then js={jh}/../bin/jstat; fi; "
                    f"if [ -n \"$js\" ]; then \"$js\" -gcutil {int(tgt.pid)} {ms} {n_samples}; "
                    f"else echo 'NO_JSTAT'; fi"
                )
                sres = ctx.remote.run_as(tgt.owner, cmd, session_name=clean_session, timeout=n_samples * interval + 20)
                if sres.ok and "NO_JSTAT" not in sres.stdout:
                    lines.append("\n[jstat -gcutil]")
                    lines.append(sres.stdout.strip())
                else:
                    # Fall back to repeated GC.heap_info
                    lines.append("\n[GC.heap_info samples (jstat unavailable)]")
                    for idx in range(n_samples):
                        hres, _ = _run_jcmd(ctx, tgt, "GC.heap_info", clean_session, timeout=15)
                        lines.append(f"Sample {idx + 1}: {hres.stdout.strip() if hres.ok else hres.format()}")
                        if idx + 1 < n_samples:
                            time.sleep(interval)

            # Check configured GC log
            gc_log = ""
            for tok in tgt.argv:
                if tok.startswith("-Xloggc:"):
                    gc_log = tok.split(":", 1)[1].strip()
                elif tok.startswith("-Xlog:") and "file=" in tok:
                    m = re.search(r"file=([^,:]+)", tok)
                    if m:
                        gc_log = m.group(1).strip().strip("'\"")
            if gc_log:
                tail = ctx.remote.tail_bytes(gc_log, 256 * 1024, owner=tgt.owner, session_name=clean_session, timeout=15)
                if tail.ok and tail.stdout:
                    pauses: list[float] = []
                    for m in re.finditer(r"(\d+(?:[.,]\d+)?)\s*ms\b|real=(\d+(?:[.,]\d+)?)\s*secs", tail.stdout):
                        ms_val = float(m.group(1).replace(",", ".")) if m.group(1) else float(m.group(2).replace(",", ".")) * 1000.0
                        pauses.append(ms_val)
                    if pauses:
                        last20 = pauses[-20:]
                        lines.append(
                            f"\n[GC Log Pauses ({gc_log})]\n"
                            f"  • Last {len(last20)} pause(s) (ms): {', '.join(f'{p:.1f}' for p in last20)}\n"
                            f"  • Max pause in window: {max(last20):.1f} ms"
                        )
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_class_histogram(
        target: str = "",
        top: int = 30,
        full_gc: bool = False,
        allow_protected: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Inspect top classes on the heap (`GC.class_histogram -all` by default, no full GC).

        Setting `full_gc=True` triggers a stop-the-world full GC before counting live
        objects and requires `allow_protected=true` on protected sessions.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            top: Number of top classes to show (1-200, default: 30)
            full_gc: Trigger a full GC to inspect live objects only (default: False)
            allow_protected: Required on protected sessions when full_gc=True
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        top_n = _clamp(top, 1, 200)
        if full_gc:
            perr = check_protected(
                ctx.settings,
                clean_session,
                "jvm_class_histogram(full_gc=True)",
                allow_protected=allow_protected,
            )
            if perr:
                return perr

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if tgt.jvm_vendor == "openj9":
                return (
                    "ℹ️ Class histogram via jcmd is not available on OpenJ9/IBM J9. "
                    "Use a heap dump (`jcmd <pid> Dump.heap <path>`) and analyze with Eclipse MAT or IBM Health Center."
                )
            subcmd = "GC.class_histogram" if full_gc else "GC.class_histogram -all"
            res, _ = _run_jcmd(ctx, tgt, subcmd, clean_session, timeout=60, max_output=8 * 1024 * 1024)
            if not res.ok:
                return f"❌ Failed to capture class histogram: {res.format()}"

            rows = res.stdout.splitlines()
            kept: list[str] = []
            data_count = 0
            for r in rows:
                if re.match(r"^\s*\d+:", r):
                    if data_count < top_n:
                        kept.append(r)
                    data_count += 1
                elif r.strip().startswith(("num ", "---", "Total ")):
                    kept.append(r)
            return f"📊 Class Histogram for {tgt.alias} (top {top_n}, full_gc={full_gc}):\n\n" + "\n".join(kept)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_system_properties(
        target: str = "",
        filter: str = "",
        session_name: str = "default",
    ) -> str:
        """
        Read live JVM system properties (`jcmd <pid> VM.system_properties`), with secrets redacted.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            filter: Optional case-insensitive substring filter
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            res, _ = _run_jcmd(ctx, tgt, "VM.system_properties", clean_session, timeout=20, max_output=2 * 1024 * 1024)
            if not res.ok:
                return f"❌ Failed to read VM.system_properties: {res.format()}"

            needle = filter.strip().lower()
            out_lines: list[str] = []
            for line in res.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    red_line = f"{k}={redact_pairs(k.strip(), v)}"
                else:
                    red_line = redact_text(line)
                if not needle or needle in red_line.lower():
                    out_lines.append(red_line)
            return f"🔧 System Properties for {tgt.alias}:\n\n" + ("\n".join(out_lines) or "(no matching properties)")

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_flags(target: str = "", session_name: str = "default") -> str:
        """
        Show non-default JVM flags (`jcmd <pid> VM.flags -all`) set via command line, ergonomics, or management.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            res, _ = _run_jcmd(ctx, tgt, "VM.flags -all", clean_session, timeout=20, max_output=2 * 1024 * 1024)
            if not res.ok:
                return f"❌ Failed to read VM.flags: {res.format()}"

            interesting = [
                redact_text(line.strip())
                for line in res.stdout.splitlines()
                if any(tag in line for tag in ("{command line}", "{ergonomic}", "{management}", "{attach}"))
            ]
            if not interesting:
                interesting = [redact_text(res.stdout.strip())]
            return f"🚩 Non-default JVM Flags for {tgt.alias}:\n\n" + "\n".join(interesting)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_native_memory(target: str = "", session_name: str = "default") -> str:
        """
        Show HotSpot Native Memory Tracking summary (`jcmd <pid> VM.native_memory summary`).

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if tgt.jvm_vendor == "openj9":
                return "ℹ️ Native Memory Tracking (NMT) is HotSpot-only and not available on OpenJ9/IBM J9."

            res, _ = _run_jcmd(ctx, tgt, "VM.native_memory summary", clean_session, timeout=20)
            combined = f"{res.stdout}\n{res.stderr}"
            if "not enabled" in combined.lower():
                return (
                    f"ℹ️ Native Memory Tracking is not enabled on {tgt.alias}.\n"
                    "To enable it, add `-XX:NativeMemoryTracking=summary` via appserver_set_jvm_option and restart."
                )
            if not res.ok:
                return f"❌ Failed to read VM.native_memory: {res.format()}"
            return f"🧬 Native Memory Summary for {tgt.alias}:\n\n{res.stdout.strip()}"

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_heap_dump(
        target: str = "",
        live_only: bool = True,
        plan_id: str = "",
        confirm: bool = False,
        allow_protected: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Capture a heap dump (.hprof) on the remote host using a two-step preview -> confirm plan.

        Requires APPSERVER_READ_ONLY=false and allow_protected=true on protected sessions.
        Never downloads the dump file (it contains all memory secrets and customer data).

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            live_only: If True (default), triggers a full GC and dumps live objects only; if False, passes -all
            plan_id: Plan ID from the preview call
            confirm: Must be True together with plan_id to execute
            allow_protected: Required on protected sessions
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        ro_err = check_read_only(ctx.settings, "jvm_heap_dump")
        if ro_err:
            return ro_err
        perr = check_protected(ctx.settings, clean_session, "jvm_heap_dump", allow_protected=allow_protected)
        if perr:
            return perr

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if not tgt.is_running:
                return f"❌ Target '{tgt.alias}' is not running."

            if plan_id:
                if not confirm:
                    return "❌ confirm=true is required to apply a plan."
                plan, verr = ctx.plans.validate(plan_id, "jvm_heap_dump", clean_session, tgt.alias)
                if verr or plan is None:
                    return verr or "❌ Invalid plan."
                dump_path = plan.payload["dump_path"]
                subcmd = plan.payload["subcmd"]
                res, _ = _run_jcmd(ctx, tgt, subcmd, clean_session, timeout=300)
                host, ssh_user = ctx.session_meta(clean_session)
                if not res.ok:
                    ctx.audit.record(
                        session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                        tool="jvm_heap_dump", plan_id=plan.plan_id, summary=subcmd,
                        result="failed", detail=res.format(),
                    )
                    return f"❌ Heap dump failed: {res.format()}"

                ctx.remote.run_as(tgt.owner, f"chmod 600 {_p(dump_path)}", session_name=clean_session, timeout=15)
                sz = ctx.remote.file_size(dump_path, owner=tgt.owner, session_name=clean_session)
                ctx.audit.record(
                    session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                    tool="jvm_heap_dump", plan_id=plan.plan_id, summary=f"{subcmd} ({format_bytes(sz)})",
                    files_changed=[dump_path], result="ok",
                )
                return (
                    f"✅ Heap dump written on remote host (chmod 600, never downloaded):\n"
                    f"  • Path: {dump_path}\n"
                    f"  • Size: {format_bytes(sz) or 'unknown'}\n"
                    f"  • Output: {res.stdout.strip()}"
                )

            # Preview mode: estimate heap used & check disk space
            used_bytes: Optional[int] = tgt.rss_bytes
            if tgt.jvm_vendor != "openj9":
                hres, _ = _run_jcmd(ctx, tgt, "GC.heap_info", clean_session, timeout=20)
                if not hres.ok:
                    return f"❌ Cannot preview heap dump (GC.heap_info failed): {hres.format()}"
                m_used = re.search(r"used\s+(\d+)K", hres.stdout)
                if m_used:
                    used_bytes = int(m_used.group(1)) * 1024
            used_bytes = used_bytes or (tgt.xmx_bytes or 256 * 1024 * 1024)

            dump_dir = (tgt.base or tgt.home or "/tmp").rstrip("/") or "/tmp"
            df_res = ctx.remote.run_as(tgt.owner, f"df -Pk {_p(dump_dir)} | tail -n 1", session_name=clean_session, timeout=15)
            avail_bytes: Optional[int] = None
            if df_res.ok and df_res.stdout.strip():
                cols = df_res.stdout.strip().split()
                if len(cols) >= 4 and cols[3].isdigit():
                    avail_bytes = int(cols[3]) * 1024

            required = int(used_bytes * 1.2)
            if avail_bytes is not None and avail_bytes < required:
                return (
                    f"❌ Insufficient free disk space in {dump_dir} for heap dump: "
                    f"free={format_bytes(avail_bytes)}, required>=1.2×used ({format_bytes(required)})."
                )

            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            if tgt.jvm_vendor == "openj9":
                dump_path = f"{dump_dir}/{tgt.alias}-{ts}.phd"
                subcmd = f"Dump.heap {_p(dump_path)}"
            else:
                dump_path = f"{dump_dir}/{tgt.alias}-{ts}.hprof"
                subcmd = f"GC.heap_dump {_p(dump_path)}" if live_only else f"GC.heap_dump -all {_p(dump_path)}"

            preview = "\n".join(
                [
                    f"📝 Heap Dump Plan for {tgt.alias} (PID {tgt.pid}):",
                    f"  • Estimated used heap: {format_bytes(used_bytes)}",
                    f"  • Target file: {dump_path} (chmod 600; never downloaded)",
                    f"  • Free space in {dump_dir}: {format_bytes(avail_bytes) if avail_bytes is not None else 'unknown'}",
                    f"  • Command: jcmd {tgt.pid} {subcmd}",
                    "  ⚠️ PAUSE WARNING: GC.heap_dump stops the JVM for seconds to minutes"
                    + (" and runs a full GC first (live_only=True)." if live_only else "."),
                    "  ⚠️ DATA WARNING: A heap dump contains every secret, token, and customer record in memory.",
                ]
            )
            plan = ctx.plans.create(
                tool="jvm_heap_dump",
                session_name=clean_session,
                target_alias=tgt.alias,
                summary=f"Heap dump to {dump_path}",
                preview_text=preview,
                payload={"dump_path": dump_path, "subcmd": subcmd},
            )
            return ctx.plans.format_preview(plan)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_jfr_start(
        target: str = "",
        duration_seconds: int = 120,
        settings: str = "profile",
        plan_id: str = "",
        confirm: bool = False,
        allow_protected: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Start a bounded Java Flight Recorder (JFR) recording using a two-step preview -> confirm plan.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            duration_seconds: Recording duration (1-1800s, default: 120)
            settings: JFR profile ('default' or 'profile', default: 'profile')
            plan_id: Plan ID from preview call
            confirm: Must be True together with plan_id to start recording
            allow_protected: Required on protected sessions
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        ro_err = check_read_only(ctx.settings, "jvm_jfr_start")
        if ro_err:
            return ro_err
        perr = check_protected(ctx.settings, clean_session, "jvm_jfr_start", allow_protected=allow_protected)
        if perr:
            return perr
        if settings not in ("default", "profile"):
            return "❌ settings must be 'default' or 'profile'."
        dur = _clamp(duration_seconds, 1, 1800)

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if tgt.jvm_vendor == "openj9":
                return "ℹ️ Java Flight Recorder (JFR) is not available on OpenJ9/IBM J9; use IBM Health Center."

            if plan_id:
                if not confirm:
                    return "❌ confirm=true is required to apply a plan."
                plan, verr = ctx.plans.validate(plan_id, "jvm_jfr_start", clean_session, tgt.alias)
                if verr or plan is None:
                    return verr or "❌ Invalid plan."
                jfr_path = plan.payload["jfr_path"]
                subcmd = plan.payload["subcmd"]
                res, _ = _run_jcmd(ctx, tgt, subcmd, clean_session, timeout=30)
                host, ssh_user = ctx.session_meta(clean_session)
                if not res.ok:
                    ctx.audit.record(
                        session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                        tool="jvm_jfr_start", plan_id=plan.plan_id, summary=subcmd,
                        result="failed", detail=res.format(),
                    )
                    return f"❌ JFR.start failed: {res.format()}"
                _last_jfr_path[f"{clean_session}:{tgt.alias}"] = jfr_path
                ctx.audit.record(
                    session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                    tool="jvm_jfr_start", plan_id=plan.plan_id, summary=subcmd,
                    files_changed=[jfr_path], result="ok",
                )
                return f"✅ JFR recording started on {tgt.alias}:\n  • File: {jfr_path}\n  • Output: {res.stdout.strip()}"

            jfr_dir = (tgt.base or tgt.home or "/tmp").rstrip("/") or "/tmp"
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            jfr_path = f"{jfr_dir}/{tgt.alias}-{ts}.jfr"
            subcmd = f"JFR.start name=appserver-mcp duration={dur}s settings={settings} filename={_p(jfr_path)}"
            preview = "\n".join(
                [
                    f"📝 JFR Start Plan for {tgt.alias} (PID {tgt.pid}):",
                    f"  • Duration: {dur}s | Settings: {settings}",
                    f"  • Remote file: {jfr_path} (never downloaded)",
                    f"  • Command: jcmd {tgt.pid} {subcmd}",
                ]
            )
            plan = ctx.plans.create(
                tool="jvm_jfr_start",
                session_name=clean_session,
                target_alias=tgt.alias,
                summary=f"JFR.start {dur}s ({settings}) -> {jfr_path}",
                preview_text=preview,
                payload={"jfr_path": jfr_path, "subcmd": subcmd},
            )
            return ctx.plans.format_preview(plan)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jvm_jfr_stop(
        target: str = "",
        summarize: bool = True,
        session_name: str = "default",
    ) -> str:
        """
        Stop an active `appserver-mcp` JFR recording (or locate a finished one) and summarize it remotely.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            summarize: Run remote `jfr view` / `jfr print` summary (default: True)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if tgt.jvm_vendor == "openj9":
                return "ℹ️ Java Flight Recorder (JFR) is not available on OpenJ9/IBM J9."

            jfr_path = _last_jfr_path.get(f"{clean_session}:{tgt.alias}", "")
            chk_res, _ = _run_jcmd(ctx, tgt, "JFR.check name=appserver-mcp", clean_session, timeout=15)
            if chk_res.ok:
                m_f = re.search(r"filename=([^\s,)]+)", chk_res.stdout)
                if m_f:
                    jfr_path = m_f.group(1).strip("'\"")

            stop_res, _ = _run_jcmd(ctx, tgt, "JFR.stop name=appserver-mcp", clean_session, timeout=20)
            stopped_note = "Stopped recording 'appserver-mcp'." if stop_res.ok else "Recording already finished (or not active)."

            if not jfr_path:
                return f"ℹ️ {stopped_note} No .jfr file path was recorded for {tgt.alias}."

            lines = [f"🎞️ JFR Stop for {tgt.alias}: {stopped_note}", f"  • Remote JFR file: {jfr_path}"]
            if not summarize or not tgt.java_home:
                return "\n".join(lines)

            jh = _p(tgt.java_home.rstrip("/"))
            jfr_cmd = (
                f"jf=''; "
                f"if [ -x {jh}/bin/jfr ]; then jf={jh}/bin/jfr; "
                f"elif [ -x {jh}/../bin/jfr ]; then jf={jh}/../bin/jfr; fi; "
                f"[ -n \"$jf\" ] || {{ echo 'NO_JFR_BIN'; exit 0; }}; "
                f"if \"$jf\" view --help >/dev/null 2>&1; then "
                f"  for v in hot-methods allocation-by-class contention-by-site; do "
                f"    echo \"=== $v ===\"; \"$jf\" view \"$v\" {_p(jfr_path)} 2>&1 | head -n 35; "
                f"  done; "
                f"else "
                f"  echo '=== EXEC_SAMPLES ==='; \"$jf\" print --events jdk.ExecutionSample --stack-depth 5 {_p(jfr_path)} 2>&1; "
                f"fi"
            )
            sres = ctx.remote.run_as(tgt.owner, jfr_cmd, session_name=clean_session, timeout=45, max_output=4 * 1024 * 1024)
            if not sres.ok or "NO_JFR_BIN" in sres.stdout:
                lines.append("  ℹ️ `jfr` CLI binary not present in target java_home; summary skipped.")
                return "\n".join(lines)

            if "=== EXEC_SAMPLES ===" in sres.stdout:
                counts: dict[str, int] = {}
                for m in re.finditer(r"stackTrace\s*=\s*\[\s*([^\n\]]+)", sres.stdout):
                    frame = m.group(1).strip()
                    counts[frame] = counts.get(frame, 0) + 1
                top_frames = sorted(counts.items(), key=lambda kv: -kv[1])[:15]
                lines.append("\n[Top ExecutionSample Frames]")
                for fr, cnt in top_frames:
                    lines.append(f"  • {cnt}x {fr}")
            else:
                lines.append("\n" + redact_text(sres.stdout.strip()))
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)
