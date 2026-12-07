"""
Categories 2, 3, and 4 tools: Discovery, Logs, and Config & Deployments (12 tools).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import anyio
from mcp.types import ToolAnnotations

from appserver_mcp.discovery import format_bytes, parse_size_bytes
from appserver_mcp.families import get_adapter
from appserver_mcp.logs import (
    extract_exception_groups,
    fetch_log_window,
    filter_lines_since,
    scan_signals,
)
from appserver_mcp.safety import _NAME_RE, _clamp, _guarded, _p, _valid, redact_pairs, redact_text

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext


def _fmt_uptime(secs: int) -> str:
    if secs <= 0:
        return "-"
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m"
    if secs < 86400:
        return f"{secs // 3600}h {(secs % 3600) // 60}m"
    return f"{secs // 86400}d {(secs % 86400) // 3600}h"


def _jdwp_warning_lines(targets) -> list[str]:
    warnings: list[str] = []
    for t in targets:
        if t.jdwp and t.jdwp.bind == "all":
            warnings.append(
                f"⚠️ [{t.alias}] JDWP is reachable from the network on port {t.jdwp.port}. "
                "Anyone who can reach it can run code in this JVM. Use jdwp_disable or rebind to 127.0.0.1."
            )
    return warnings


def _extract_gc_log_path(argv: list[str]) -> str:
    for tok in argv:
        if tok.startswith("-Xloggc:"):
            return tok.split(":", 1)[1].strip()
        if tok.startswith("-Xlog:") and "file=" in tok:
            m = re.search(r"file=([^,:]+)", tok)
            if m:
                return m.group(1).strip().strip("'\"")
    return ""


def register_server_tools(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register Categories 2, 3, and 4 tools on `mcp`."""

    # ============================================================
    # CATEGORY 2: Discovery (3 tools)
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
    async def appserver_discover(session_name: str = "default", refresh: bool = False) -> str:
        """
        Discover all running JVMs (and any manually registered targets) on the remote host.

        Identifies Tomcat, WebLogic, WebSphere (traditional and Liberty), JBoss/WildFly,
        and generic Spring Boot/Java processes, along with ports, memory, and JDWP state.

        Args:
            session_name: SSH session name (default: 'default')
            refresh: Bypass the 60s discovery cache and re-scan the host (default: False)
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            try:
                targets = ctx.targets.discover(session_name=clean_session, refresh=refresh)
            except Exception as exc:
                msg = str(exc)
                return msg if msg.startswith("❌") else f"❌ {msg}"

            if not targets:
                return (
                    f"ℹ️ No running JVMs discovered on session '{clean_session}'.\n"
                    "If the server is currently stopped, register it with appserver_register_target."
                )

            header = (
                f"{'ALIAS':<24} {'FAMILY':<10} {'ROLE':<12} {'SERVER':<16} {'PID':<7} "
                f"{'OWNER':<10} {'UPTIME':<8} {'JAVA':<18} {'XMX':<7} {'RSS':<9} {'PORTS':<14} {'JDWP'}"
            )
            rows = [header, "-" * len(header)]
            for t in targets:
                java_col = f"{t.java_version or '?'} ({t.jvm_vendor})"[:18]
                ports_col = ",".join(str(p) for p in t.listen_ports[:4]) or "-"
                if len(t.listen_ports) > 4:
                    ports_col += "+"
                jdwp_col = t.jdwp.status_label() if t.jdwp else "off"
                pid_col = str(t.pid) if t.pid else "stopped"
                rows.append(
                    f"{t.alias:<24} {t.family:<10} {t.role:<12} {t.server_name[:16]:<16} {pid_col:<7} "
                    f"{(t.owner or '-')[:10]:<10} {_fmt_uptime(t.uptime_s):<8} {java_col:<18} "
                    f"{(t.xmx or '-'):<7} {(t.rss or '-'):<9} {ports_col:<14} {jdwp_col}"
                )

            lines = [f"☕ Discovered JVMs on '{clean_session}' ({len(targets)}):", "", *rows]
            warns = _jdwp_warning_lines(targets)
            if warns:
                lines.append("")
                lines.extend(warns)
            lines.extend(
                [
                    "",
                    "Next steps: appserver_describe(target='<alias>'), appserver_health_signals(target='<alias>'), "
                    "appserver_jvm_options(target='<alias>'), or jvm_thread_dump(target='<alias>').",
                ]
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
    async def appserver_describe(target: str = "", session_name: str = "default") -> str:
        """
        Show full details for one discovered or registered JVM target.

        Includes all Target fields, log and config paths, JVM option source files,
        systemd/PrivateTmp details, JMX/JDWP state, and heap vs container memory headroom.

        Args:
            target: Target alias or PID (optional if the host runs one non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."

            adapter = get_adapter(tgt.family)
            logs = adapter.log_files(ctx, tgt, clean_session)
            cfgs = adapter.config_files(ctx, tgt, clean_session)
            locs = adapter.jvm_option_locations(ctx, tgt, clean_session)

            lines = [
                f"📋 Target: {tgt.alias}",
                f"  • Family / Role: {tgt.family} / {tgt.role}",
                f"  • Server name: {tgt.server_name}",
                f"  • PID / PPID: {tgt.pid} / {tgt.ppid} ({'manual/stopped' if tgt.manual and tgt.pid == 0 else 'running'})",
                f"  • Owner: {tgt.owner or '-'}",
                f"  • Uptime: {_fmt_uptime(tgt.uptime_s)}",
                f"  • Java home: {tgt.java_home or '-'}",
                f"  • Java version / vendor: {tgt.java_version or '-'} ({tgt.jvm_vendor})",
                f"  • Home: {tgt.home or '-'}",
                f"  • Base: {tgt.base or '-'}",
                f"  • Domain / Profile: {tgt.domain_or_profile or '-'}",
                f"  • Managed by: {tgt.managed_by}",
                f"  • Systemd unit: {tgt.systemd_unit or '-'} (PrivateTmp: {tgt.private_tmp})",
                f"  • Listen ports: {', '.join(str(p) for p in tgt.listen_ports) or '-'}",
                f"  • JMX port: {tgt.jmx_port or 'off'}",
                f"  • JDWP: {tgt.jdwp.status_label() + f' (source={tgt.jdwp.source}, suspend={tgt.jdwp.suspend})' if tgt.jdwp else 'off'}",
            ]

            if tgt.jdwp and tgt.jdwp.bind == "all":
                lines.append(
                    f"  ⚠️ JDWP is reachable from the network on port {tgt.jdwp.port}. "
                    "Anyone who can reach it can run code in this JVM. Use jdwp_disable or rebind to 127.0.0.1."
                )

            lines.append(
                f"  • Memory: Xmx={tgt.xmx or '-'}, RSS={tgt.rss or '-'}, Container limit={tgt.container_limit or 'unlimited'}"
            )
            if tgt.xmx_bytes and tgt.container_limit_bytes:
                headroom = int(tgt.xmx_bytes * 1.25)
                if headroom > tgt.container_limit_bytes:
                    lines.append(
                        f"  ⚠️ Memory headroom risk: Xmx ({format_bytes(tgt.xmx_bytes)}) + 25% non-heap "
                        f"({format_bytes(headroom)}) exceeds container limit ({tgt.container_limit})."
                    )

            lines.append("\n[Log Paths]")
            if logs:
                for k, v in logs.items():
                    lines.append(f"  • {k}: {v}")
            else:
                lines.append("  • (none detected)")

            lines.append("\n[Config Paths]")
            if cfgs:
                for k, v in cfgs.items():
                    lines.append(f"  • {k}: {v}")
            else:
                lines.append("  • (none detected)")

            lines.append("\n[JVM Option Sources]")
            if locs:
                for loc in locs:
                    lines.append(f"  • {loc.file_path}:{loc.line} ({loc.variable}): {loc.snippet}")
            else:
                lines.append("  • (no file locations matched)")

            if tgt.tool_options_env:
                lines.append("\n[JVM Environment Variables]")
                for ek, ev in tgt.tool_options_env.items():
                    lines.append(f"  • {ek}={ev}")

            return "\n".join(lines)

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
    async def appserver_register_target(
        alias: str,
        family: str,
        home: str,
        server_name: str = "",
        base: str = "",
        session_name: str = "default",
    ) -> str:
        """
        Manually register a stopped or undiscoverable Java app server target.

        Validates that `home` and the family's key script/config exist on the host, then
        persists the target in the local cache so start/config tools can reference it.

        Args:
            alias: Short target alias (letters, digits, '.', '_', '-')
            family: One of tomcat, weblogic, websphere, liberty, jboss, generic
            home: Installation or domain home directory on the remote host
            server_name: Server name (defaults to alias)
            base: Instance/base/profile directory if different from home
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            return ctx.targets.register_manual(
                alias=alias,
                family=family,
                home=home,
                server_name=server_name,
                base=base,
                session_name=clean_session,
            )

        return await anyio.to_thread.run_sync(_work)

    # ============================================================
    # CATEGORY 3: Logs (5 tools)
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
    async def appserver_list_logs(target: str = "", session_name: str = "default") -> str:
        """
        List all known log files for a target (with sizes, mtimes, and rotated siblings).

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            logs = adapter.log_files(ctx, tgt, clean_session)
            if not logs:
                return f"ℹ️ No log paths known for {tgt.alias}."

            lines = [f"📜 Log files for {tgt.alias}:"]
            dirs_seen: set[str] = set()
            for key, path in logs.items():
                if path.startswith("journal:"):
                    lines.append(f"  • {key}: {path} (systemd journal)")
                    continue
                res = ctx.remote.run_as(
                    tgt.owner,
                    f"stat -c '%F|%s|%y' {_p(path)} 2>/dev/null || echo 'MISSING'",
                    session_name=clean_session,
                    timeout=10,
                )
                info = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "MISSING"
                if info == "MISSING":
                    lines.append(f"  • {key}: {path} (not found)")
                else:
                    parts = info.split("|", 2)
                    ftype = parts[0] if len(parts) > 0 else "?"
                    sz = format_bytes(int(parts[1])) if len(parts) > 1 and parts[1].isdigit() else "?"
                    mt = parts[2][:19] if len(parts) > 2 else "?"
                    lines.append(f"  • {key}: {path} ({ftype}, {sz}, mtime {mt})")
                    if "/" in path:
                        dirs_seen.add(path.rsplit("/", 1)[0])

            # Rotated siblings
            siblings: list[str] = []
            for d in sorted(dirs_seen):
                sres = ctx.remote.run_as(
                    tgt.owner,
                    f"ls -lh {_p(d)} 2>/dev/null | head -n 40 || true",
                    session_name=clean_session,
                    timeout=10,
                )
                if sres.ok and sres.stdout.strip():
                    siblings.append(f"\n[Directory listing: {d}]\n{sres.stdout.strip()}")
            if siblings:
                lines.extend(siblings)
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
    async def appserver_tail_log(
        target: str = "",
        log: str = "main",
        lines: int = 200,
        session_name: str = "default",
    ) -> str:
        """
        Read the last N lines of a target's log file (or systemd journal). Output is redacted.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            log: Log key from appserver_list_logs (default: 'main')
            lines: Number of lines from end (default: 200, max: 5000)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        n = _clamp(lines, 1, 5000)

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            logs = adapter.log_files(ctx, tgt, clean_session)
            path = logs.get(log)
            if not path:
                return f"❌ Unknown log key '{log}' for {tgt.alias}. Available: {', '.join(logs.keys()) or 'none'}"

            if path.startswith("journal:"):
                unit = path.split(":", 1)[1]
                res = ctx.remote.run(
                    f"journalctl -u {_p(unit)} -n {n} --no-pager 2>&1",
                    session_name=clean_session,
                    timeout=30,
                    max_output=2 * 1024 * 1024,
                )
            else:
                res = ctx.remote.run_as(
                    tgt.owner,
                    f"tail -n {n} {_p(path)}",
                    session_name=clean_session,
                    timeout=30,
                    max_output=2 * 1024 * 1024,
                )
            if not res.ok and not res.stdout.strip():
                return f"❌ Failed to tail {path}: {res.format()}"
            body = redact_text(res.stdout.rstrip())
            return f"📄 {tgt.alias} [{log}] ({path}, last {n} lines):\n\n{body or '(empty)'}"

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
    async def appserver_search_log(
        target: str = "",
        pattern: str = "",
        log: str = "main",
        since_minutes: int = 0,
        regex: bool = False,
        case_insensitive: bool = True,
        context_lines: int = 0,
        max_matches: int = 100,
        scan_mb: int = 20,
        session_name: str = "default",
    ) -> str:
        """
        Search within the tail window of a target's log file (literal by default, or regex).

        Reads up to `scan_mb` MB (max 200) and optionally filters by timestamp (`since_minutes`).
        Output is redacted.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            pattern: Search string (literal by default; regular expression when regex=True)
            log: Log key from appserver_list_logs (default: 'main')
            since_minutes: Only include lines within the last N minutes (0 = entire scanned window)
            regex: Treat pattern as regular expression (default: False)
            case_insensitive: Ignore case when matching (default: True)
            context_lines: Lines of context before and after each match (0-20)
            max_matches: Maximum matched lines to return (1-500, default: 100)
            scan_mb: Tail window size in MB (1-200, default: 20)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        if not pattern:
            return "❌ pattern must not be empty."
        ctx_n = _clamp(context_lines, 0, 20)
        limit = _clamp(max_matches, 1, 500)

        compiled = None
        if regex:
            try:
                compiled = re.compile(pattern, re.IGNORECASE if case_insensitive else 0)
            except re.error as exc:
                return f"❌ Invalid regular expression {pattern!r}: {exc}"

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            logs = adapter.log_files(ctx, tgt, clean_session)
            path = logs.get(log)
            if not path:
                return f"❌ Unknown log key '{log}' for {tgt.alias}. Available: {', '.join(logs.keys()) or 'none'}"

            window, werr = fetch_log_window(
                ctx, tgt, log, path, scan_mb=scan_mb, since_minutes=since_minutes, session_name=clean_session
            )
            if werr or window is None:
                return werr or "❌ Failed to read log."

            candidates = filter_lines_since(window, since_minutes)
            needle = pattern.lower() if case_insensitive else pattern
            matched_indices: list[int] = []
            for idx, item in enumerate(candidates):
                hit = bool(compiled.search(item.text)) if compiled else (
                    (needle in item.text.lower()) if case_insensitive else (needle in item.text)
                )
                if hit:
                    matched_indices.append(idx)
                    if len(matched_indices) >= limit:
                        break

            header = f"🔎 {tgt.alias} [{log}] — {window.header()}"
            if not matched_indices:
                return f"{header}\n\nℹ️ No matches for {pattern!r}."

            emitted: set[int] = set()
            blocks: list[str] = []
            for m_idx in matched_indices:
                start = max(0, m_idx - ctx_n)
                end = min(len(candidates), m_idx + ctx_n + 1)
                block: list[str] = []
                for pos in range(start, end):
                    if pos in emitted:
                        continue
                    emitted.add(pos)
                    prefix = ">" if pos == m_idx else " "
                    item = candidates[pos]
                    block.append(f"{prefix} L{item.line_no}: {redact_text(item.text)}")
                if block:
                    blocks.append("\n".join(block))

            return f"{header}\nMatches: {len(matched_indices)} (limit {limit})\n\n" + "\n---\n".join(blocks)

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
    async def appserver_exception_summary(
        target: str = "",
        log: str = "main",
        since_minutes: int = 60,
        scan_mb: int = 20,
        top: int = 10,
        session_name: str = "default",
    ) -> str:
        """
        Group and classify Java exceptions in a log by normalized fingerprint.

        Shows occurrence counts, first/last seen, root cause, first application frame,
        classification, recommended next step, and one trimmed redacted stack trace.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            log: Log key from appserver_list_logs (default: 'main')
            since_minutes: Time window in minutes (default: 60, 0 = full scanned tail)
            scan_mb: Tail window size in MB (1-200, default: 20)
            top: Maximum exception groups to return (default: 10)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        top_n = _clamp(top, 1, 50)

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            logs = adapter.log_files(ctx, tgt, clean_session)
            path = logs.get(log)
            if not path:
                return f"❌ Unknown log key '{log}' for {tgt.alias}. Available: {', '.join(logs.keys()) or 'none'}"

            window, werr = fetch_log_window(
                ctx, tgt, log, path, scan_mb=scan_mb, since_minutes=since_minutes, session_name=clean_session
            )
            if werr or window is None:
                return werr or "❌ Failed to read log."

            lines = filter_lines_since(window, since_minutes)
            groups = extract_exception_groups(
                lines,
                app_packages=ctx.settings.app_packages,
                debug_enabled=ctx.settings.enable_debug,
                top=top_n,
            )
            header = f"🧨 Exception Summary for {tgt.alias} [{log}] — {window.header()}"
            if not groups:
                return f"{header}\n\n✅ No exception stack traces found in this window."

            out = [header, ""]
            for idx, grp in enumerate(groups, start=1):
                fs = grp.first_seen.strftime("%H:%M:%S") if grp.first_seen else "?"
                ls = grp.last_seen.strftime("%H:%M:%S") if grp.last_seen else "?"
                chain = (
                    f"{grp.top_class} -> {grp.root_class}"
                    if grp.root_class != grp.top_class
                    else grp.top_class
                )
                out.append(
                    f"[{idx}] {grp.count}x | {chain} | {grp.classification}\n"
                    f"    First/Last: {fs} → {ls}\n"
                    f"    First app frame: {grp.first_app_frame or '(none)'}\n"
                    f"    Message pattern: {redact_text(grp.normalized_message) or '(none)'}\n"
                    f"    Next step: {grp.next_step}\n"
                    f"    Sample:\n      " + "\n      ".join(grp.sample_lines)
                )
            return "\n\n".join(out)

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
    async def appserver_health_signals(
        target: str = "",
        since_minutes: int = 60,
        scan_mb: int = 20,
        session_name: str = "default",
    ) -> str:
        """
        Scan server logs and live process stats for health signals (stuck threads, OOM, pool exhaustion, deadlocks, restarts).

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            since_minutes: Time window in minutes (default: 60)
            scan_mb: Tail window size in MB per log (1-200, default: 20)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            logs = adapter.log_files(ctx, tgt, clean_session)

            scan_keys: list[str] = []
            seen_paths: set[str] = set()
            for key in ("main", "stdout"):
                p = logs.get(key)
                if p and p not in seen_paths:
                    seen_paths.add(p)
                    scan_keys.append(key)

            all_lines = []
            window_notes: list[str] = []
            for key in scan_keys:
                w, werr = fetch_log_window(
                    ctx, tgt, key, logs[key], scan_mb=scan_mb, since_minutes=since_minutes, session_name=clean_session
                )
                if w is not None:
                    window_notes.append(f"{key}: {w.header()}")
                    all_lines.extend(filter_lines_since(w, since_minutes))
                elif werr:
                    window_notes.append(f"{key}: {werr}")

            hits, restarts = scan_signals(all_lines, tgt.family, adapter.startup_markers())

            # Check GC log for pauses > 1s if configured
            gc_log = _extract_gc_log_path(tgt.argv)
            long_gc_count = 0
            max_gc_ms = 0.0
            if gc_log:
                gc_res = ctx.remote.tail_bytes(gc_log, 256 * 1024, owner=tgt.owner, session_name=clean_session, timeout=15)
                if gc_res.ok and gc_res.stdout:
                    for m in re.finditer(r"(\d+(?:[.,]\d+)?)\s*ms\b|real=(\d+(?:[.,]\d+)?)\s*secs", gc_res.stdout):
                        if m.group(1):
                            ms = float(m.group(1).replace(",", "."))
                        else:
                            ms = float(m.group(2).replace(",", ".")) * 1000.0
                        if ms > 1000.0:
                            long_gc_count += 1
                        if ms > max_gc_ms:
                            max_gc_ms = ms

            lines = [
                f"🩺 Health Signals for {tgt.alias} ({tgt.family}, PID {tgt.pid})",
                f"  • Uptime: {_fmt_uptime(tgt.uptime_s)} | Restarts in window: {restarts}",
                f"  • Memory: Xmx={tgt.xmx or '-'}, RSS={tgt.rss or '-'}, Limit={tgt.container_limit or 'unlimited'}",
            ]
            if tgt.jdwp and tgt.jdwp.bind == "all":
                lines.append(
                    f"  ⚠️ JDWP is reachable from the network on port {tgt.jdwp.port}. "
                    "Anyone who can reach it can run code in this JVM. Use jdwp_disable or rebind to 127.0.0.1."
                )
            for wn in window_notes:
                lines.append(f"  • {wn}")

            lines.append("")
            if not hits and long_gc_count == 0:
                lines.append("✅ No critical or warning log signals detected in this window.")
            else:
                for h in hits:
                    icon = "🔴" if h.severity == "critical" else ("🟠" if h.severity == "error" else ("⚠️" if h.severity == "warning" else "ℹ️"))
                    ls = h.last_seen.strftime("%Y-%m-%d %H:%M:%S") if h.last_seen else "?"
                    lines.append(
                        f"  {icon} [{h.id}] {h.count}x (last: {ls}) — {h.explanation} → next: {h.next_tool}"
                    )
                if long_gc_count > 0:
                    lines.append(
                        f"  ⚠️ [long_gc_pause] {long_gc_count} GC pause(s) > 1s (max {max_gc_ms:.0f} ms) in {gc_log} → next: jvm_gc_stats"
                    )
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    # ============================================================
    # CATEGORY 4: Config & Deployments (4 tools)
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
    async def appserver_jvm_options(target: str = "", session_name: str = "default") -> str:
        """
        Inspect effective JVM options grouped by purpose, their config file locations, and common misconfigurations.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."

            adapter = get_adapter(tgt.family)
            locs = adapter.jvm_option_locations(ctx, tgt, clean_session)

            groups: dict[str, list[str]] = {
                "Heap / Metaspace": [],
                "GC": [],
                "GC Logging": [],
                "JDWP": [],
                "JMX": [],
                "Agents": [],
                "System Properties": [],
                "Other": [],
            }

            xms_val = ""
            xmx_val = ""
            has_heap_dump_oom = False
            heap_dump_path = ""
            disable_attach = False

            tokens = list(tgt.argv)
            # Also inspect env tool options for flags
            env_extra_tokens: list[str] = []
            for ev in tgt.tool_options_env.values():
                env_extra_tokens.extend(ev.split())

            for tok in tokens[1:] + env_extra_tokens:
                if not tok.startswith("-"):
                    continue
                if tok.startswith(("-Xms", "-Xmx", "-Xmn", "-Xss")) or "MetaspaceSize" in tok or "MaxDirectMemorySize" in tok:
                    groups["Heap / Metaspace"].append(tok)
                    if tok.startswith("-Xms"):
                        xms_val = tok[4:]
                    elif tok.startswith("-Xmx"):
                        xmx_val = tok[4:]
                elif tok.startswith("-XX:+Use") and "GC" in tok or "G1" in tok or "ZGC" in tok or "Shenandoah" in tok or "GCPause" in tok or "InitiatingHeapOccupancy" in tok:
                    groups["GC"].append(tok)
                elif tok.startswith(("-Xlog:gc", "-Xloggc:", "-XX:+PrintGC", "-XX:+PrintGCTimeStamps", "-XX:+PrintGCDateStamps", "-verbose:gc")):
                    groups["GC Logging"].append(tok)
                elif tok.startswith(("-agentlib:jdwp", "-Xrunjdwp:")):
                    groups["JDWP"].append(tok)
                elif "jmxremote" in tok:
                    groups["JMX"].append(tok)
                elif tok.startswith(("-javaagent:", "-agentpath:", "-agentlib:")):
                    groups["Agents"].append(tok)
                elif tok.startswith("-D"):
                    groups["System Properties"].append(redact_text(tok))
                else:
                    groups["Other"].append(tok)

                if tok == "-XX:+HeapDumpOnOutOfMemoryError":
                    has_heap_dump_oom = True
                elif tok.startswith("-XX:HeapDumpPath="):
                    heap_dump_path = tok.split("=", 1)[1]
                elif tok == "-XX:+DisableAttachMechanism":
                    disable_attach = True

            lines = [f"⚙️ JVM Options for {tgt.alias} ({tgt.family}, PID {tgt.pid})"]
            for gname, vals in groups.items():
                if vals:
                    lines.append(f"\n[{gname}]")
                    for v in vals:
                        lines.append(f"  {v}")

            lines.append("\n[Configured In]")
            if locs:
                for loc in locs:
                    lines.append(f"  • {loc.file_path}:{loc.line} ({loc.variable}): {loc.snippet}")
            else:
                lines.append("  • (no matching startup script lines located)")

            if tgt.tool_options_env:
                lines.append("\n[Tool Options Environment Variables]")
                for ek, ev in tgt.tool_options_env.items():
                    lines.append(f"  • {ek}={redact_pairs(ek, ev)}")

            findings: list[str] = []
            if not xmx_val:
                findings.append("⚠️ -Xmx is not explicitly set (JVM uses ergonomic default).")
            else:
                xmx_b = parse_size_bytes(xmx_val)
                xms_b = parse_size_bytes(xms_val) if xms_val else None
                if xmx_b and xmx_b >= 1024**3 and (xms_b is None or xms_b != xmx_b):
                    findings.append(f"ℹ️ -Xms ({xms_val or 'unset'}) != -Xmx ({xmx_val}) on a >=1 GiB heap; matching them avoids heap resizing pauses.")
            if not has_heap_dump_oom:
                findings.append("⚠️ -XX:+HeapDumpOnOutOfMemoryError is missing.")
            elif not heap_dump_path:
                findings.append("ℹ️ -XX:HeapDumpPath is unset (OOM dump defaults to process cwd).")
            else:
                df_res = ctx.remote.run_as(
                    tgt.owner,
                    f"df -Pm {_p(heap_dump_path)} 2>/dev/null | tail -n 1 || true",
                    session_name=clean_session,
                    timeout=10,
                )
                if df_res.ok and df_res.stdout.strip():
                    cols = df_res.stdout.strip().split()
                    if len(cols) >= 4 and cols[3].isdigit():
                        avail_mb = int(cols[3])
                        xmx_b = parse_size_bytes(xmx_val) if xmx_val else None
                        if xmx_b and avail_mb * 1024 * 1024 < xmx_b:
                            findings.append(
                                f"⚠️ HeapDumpPath {heap_dump_path} has only {avail_mb} MiB free, less than -Xmx ({xmx_val})."
                            )
            if tgt.jdwp and tgt.jdwp.bind == "all":
                findings.append(
                    f"⚠️ JDWP is reachable from the network on port {tgt.jdwp.port}. "
                    "Anyone who can reach it can run code in this JVM. Use jdwp_disable or rebind to 127.0.0.1."
                )
            if disable_attach:
                findings.append("⚠️ -XX:+DisableAttachMechanism is set; jcmd/jstat attach diagnostics are disabled.")

            if findings:
                lines.append("\n[Findings]")
                lines.extend(f"  {f}" for f in findings)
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
    async def appserver_list_deployments(target: str = "", session_name: str = "default") -> str:
        """
        List deployed applications (WARs, EARs, context XMLs, or jar) on a target.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            deps = adapter.deployments(ctx, tgt, clean_session)
            if not deps:
                return f"ℹ️ No deployments found for {tgt.alias}."
            lines = [f"📦 Deployments on {tgt.alias} ({len(deps)}):"]
            for d in deps:
                parts = [f"  • {d.name}"]
                if d.kind:
                    parts.append(f"[{d.kind}]")
                if d.status:
                    parts.append(f"status={d.status}")
                if d.mtime:
                    parts.append(f"mtime={d.mtime}")
                if d.path:
                    parts.append(f"path={d.path}")
                if d.extra:
                    parts.append(f"({d.extra})")
                lines.append(" ".join(parts))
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
    async def appserver_datasources(target: str = "", session_name: str = "default") -> str:
        """
        List configured datasources (passwords always masked) and check recent pool-exhaustion log signals.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            ds_list, notes = adapter.datasources(ctx, tgt, clean_session)

            # Check main log in last 60 minutes for pool-exhaustion signals
            logs = adapter.log_files(ctx, tgt, clean_session)
            pool_hits_total = 0
            pool_by_jndi: dict[str, int] = {}
            main_log = logs.get("main")
            if main_log:
                w, _ = fetch_log_window(ctx, tgt, "main", main_log, scan_mb=10, since_minutes=60, session_name=clean_session)
                if w is not None:
                    recent = filter_lines_since(w, 60)
                    sigs, _ = scan_signals(recent, tgt.family, adapter.startup_markers())
                    for s in sigs:
                        if s.id == "pool_exhaustion":
                            pool_hits_total = s.count
                    for item in recent:
                        if re.search(r"pool|J2CA0045E|IJ000453|No resources currently available", item.text, re.I):
                            for ds in ds_list:
                                key = ds.jndi or ds.name
                                if key and key in item.text:
                                    pool_by_jndi[key] = pool_by_jndi.get(key, 0) + 1

            lines = [f"🗄️ Datasources for {tgt.alias}:"]
            if not ds_list:
                lines.append("  ℹ️ No datasources found.")
            for ds in ds_list:
                jndi_key = ds.jndi or ds.name
                exhaust = pool_by_jndi.get(jndi_key, 0)
                lines.append(
                    f"  • {ds.name or ds.jndi} (JNDI: {ds.jndi or '-'})\n"
                    f"    URL: {ds.url or '-'}\n"
                    f"    Driver: {ds.driver or '-'} | User: {ds.username or '-'} | Password: ***\n"
                    f"    Pool: min={ds.pool_min or '-'}, max={ds.pool_max or '-'}, timeout={ds.timeout or '-'}"
                    + (f"\n    Notes: {ds.notes}" if ds.notes else "")
                    + (f"\n    ⚠️ Pool-exhaustion mentions in last 60m: {exhaust}" if exhaust else "")
                )

            # Thread pools summary note if helpful
            if pool_hits_total and not pool_by_jndi:
                lines.append(f"\n⚠️ {pool_hits_total} pool-exhaustion signal(s) found in main log in the last 60m.")
            for n in notes:
                lines.append(f"\nℹ️ {n}")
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
    async def appserver_read_config(
        target: str = "",
        file: str = "main",
        session_name: str = "default",
    ) -> str:
        """
        Read a server configuration file by logical key (from appserver_describe).

        Passwords and secrets are automatically redacted; output is capped at 2000 lines.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            file: Config key such as 'main', 'context', 'setenv', 'jvm_options' (default: 'main')
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)
            cfgs = adapter.config_files(ctx, tgt, clean_session)
            path = cfgs.get(file)
            if not path:
                return f"❌ Unknown config key '{file}' for {tgt.alias}. Available: {', '.join(cfgs.keys()) or 'none'}"

            res = ctx.remote.read_file(path, owner=tgt.owner, session_name=clean_session, max_output=2 * 1024 * 1024)
            if not res.ok:
                return f"❌ Failed to read {path}: {res.format()}"

            all_lines = res.stdout.splitlines()
            truncated = len(all_lines) > 2000
            shown = all_lines[:2000]
            body = redact_text("\n".join(shown))
            out = f"📄 {tgt.alias} [{file}] ({path}):\n\n{body}"
            if truncated:
                out += f"\n\n... [TRUNCATED — showing first 2000 of {len(all_lines)} lines]"
            return out

        return await anyio.to_thread.run_sync(_work)
