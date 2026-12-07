"""
CATEGORY 6: Operations (5 tools) + shared edit/restart execution helpers.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import difflib
import re
import time
from typing import TYPE_CHECKING, Optional

import anyio
from mcp.types import ToolAnnotations

from appserver_mcp.discovery import Target
from appserver_mcp.families import EditOp, RestartPlan, get_adapter, parse_xml_safe
from appserver_mcp.logs import fetch_log_window, filter_lines_since, scan_signals
from appserver_mcp.safety import (
    _NAME_RE,
    _clamp,
    _guarded,
    _p,
    _valid,
    check_protected,
    check_read_only,
    redact_text,
    validate_jvm_option,
)

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext


def format_unified_diff(path: str, old_content: str, new_content: str) -> str:
    diff = list(
        difflib.unified_diff(
            old_content.splitlines(keepends=True),
            new_content.splitlines(keepends=True),
            fromfile=f"a{path}",
            tofile=f"b{path}",
        )
    )
    return "".join(diff) if diff else "(no line changes)"


def _validate_option_lists(add_raw: str, remove_raw: str) -> tuple[list[str], list[str], Optional[str]]:
    add_tokens = [t for t in (add_raw or "").split() if t]
    rem_tokens = [t for t in (remove_raw or "").split() if t]
    if not add_tokens and not rem_tokens:
        return [], [], "❌ Provide at least one option in `add` or `remove`."

    for tok in add_tokens + rem_tokens:
        validate_jvm_option(tok)
        if tok.startswith(("-agentlib:jdwp", "-Xrunjdwp")):
            return [], [], "❌ Manage JDWP flags with jdwp_enable / jdwp_disable rather than appserver_set_jvm_option."

    if len(add_tokens) != len(set(add_tokens)):
        return [], [], "❌ Duplicate JVM option(s) in `add`."
    if len(rem_tokens) != len(set(rem_tokens)):
        return [], [], "❌ Duplicate JVM option(s) in `remove`."
    overlap = set(add_tokens) & set(rem_tokens)
    if overlap:
        return [], [], f"❌ Option(s) appear in both `add` and `remove`: {' '.join(sorted(overlap))}"

    # Conflicting +/- boolean XX flags or multiple -Xmx/-Xms in add
    plus_flags = {t[5:] for t in add_tokens if t.startswith("-XX:+")}
    minus_flags = {t[5:] for t in add_tokens if t.startswith("-XX:-")}
    both = plus_flags & minus_flags
    if both:
        return [], [], f"❌ Conflicting +/- flags in `add`: {', '.join(sorted(both))}"

    for prefix in ("-Xmx", "-Xms"):
        matches = [t for t in add_tokens if t.startswith(prefix)]
        if len(matches) > 1:
            return [], [], f"❌ Multiple {prefix} options in `add`: {' '.join(matches)}"

    return add_tokens, rem_tokens, None


def _current_hashes(ctx: "AppContext", target: Target, edits: list[EditOp], session_name: str) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for ed in edits:
        owner = "" if ed.requires_root else target.owner
        hashes[ed.path] = ctx.remote.file_sha256(ed.path, owner=owner, session_name=session_name)
    return hashes


def apply_edits(
    ctx: "AppContext",
    target: Target,
    edits: list[EditOp],
    session_name: str,
) -> tuple[list[str], list[str], Optional[str]]:
    """Validate XML locally, write files preserving owner with backup, and run any post_cmd."""
    changed: list[str] = []
    backups: list[str] = []
    for ed in edits:
        if ed.validate_xml:
            try:
                parse_xml_safe(ed.new_content)
            except Exception as exc:
                return changed, backups, f"❌ Local XML validation failed for {ed.path}: {exc}"

        owner = "" if ed.requires_root else target.owner
        ok, bak, err = ctx.remote.write_file_preserving_owner(
            ed.path,
            ed.new_content,
            owner=owner,
            session_name=session_name,
            mode_ref=ed.mode_ref or None,
            new_mode=ed.new_mode,
            validate_sh=ed.validate_sh,
        )
        if not ok:
            return changed, backups, err
        changed.append(ed.path)
        if bak:
            backups.append(bak)
        if ed.post_cmd:
            pres = ctx.remote.run(ed.post_cmd, session_name=session_name, timeout=20)
            if not pres.ok:
                return changed, backups, f"❌ Post-edit command `{ed.post_cmd}` failed: {pres.format()}"
    return changed, backups, None


def _run_plan_cmd(ctx: "AppContext", target: Target, cmd: str, run_as_owner: bool, session_name: str, timeout: int = 90):
    if run_as_owner:
        return ctx.remote.run_as(target.owner, cmd, session_name=session_name, timeout=timeout)
    return ctx.remote.run(cmd, session_name=session_name, timeout=timeout)


def _pid_alive(ctx: "AppContext", pid: int, session_name: str) -> bool:
    """
    True while `pid` exists and is not a zombie.

    Uses `ps -p`, which works for any user. `kill -0` must not be used here: run by an SSH
    user who does not own the JVM it fails with EPERM, which would look like "process gone"
    and let a restart start a second copy of the server. If the check itself cannot run
    (SSH error), report the process as alive so callers wait or refuse instead of starting.
    """
    if pid <= 1:
        return False
    res = ctx.remote.run(f"ps -p {int(pid)} -o stat= 2>/dev/null", session_name=session_name, timeout=10)
    if res.error or res.timed_out:
        return True
    state = res.stdout.strip()
    if res.exit_code != 0 or not state:
        return False
    return not state.startswith("Z")


def _verify_pid_belongs_to_target(ctx: "AppContext", target: Target, pid: int, session_name: str) -> bool:
    """Confirm `pid` is a java process owned by the target's owner before any signal is sent."""
    if pid <= 1:
        return False
    # stat %U gives the full user name (ps truncates long names to 7 chars + '+').
    res = ctx.remote.run(
        f"stat -c %U /proc/{int(pid)} 2>/dev/null && tr '\\0' ' ' < /proc/{int(pid)}/cmdline 2>/dev/null",
        session_name=session_name,
        timeout=10,
    )
    if not res.ok or not res.stdout.strip():
        return False
    lines = res.stdout.strip().splitlines()
    user = lines[0].strip()
    args = " ".join(lines[1:])
    if target.owner and user != target.owner:
        return False
    if "java" not in args.lower():
        return False
    marker = (target.base or target.home or "").rstrip("/")
    if marker and marker not in args:
        cwd = ctx.remote.run_as(
            target.owner, f"readlink /proc/{int(pid)}/cwd 2>/dev/null", session_name=session_name, timeout=10
        )
        if not (cwd.ok and cwd.stdout.strip().rstrip("/") == marker):
            return False
    return True


def wait_for_target_healthy(
    ctx: "AppContext",
    target: Target,
    session_name: str,
    timeout_seconds: int = 180,
    after_epoch: Optional[float] = None,
) -> tuple[bool, str]:
    """Poll every 3s for running PID, open listen ports, and startup marker in main log."""
    timeout_s = _clamp(timeout_seconds, 3, 600)
    deadline = time.monotonic() + timeout_s
    adapter = get_adapter(target.family)
    marker_res = [re.compile(p) for p in adapter.startup_markers()]
    fail_res = [re.compile(p) for p in adapter.startup_failure_markers()]

    new_pid = 0
    ports: list[int] = []
    marker_lines: list[str] = []
    error_lines: list[str] = []

    while True:
        targets = ctx.targets.discover(session_name=session_name, refresh=True)
        matched = next(
            (
                t
                for t in targets
                if t.alias == target.alias or (t.family == target.family and t.home == target.home and t.server_name == target.server_name)
            ),
            None,
        )
        if matched and matched.pid > 0:
            new_pid = matched.pid
            ports = list(matched.listen_ports)
            logs = adapter.log_files(ctx, matched, session_name)
            main_log = logs.get("main")
            if main_log:
                w, _ = fetch_log_window(ctx, matched, "main", main_log, scan_mb=5, since_minutes=15, session_name=session_name)
                if w is not None:
                    recent = filter_lines_since(w, 10)
                    marker_lines = []
                    error_lines = []
                    for item in recent:
                        if after_epoch and item.ts is not None and item.ts.timestamp() < (after_epoch - 5):
                            continue
                        if any(fr.search(item.text) for fr in fail_res):
                            error_lines.append(redact_text(item.text))
                        if any(mr.search(item.text) for mr in marker_res):
                            marker_lines.append(redact_text(item.text))
                    if marker_lines and ports:
                        break
                    if marker_lines and not target.listen_ports:
                        break

        if time.monotonic() >= deadline:
            summary = [
                f"⚠️ Timed out after {timeout_s}s waiting for {target.alias} to report healthy.",
                f"  • Running PID: {new_pid or 'none'}",
                f"  • Listen ports: {', '.join(str(p) for p in ports) or 'none'}",
            ]
            if error_lines:
                summary.append("  • Errors seen:\n    " + "\n    ".join(error_lines[-10:]))
            return False, "\n".join(summary)

        time.sleep(3)

    lines = [
        f"✅ {target.alias} is healthy!",
        f"  • PID: {new_pid}",
        f"  • Listen ports: {', '.join(str(p) for p in ports) or '-'}",
        f"  • Startup marker(s):\n    " + "\n    ".join(marker_lines[-5:]),
    ]
    if error_lines:
        lines.append("  ⚠️ Startup errors/warnings observed:\n    " + "\n    ".join(error_lines[-10:]))
    return True, "\n".join(lines)


def execute_restart_plan(
    ctx: "AppContext",
    target: Target,
    rplan: RestartPlan,
    session_name: str,
    force: bool = False,
    wait_seconds: int = 180,
) -> tuple[bool, str]:
    """Execute stop/start/restart according to `RestartPlan`."""
    started_epoch = time.time()
    old_pid = target.pid
    wait_s = _clamp(wait_seconds, 5, 600)

    if rplan.action == "restart" and rplan.single_restart_cmd and not force:
        res = _run_plan_cmd(ctx, target, rplan.single_restart_cmd, rplan.run_as_owner, session_name, timeout=120)
        if not res.ok:
            return False, f"❌ Restart command failed: {res.format()}"
        ok, msg = wait_for_target_healthy(ctx, target, session_name, timeout_seconds=wait_s, after_epoch=started_epoch)
        return ok, msg

    if rplan.action in ("stop", "restart") and rplan.stop_cmd:
        sres = _run_plan_cmd(ctx, target, rplan.stop_cmd, rplan.run_as_owner, session_name, timeout=120)
        if not sres.ok:
            combined = f"{sres.stdout}\n{sres.stderr}"
            if target.family == "websphere" and "ADMU" in combined and any(
                w in combined.lower() for w in ("security", "authentication", "credential", "password", "user id")
            ):
                return (
                    False,
                    "❌ WebSphere stopServer.sh failed due to administrative security authentication. "
                    "Configure credentials in `<profile>/properties/soap.client.props` or stop the server manually.\n"
                    + sres.format(),
                )
            if not force:
                return False, f"❌ Stop command failed: {sres.format()}"

        if old_pid > 1:
            deadline = time.monotonic() + wait_s
            while _pid_alive(ctx, old_pid, session_name):
                if time.monotonic() >= deadline:
                    if not force:
                        return False, f"❌ PID {old_pid} did not exit within {wait_s}s (force=False)."
                    if not _verify_pid_belongs_to_target(ctx, target, old_pid, session_name):
                        return False, f"❌ Refusing force kill: PID {old_pid} could not be verified as {target.alias}."
                    ctx.remote.run_as(target.owner, f"kill -TERM {int(old_pid)}", session_name=session_name, timeout=10)
                    term_deadline = time.monotonic() + 20
                    while _pid_alive(ctx, old_pid, session_name) and time.monotonic() < term_deadline:
                        time.sleep(2)
                    if _pid_alive(ctx, old_pid, session_name):
                        if _verify_pid_belongs_to_target(ctx, target, old_pid, session_name):
                            ctx.remote.run_as(target.owner, f"kill -KILL {int(old_pid)}", session_name=session_name, timeout=10)
                        time.sleep(1)
                    break
                time.sleep(2)

    if rplan.action == "stop":
        ctx.targets.invalidate(session_name)
        return True, f"✅ Stopped {target.alias} (previous PID {old_pid})."

    start_res = _run_plan_cmd(ctx, target, rplan.start_cmd, rplan.run_as_owner, session_name, timeout=120)
    if not start_res.ok:
        return False, f"❌ Start command failed: {start_res.format()}"

    ok, msg = wait_for_target_healthy(ctx, target, session_name, timeout_seconds=wait_s, after_epoch=started_epoch)
    return ok, msg


def register_ops_tools(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register Category 6 operational tools on `mcp`."""

    # ============================================================
    # CATEGORY 6: Operations (5 tools)
    # ============================================================

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def appserver_set_jvm_option(
        target: str = "",
        add: str = "",
        remove: str = "",
        plan_id: str = "",
        confirm: bool = False,
        allow_protected: bool = False,
        restart_now: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Add or remove JVM options in the server's family-appropriate startup config using a two-step plan.

        Edits live inside an idempotent `# >>> appserver-mcp:jvm_opts >>>` marker block
        (or `genericJvmArguments` on standalone WebSphere). Validates options strictly and
        refuses `-agentlib:jdwp` (use jdwp_enable instead).

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            add: Space-separated JVM options to add (e.g., '-Xmx4g -XX:+HeapDumpOnOutOfMemoryError').
                Needed on the preview call only; the apply call uses the approved plan.
            remove: Space-separated JVM options to remove (only options added by appserver-mcp).
                Needed on the preview call only.
            plan_id: Plan ID from the preview call
            confirm: Must be True together with plan_id to apply edits
            allow_protected: Required on protected sessions
            restart_now: Chain a server restart into the same plan (default: False)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        ro_err = check_read_only(ctx.settings, "appserver_set_jvm_option")
        if ro_err:
            return ro_err
        perr = check_protected(ctx.settings, clean_session, "appserver_set_jvm_option", allow_protected=allow_protected)
        if perr:
            return perr

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)

            if plan_id:
                if not confirm:
                    return "❌ confirm=true is required to apply a plan."
                # The apply call needs only plan_id + confirm; the options come from the approved plan.
                # If the caller repeats add/remove, they must match what was approved.
                pending = {p.plan_id: p for p in ctx.plans.list_pending()}
                candidate = pending.get(plan_id.strip())
                if candidate is not None and candidate.tool == "appserver_set_jvm_option" and (add.strip() or remove.strip()):
                    if (add.split(), remove.split()) != (candidate.payload.get("add", []), candidate.payload.get("remove", [])):
                        return (
                            f"❌ add/remove differ from approved plan '{candidate.plan_id}'. Call with only plan_id and "
                            "confirm=true to apply the approved change, or run without plan_id for a new preview."
                        )
                cur_hashes = (
                    _current_hashes(ctx, tgt, candidate.payload.get("edits", []), clean_session) if candidate else {}
                )
                plan, verr = ctx.plans.validate(
                    plan_id, "appserver_set_jvm_option", clean_session, tgt.alias, current_hashes=cur_hashes
                )
                if verr or plan is None:
                    return verr or "❌ Invalid plan."

                edits: list[EditOp] = plan.payload["edits"]
                changed, backups, aerr = apply_edits(ctx, tgt, edits, clean_session)
                host, ssh_user = ctx.session_meta(clean_session)
                if aerr:
                    ctx.audit.record(
                        session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                        tool="appserver_set_jvm_option", plan_id=plan.plan_id, summary=plan.summary,
                        files_changed=changed, backup_paths=backups, result="failed", detail=aerr,
                    )
                    return aerr

                out_lines = [
                    f"✅ Updated JVM options for {tgt.alias}:",
                    f"  • Changed: {', '.join(changed)}",
                    f"  • Backups: {', '.join(backups) if backups else '(new file)'}",
                ]
                rplan: Optional[RestartPlan] = plan.payload.get("restart_plan")
                if rplan is not None:
                    rok, rmsg = execute_restart_plan(ctx, tgt, rplan, clean_session)
                    ctx.audit.record(
                        session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                        tool="appserver_set_jvm_option", plan_id=plan.plan_id, summary=plan.summary + " + restart",
                        files_changed=changed, backup_paths=backups, result="ok" if rok else "failed",
                        detail="" if rok else rmsg,
                    )
                    out_lines.append("")
                    out_lines.append(rmsg)
                else:
                    ctx.audit.record(
                        session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                        tool="appserver_set_jvm_option", plan_id=plan.plan_id, summary=plan.summary,
                        files_changed=changed, backup_paths=backups, result="ok",
                    )
                    out_lines.append("ℹ️ A server restart is required for the new JVM options to take effect (run appserver_restart).")
                return "\n".join(out_lines)

            add_opts, rem_opts, val_err = _validate_option_lists(add, remove)
            if val_err:
                return val_err

            edits, perr_msg = adapter.plan_set_jvm_options(ctx, tgt, clean_session, add_opts, rem_opts)
            if perr_msg:
                return perr_msg

            rplan: Optional[RestartPlan] = None
            if restart_now:
                rplan, rerr = adapter.plan_restart(ctx, tgt, clean_session, action="restart")
                if rerr:
                    return rerr

            diff_blocks = [format_unified_diff(ed.path, ed.old_content, ed.new_content) for ed in edits]
            preview_lines = [
                f"📝 JVM Option Change Plan for {tgt.alias} ({tgt.family}, PID {tgt.pid}):",
                f"  • Add: {' '.join(add_opts) or '(none)'}",
                f"  • Remove: {' '.join(rem_opts) or '(none)'}",
                "",
                *diff_blocks,
            ]
            if rplan is not None:
                preview_lines.extend(
                    [
                        "",
                        f"  • Chained restart: {rplan.single_restart_cmd or (rplan.stop_cmd + ' ; ' + rplan.start_cmd)}",
                        f"  • Expected downtime: {rplan.expected_downtime}",
                    ]
                )
            else:
                preview_lines.append("\nℹ️ Note: A restart will be required after applying for the JVM to pick up the new options.")

            plan = ctx.plans.create(
                tool="appserver_set_jvm_option",
                session_name=clean_session,
                target_alias=tgt.alias,
                summary=f"JVM opts add=[{' '.join(add_opts)}] remove=[{' '.join(rem_opts)}]",
                preview_text="\n".join(preview_lines),
                file_hashes={ed.path: ed.sha256_before for ed in edits},
                payload={"edits": edits, "restart_plan": rplan, "add": add_opts, "remove": rem_opts},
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
    async def appserver_restart(
        target: str = "",
        action: str = "restart",
        force: bool = False,
        wait_seconds: int = 180,
        plan_id: str = "",
        confirm: bool = False,
        allow_protected: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Restart, stop, or start a Java application server using a two-step preview -> confirm plan.

        Preview shows exact commands, owner, other JVMs on the host, and recent health signals.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            action: 'restart', 'stop', or 'start' (default: 'restart')
            force: If graceful stop times out, send TERM then KILL to this target's PID (default: False).
                Set it on the preview call; the apply call must use the same value.
            wait_seconds: Timeout for stop exit and healthy startup (default: 180). Taken from the preview.
            plan_id: Plan ID from the preview call
            confirm: Must be True together with plan_id to execute
            allow_protected: Required on protected sessions
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        act = (action or "restart").strip().lower()
        if act not in ("restart", "stop", "start"):
            return f"❌ Invalid action {action!r}. Must be 'restart', 'stop', or 'start'."
        ro_err = check_read_only(ctx.settings, "appserver_restart")
        if ro_err:
            return ro_err
        perr = check_protected(ctx.settings, clean_session, "appserver_restart", allow_protected=allow_protected)
        if perr:
            return perr

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)

            if plan_id:
                if not confirm:
                    return "❌ confirm=true is required to apply a plan."
                # force and wait_seconds come from the approved plan, never from the apply call,
                # so a confirm call cannot escalate a graceful restart into a force kill.
                pending = {p.plan_id: p for p in ctx.plans.list_pending()}
                candidate = pending.get(plan_id.strip())
                if (
                    candidate is not None
                    and candidate.tool == "appserver_restart"
                    and bool(force) != bool(candidate.payload.get("force", False))
                ):
                    return (
                        f"❌ force={bool(force)} differs from approved plan '{candidate.plan_id}' "
                        f"(force={bool(candidate.payload.get('force', False))}). Run appserver_restart without "
                        "plan_id to preview the forced variant and get it approved."
                    )
                plan, verr = ctx.plans.validate(plan_id, "appserver_restart", clean_session, tgt.alias)
                if verr or plan is None:
                    return verr or "❌ Invalid plan."
                rplan: RestartPlan = plan.payload["restart_plan"]
                ok, msg = execute_restart_plan(
                    ctx,
                    tgt,
                    rplan,
                    clean_session,
                    force=bool(plan.payload.get("force", False)),
                    wait_seconds=int(plan.payload.get("wait_seconds", 180)),
                )
                host, ssh_user = ctx.session_meta(clean_session)
                ctx.audit.record(
                    session=clean_session, host=host, ssh_user=ssh_user, target=tgt.alias,
                    tool="appserver_restart", plan_id=plan.plan_id, summary=plan.summary,
                    result="ok" if ok else "failed", detail="" if ok else msg,
                )
                return msg

            rplan, rerr = adapter.plan_restart(ctx, tgt, clean_session, action=act)
            if rerr or rplan is None:
                return rerr or "❌ Could not build restart plan."

            all_targets = ctx.targets.discover(session_name=clean_session, refresh=False)
            others = [f"{t.alias} (PID {t.pid}, {t.family})" for t in all_targets if t.alias != tgt.alias]

            # Last 5 health signals
            logs = adapter.log_files(ctx, tgt, clean_session)
            recent_signals: list[str] = []
            main_log = logs.get("main")
            if main_log:
                w, _ = fetch_log_window(ctx, tgt, "main", main_log, scan_mb=5, since_minutes=60, session_name=clean_session)
                if w is not None:
                    hits, _ = scan_signals(filter_lines_since(w, 60), tgt.family, adapter.startup_markers())
                    for h in hits[:5]:
                        recent_signals.append(f"[{h.id}] {h.count}x — {h.explanation}")

            preview_lines = [
                f"📝 {act.title()} Plan for {tgt.alias} ({tgt.family}, PID {tgt.pid}):",
                f"  • Managed by: {tgt.managed_by} | Run as: {tgt.owner if rplan.run_as_owner else 'root/sudo'}",
                f"  • Expected downtime: {rplan.expected_downtime if act != 'stop' else 'stopped until started'}",
            ]
            if rplan.single_restart_cmd and act == "restart" and not force:
                preview_lines.append(f"  • Command: {rplan.single_restart_cmd}")
            else:
                if act in ("stop", "restart"):
                    preview_lines.append(f"  • Stop command: {rplan.stop_cmd}")
                if act in ("start", "restart"):
                    preview_lines.append(f"  • Start command: {rplan.start_cmd}")
            if rplan.notes:
                preview_lines.append(f"  • Notes: {rplan.notes}")
            wait_s = _clamp(wait_seconds, 5, 600)
            if act in ("stop", "restart"):
                preview_lines.append(
                    f"  • If the process has not exited after {wait_s}s: "
                    + (
                        f"⚠️ FORCE — send TERM, then KILL after 20s, to PID {tgt.pid} only"
                        if force
                        else "stop and report (no force kill)"
                    )
                )
            preview_lines.append(f"  • Other JVMs on host (untouched): {', '.join(others) or 'none'}")
            if recent_signals:
                preview_lines.append("  • Last health signals: " + "; ".join(recent_signals))
            else:
                preview_lines.append("  • Last health signals: none in last 60m")

            plan = ctx.plans.create(
                tool="appserver_restart",
                session_name=clean_session,
                target_alias=tgt.alias,
                summary=f"{act} {tgt.alias} (PID {tgt.pid})" + (" [force]" if force else ""),
                preview_text="\n".join(preview_lines),
                payload={"restart_plan": rplan, "force": bool(force), "wait_seconds": wait_s},
            )
            return ctx.plans.format_preview(plan)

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
    async def appserver_wait_healthy(
        target: str = "",
        timeout_seconds: int = 180,
        session_name: str = "default",
    ) -> str:
        """
        Poll every 3s until the target has a running PID, open listen ports, and a startup marker in its main log.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            timeout_seconds: Maximum wait time in seconds (default: 180)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            _, msg = wait_for_target_healthy(ctx, tgt, clean_session, timeout_seconds=timeout_seconds)
            return msg

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    def appserver_list_plans() -> str:
        """List pending, unexpired two-step confirmation plans."""
        pending = ctx.plans.list_pending()
        if not pending:
            return "ℹ️ No pending plans."
        lines = [f"📋 Pending Plans ({len(pending)}):"]
        for p in pending:
            lines.append(
                f"  • {p.plan_id} | {p.tool} | session={p.session_name} | target={p.target_alias} "
                f"| age={p.age_seconds()}s | {p.summary}"
            )
        return "\n".join(lines)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    def appserver_audit_log(limit: int = 50) -> str:
        """
        Show the newest entries from the local JSONL audit log.

        Args:
            limit: Maximum number of entries to return (default: 50, max: 500)
        """
        entries = ctx.audit.read_recent(limit=limit)
        if not entries:
            return f"ℹ️ Audit log is empty ({ctx.audit.path})."
        lines = [f"📒 Audit Log ({len(entries)} newest entries from {ctx.audit.path}):"]
        for e in entries:
            icon = "✅" if e.get("result") == "ok" else "❌"
            lines.append(
                f"  {icon} {e.get('ts', '?')} | {e.get('session', '?')} ({e.get('host', '?')}) | "
                f"{e.get('target', '?')} | {e.get('tool', '?')} | plan={e.get('plan_id') or '-'} | "
                f"{e.get('summary', '')}"
            )
            if e.get("backup_paths"):
                lines.append(f"      backups: {', '.join(e['backup_paths'])}")
            if e.get("detail") and e.get("result") != "ok":
                lines.append(f"      detail: {e['detail']}")
        return "\n".join(lines)
