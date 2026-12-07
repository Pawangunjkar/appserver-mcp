"""
CATEGORY 7: JDWP Remote Debugging (15 tools).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
import secrets
from typing import TYPE_CHECKING, Optional

import anyio
from mcp.types import ToolAnnotations

from appserver_mcp.families import EditOp, RestartPlan, get_adapter
from appserver_mcp.jdwp.helper import (
    MAX_ACTIVE_BREAKPOINTS,
    MAX_DEBUG_SESSIONS,
    DebugSession,
    format_snapshot,
    register_context_for_atexit,
)
from appserver_mcp.jdwp.scripts import (
    choose_free_port,
    jdwp_flag,
    plan_jdwp_disable,
    plan_jdwp_enable,
    pop_websphere_jdwp_token,
    record_websphere_jdwp_token,
)
from appserver_mcp.ops_tools import (
    _current_hashes,
    apply_edits,
    execute_restart_plan,
    format_unified_diff,
)
from appserver_mcp.safety import (
    _CLASS_LOC_RE,
    _CLASS_NAME_RE,
    _NAME_RE,
    _clamp,
    _guarded,
    _valid,
    check_protected,
    check_read_only,
    redact_text,
)

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext


_COND_SYNTAX_RE = re.compile(r"^[A-Za-z0-9_$.]+\s*(?:==|!=)\s*(?:null|'[^']*'|[A-Za-z0-9_.+-]+|\"[^\"]*\")$")
_INSPECT_PATH_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$")


def _require_debug_enabled(ctx: "AppContext") -> Optional[str]:
    if not ctx.settings.enable_debug:
        return (
            "❌ JDWP debugging is disabled (APPSERVER_ENABLE_DEBUG=false). "
            "Set APPSERVER_ENABLE_DEBUG=true on a non-production environment to enable jdwp_* tools."
        )
    return None


def _get_debug_session(
    ctx: "AppContext",
    debug_session: str,
    *,
    mutating: bool = False,
) -> tuple[Optional[DebugSession], Optional[str]]:
    derr = _require_debug_enabled(ctx)
    if derr:
        return None, derr
    dbg = ctx.debug_sessions.get((debug_session or "").strip())
    if dbg is None or not dbg.alive:
        return None, f"❌ Unknown or closed debug_session '{debug_session}'. Call jdwp_attach first."
    perr = check_protected(ctx.settings, dbg.ssh_session_name, "jdwp", is_jdwp=True)
    if perr:
        return None, perr
    if mutating:
        ro = check_read_only(ctx.settings, "jdwp")
        if ro:
            return None, ro
    return dbg, None


def _audit_jdwp(
    ctx: "AppContext",
    ssh_session_name: str,
    target_alias: str,
    tool: str,
    summary: str,
    *,
    plan_id: str = "",
    files_changed: Optional[list[str]] = None,
    backups: Optional[list[str]] = None,
    result: str = "ok",
    detail: str = "",
) -> None:
    host, ssh_user = ctx.session_meta(ssh_session_name)
    ctx.audit.record(
        session=ssh_session_name,
        host=host,
        ssh_user=ssh_user,
        target=target_alias,
        tool=tool,
        plan_id=plan_id,
        summary=summary,
        files_changed=files_changed,
        backup_paths=backups,
        result=result,
        detail=detail,
    )


def register_jdwp_tools(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register all 15 Category 7 JDWP remote debugging tools on `mcp`."""
    register_context_for_atexit(ctx)

    # ============================================================
    # CATEGORY 7: JDWP Remote Debugging (15 tools)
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
    async def jdwp_status(target: str = "", session_name: str = "default") -> str:
        """
        Check JDWP agent status, bind interface, port, attached client connections, and open debug sessions.

        Requires APPSERVER_ENABLE_DEBUG=true and a non-protected session.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        derr = _require_debug_enabled(ctx)
        if derr:
            return derr
        perr = check_protected(ctx.settings, clean_session, "jdwp_status", is_jdwp=True)
        if perr:
            return perr

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."

            open_here = [
                f"{sid} (target={d.target_alias}, alive={d.alive})"
                for sid, d in ctx.debug_sessions.items()
                if d.ssh_session_name == clean_session and d.target_alias == tgt.alias
            ]

            if tgt.jdwp is None:
                return (
                    f"🔌 JDWP Status for {tgt.alias} (PID {tgt.pid}): OFF\n"
                    f"  • Open debug sessions here: {', '.join(open_here) or 'none'}\n"
                    "  • Next: call jdwp_enable(target=...) to add loopback-only JDWP."
                )

            attached_now = "unknown"
            if tgt.jdwp.port > 0:
                ss_res = ctx.remote.run(
                    f"ss -tnpH 2>/dev/null | grep -E ':{int(tgt.jdwp.port)}\\b' | grep -i ESTAB || true",
                    session_name=clean_session,
                    timeout=10,
                )
                if ss_res.ok:
                    attached_now = "yes (ESTABLISHED connection)" if ss_res.stdout.strip() else "no"

            lines = [
                f"🔌 JDWP Status for {tgt.alias} (PID {tgt.pid}): ENABLED",
                f"  • Address: {tgt.jdwp.address} (port {tgt.jdwp.port}, bind={tgt.jdwp.bind})",
                f"  • Suspend on start: {tgt.jdwp.suspend} | Source: {tgt.jdwp.source}",
                f"  • Debugger currently attached: {attached_now}",
                f"  • Open debug sessions here: {', '.join(open_here) or 'none'}",
            ]
            if tgt.jdwp.bind == "all":
                lines.append(
                    f"  ⚠️ JDWP is reachable from the network on port {tgt.jdwp.port}. "
                    "Anyone who can reach it can run code in this JVM. Use jdwp_disable or rebind to 127.0.0.1."
                )
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_enable(
        target: str = "",
        port: int = 0,
        plan_id: str = "",
        confirm: bool = False,
        restart_now: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Enable loopback-only JDWP (`127.0.0.1:<port>`, `suspend=n`) in startup config via preview -> confirm plan.

        Refuses if JDWP is already configured anywhere on the target, on protected sessions,
        or in read-only mode.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            port: JDWP port (0 = auto-pick first free port in 5005-5099)
            plan_id: Plan ID from the preview call
            confirm: Must be True together with plan_id to apply
            restart_now: Chain a server restart into the same plan (default: False)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        derr = _require_debug_enabled(ctx)
        if derr:
            return derr
        perr = check_protected(ctx.settings, clean_session, "jdwp_enable", is_jdwp=True)
        if perr:
            return perr
        ro = check_read_only(ctx.settings, "jdwp_enable")
        if ro:
            return ro

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)

            if plan_id:
                if not confirm:
                    return "❌ confirm=true is required to apply a plan."
                pending = {p.plan_id: p for p in ctx.plans.list_pending()}
                cand = pending.get(plan_id.strip())
                cur_hashes = _current_hashes(ctx, tgt, cand.payload.get("edits", []), clean_session) if cand else {}
                plan, verr = ctx.plans.validate(
                    plan_id, "jdwp_enable", clean_session, tgt.alias, current_hashes=cur_hashes
                )
                if verr or plan is None:
                    return verr or "❌ Invalid plan."

                edits: list[EditOp] = plan.payload["edits"]
                changed, backups, aerr = apply_edits(ctx, tgt, edits, clean_session)
                if aerr:
                    _audit_jdwp(
                        ctx, clean_session, tgt.alias, "jdwp_enable", plan.summary,
                        plan_id=plan.plan_id, files_changed=changed, backups=backups, result="failed", detail=aerr,
                    )
                    return aerr

                if tgt.family == "websphere":
                    host, _ = ctx.session_meta(clean_session)
                    record_websphere_jdwp_token(ctx, host, tgt, plan.payload["flag"])

                out = [
                    f"✅ Loopback JDWP enabled in config for {tgt.alias} (port {plan.payload['port']}):",
                    f"  • Changed: {', '.join(changed)}",
                    f"  • Backups: {', '.join(backups) if backups else '(new file)'}",
                ]
                rplan: Optional[RestartPlan] = plan.payload.get("restart_plan")
                if rplan is not None:
                    rok, rmsg = execute_restart_plan(ctx, tgt, rplan, clean_session)
                    _audit_jdwp(
                        ctx, clean_session, tgt.alias, "jdwp_enable", plan.summary + " + restart",
                        plan_id=plan.plan_id, files_changed=changed, backups=backups,
                        result="ok" if rok else "failed", detail="" if rok else rmsg,
                    )
                    out.append("")
                    out.append(rmsg)
                else:
                    _audit_jdwp(
                        ctx, clean_session, tgt.alias, "jdwp_enable", plan.summary,
                        plan_id=plan.plan_id, files_changed=changed, backups=backups, result="ok",
                    )
                    out.append("ℹ️ Restart the server (appserver_restart) before calling jdwp_attach.")
                return "\n".join(out)

            chosen_port, perr_port = choose_free_port(ctx, tgt, clean_session, requested_port=port)
            if perr_port:
                return perr_port

            edits, eerr = plan_jdwp_enable(ctx, tgt, clean_session, chosen_port)
            if eerr:
                return eerr

            rplan: Optional[RestartPlan] = None
            if restart_now:
                rplan, rerr = adapter.plan_restart(ctx, tgt, clean_session, action="restart")
                if rerr:
                    return rerr

            flag = jdwp_flag(chosen_port)
            diffs = [format_unified_diff(ed.path, ed.old_content, ed.new_content) for ed in edits]
            preview = [
                f"📝 Enable JDWP Plan for {tgt.alias} ({tgt.family}, PID {tgt.pid}):",
                f"  • Flag: {flag}",
                "  ⚠️ SECURITY NOTE: JDWP has NO authentication. This server binds 127.0.0.1 only and connects via SSH tunnel.",
                "",
                *diffs,
            ]
            if rplan is not None:
                preview.append(f"\n  • Chained restart: {rplan.single_restart_cmd or (rplan.stop_cmd + ' ; ' + rplan.start_cmd)}")
            else:
                preview.append("\nℹ️ A server restart is required for the JDWP agent to listen.")

            plan = ctx.plans.create(
                tool="jdwp_enable",
                session_name=clean_session,
                target_alias=tgt.alias,
                summary=f"Enable JDWP 127.0.0.1:{chosen_port}",
                preview_text="\n".join(preview),
                file_hashes={ed.path: ed.sha256_before for ed in edits},
                payload={"edits": edits, "port": chosen_port, "flag": flag, "restart_plan": rplan},
            )
            return ctx.plans.format_preview(plan)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_disable(
        target: str = "",
        plan_id: str = "",
        confirm: bool = False,
        restart_now: bool = False,
        session_name: str = "default",
    ) -> str:
        """
        Remove the JDWP configuration added by appserver-mcp using a two-step preview -> confirm plan.

        Refuses to edit JDWP flags that were configured externally without an appserver-mcp marker.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            plan_id: Plan ID from the preview call
            confirm: Must be True together with plan_id to apply
            restart_now: Chain a server restart into the same plan (default: False)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        derr = _require_debug_enabled(ctx)
        if derr:
            return derr
        perr = check_protected(ctx.settings, clean_session, "jdwp_disable", is_jdwp=True)
        if perr:
            return perr
        ro = check_read_only(ctx.settings, "jdwp_disable")
        if ro:
            return ro

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            adapter = get_adapter(tgt.family)

            if plan_id:
                if not confirm:
                    return "❌ confirm=true is required to apply a plan."
                pending = {p.plan_id: p for p in ctx.plans.list_pending()}
                cand = pending.get(plan_id.strip())
                cur_hashes = _current_hashes(ctx, tgt, cand.payload.get("edits", []), clean_session) if cand else {}
                plan, verr = ctx.plans.validate(
                    plan_id, "jdwp_disable", clean_session, tgt.alias, current_hashes=cur_hashes
                )
                if verr or plan is None:
                    return verr or "❌ Invalid plan."

                edits: list[EditOp] = plan.payload["edits"]
                changed, backups, aerr = apply_edits(ctx, tgt, edits, clean_session)
                if aerr:
                    _audit_jdwp(
                        ctx, clean_session, tgt.alias, "jdwp_disable", plan.summary,
                        plan_id=plan.plan_id, files_changed=changed, backups=backups, result="failed", detail=aerr,
                    )
                    return aerr
                if tgt.family == "websphere":
                    host, _ = ctx.session_meta(clean_session)
                    pop_websphere_jdwp_token(ctx, host, tgt, remove_entry=True)

                out = [
                    f"✅ Removed appserver-mcp JDWP configuration for {tgt.alias}:",
                    f"  • Changed: {', '.join(changed)}",
                    f"  • Backups: {', '.join(backups) if backups else '(none)'}",
                ]
                rplan: Optional[RestartPlan] = plan.payload.get("restart_plan")
                if rplan is not None:
                    rok, rmsg = execute_restart_plan(ctx, tgt, rplan, clean_session)
                    _audit_jdwp(
                        ctx, clean_session, tgt.alias, "jdwp_disable", plan.summary + " + restart",
                        plan_id=plan.plan_id, files_changed=changed, backups=backups,
                        result="ok" if rok else "failed", detail="" if rok else rmsg,
                    )
                    out.append("")
                    out.append(rmsg)
                else:
                    _audit_jdwp(
                        ctx, clean_session, tgt.alias, "jdwp_disable", plan.summary,
                        plan_id=plan.plan_id, files_changed=changed, backups=backups, result="ok",
                    )
                    out.append("ℹ️ Restart the server so the JVM stops listening on the JDWP port.")
                return "\n".join(out)

            edits, derr_plan = plan_jdwp_disable(ctx, tgt, clean_session)
            if derr_plan:
                return derr_plan

            rplan: Optional[RestartPlan] = None
            if restart_now:
                rplan, rerr = adapter.plan_restart(ctx, tgt, clean_session, action="restart")
                if rerr:
                    return rerr

            diffs = [format_unified_diff(ed.path, ed.old_content, ed.new_content) for ed in edits]
            preview = [
                f"📝 Disable JDWP Plan for {tgt.alias} ({tgt.family}, PID {tgt.pid}):",
                "",
                *diffs,
            ]
            if rplan is not None:
                preview.append(f"\n  • Chained restart: {rplan.single_restart_cmd or (rplan.stop_cmd + ' ; ' + rplan.start_cmd)}")

            plan = ctx.plans.create(
                tool="jdwp_disable",
                session_name=clean_session,
                target_alias=tgt.alias,
                summary=f"Disable JDWP on {tgt.alias}",
                preview_text="\n".join(preview),
                file_hashes={ed.path: ed.sha256_before for ed in edits},
                payload={"edits": edits, "restart_plan": rplan},
            )
            return ctx.plans.format_preview(plan)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_attach(target: str = "", session_name: str = "default") -> str:
        """
        Attach to a target JVM's JDWP port through an SSH tunnel to 127.0.0.1.

        Refuses if JDWP is not enabled, if another debugger is already connected, or if
        APPSERVER_ENABLE_DEBUG is false.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")
        derr = _require_debug_enabled(ctx)
        if derr:
            return derr
        perr = check_protected(ctx.settings, clean_session, "jdwp_attach", is_jdwp=True)
        if perr:
            return perr
        ro = check_read_only(ctx.settings, "jdwp_attach")
        if ro:
            return ro

        if len([d for d in ctx.debug_sessions.values() if d.alive]) >= MAX_DEBUG_SESSIONS:
            return f"❌ Maximum {MAX_DEBUG_SESSIONS} concurrent debug sessions reached. Detach an existing session with jdwp_detach."

        def _work() -> str:
            tgt, err = ctx.targets.resolve(target, session_name=clean_session)
            if err or tgt is None:
                return err or "❌ Target not found."
            if tgt.jdwp is None or tgt.jdwp.port <= 0:
                return f"❌ JDWP is not enabled on {tgt.alias}. Run jdwp_enable and restart first."

            ss_res = ctx.remote.run(
                f"ss -tnpH 2>/dev/null | grep -E ':{int(tgt.jdwp.port)}\\b' | grep -i ESTAB || true",
                session_name=clean_session,
                timeout=10,
            )
            if ss_res.ok and ss_res.stdout.strip():
                return f"❌ Another debugger appears to be attached to {tgt.alias} on port {tgt.jdwp.port} (JDWP allows only one client)."

            dbg_id = "dbg-" + secrets.token_hex(3)
            dbg = DebugSession(
                debug_session_id=dbg_id,
                ssh_session_name=clean_session,
                target_alias=tgt.alias,
                ctx=ctx,
                remote_jdwp_port=tgt.jdwp.port,
            )
            ok, msg = dbg.start()
            if not ok:
                _audit_jdwp(ctx, clean_session, tgt.alias, "jdwp_attach", f"attach port {tgt.jdwp.port}", result="failed", detail=msg)
                return msg

            ctx.debug_sessions[dbg_id] = dbg
            _audit_jdwp(ctx, clean_session, tgt.alias, "jdwp_attach", f"attached {dbg_id} to 127.0.0.1:{tgt.jdwp.port}", result="ok")

            lines = [
                f"✅ Attached to {tgt.alias} via SSH tunnel!",
                f"  • debug_session: `{dbg_id}`",
                f"  • Target VM: {dbg.vm_name} ({dbg.vm_version})",
                f"  • Threads: {dbg.initial_threads}",
            ]
            if tgt.jdwp.suspend:
                lines.append("  ⚠️ Note: target JVM was started with suspend=y; attaching allows it to proceed.")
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
    async def jdwp_detach(debug_session: str = "") -> str:
        """
        Detach one or all JDWP debug sessions, clearing breakpoints, resuming any held thread, and closing tunnels.

        Args:
            debug_session: Specific debug_session id (empty = detach all sessions)
        """
        derr = _require_debug_enabled(ctx)
        if derr:
            return derr

        def _work() -> str:
            if not debug_session.strip():
                ids = list(ctx.debug_sessions.keys())
                if not ids:
                    return "ℹ️ No open JDWP debug sessions."
                for sid in ids:
                    dbg = ctx.debug_sessions.pop(sid, None)
                    if dbg is not None:
                        dbg.close()
                        _audit_jdwp(ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_detach", f"detached {sid}")
                return f"✅ Detached {len(ids)} JDWP session(s): {', '.join(ids)}"

            dbg = ctx.debug_sessions.pop(debug_session.strip(), None)
            if dbg is None:
                return f"⚠️ No active debug session named '{debug_session}'."
            dbg.close()
            _audit_jdwp(ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_detach", f"detached {dbg.id}")
            return f"✅ Detached JDWP session '{dbg.id}' ({dbg.target_alias})."

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_set_breakpoint(
        debug_session: str,
        location: str,
        mode: str = "snapshot",
        condition: str = "",
        hits: int = 1,
        expires_seconds: int = 600,
        stack_depth: int = 10,
        object_depth: int = 1,
    ) -> str:
        """
        Set a snapshot (default, capture-and-resume) or suspend breakpoint at `Class:line`.

        Args:
            debug_session: Debug session ID from jdwp_attach
            location: `fully.qualified.Class:line` (inner classes use `Outer$Inner`)
            mode: 'snapshot' (default, immediately resumes) or 'suspend' (needs APPSERVER_ALLOW_SUSPEND=true)
            condition: Optional simple filter (`name==literal`, `name!=literal`, `name==null`, `name!=null`)
            hits: Max captures before auto-removing (1-50, default: 1)
            expires_seconds: Auto-expire after N seconds (10-3600, default: 600)
            stack_depth: Stack frames per snapshot (1-30, default: 10)
            object_depth: Nested object field depth (0-3, default: 1)
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=True)
        if err or dbg is None:
            return err or "❌ Invalid debug session."

        loc_clean = _valid(location, _CLASS_LOC_RE, "location (expected Class:line)")
        cls_name, line_str = loc_clean.rsplit(":", 1)
        line_num = int(line_str)
        if line_num < 1:
            return "❌ Line number must be >= 1."
        if mode not in ("snapshot", "suspend"):
            return "❌ mode must be 'snapshot' or 'suspend'."
        if mode == "suspend" and not ctx.settings.allow_suspend:
            return "❌ Suspend-mode breakpoints require APPSERVER_ALLOW_SUSPEND=true. Use mode='snapshot' instead."
        if condition.strip() and not _COND_SYNTAX_RE.fullmatch(condition.strip()):
            return "❌ Invalid condition. Supported: name==literal, name!=literal, name==null, name!=null (local or this.field)."

        # Enforce max 20 active breakpoints
        lst_evs, _ = dbg.send_command("list")
        active = next((len(e.get("breakpoints", [])) for e in lst_evs if e.get("event") == "list"), 0)
        if active >= MAX_ACTIVE_BREAKPOINTS:
            return f"❌ Maximum {MAX_ACTIVE_BREAKPOINTS} active breakpoints reached on {dbg.id}. Clear one first."

        params = {
            "class": cls_name,
            "line": line_num,
            "mode": mode,
            "cond": condition.strip(),
            "hits": _clamp(hits, 1, 50),
            "expires": _clamp(expires_seconds, 10, 3600),
            "depth": _clamp(stack_depth, 1, 30),
            "objdepth": _clamp(object_depth, 0, 3),
        }

        def _work() -> str:
            events, serr = dbg.send_command("break", params)
            if serr:
                return serr
            err_ev = next((e for e in events if e.get("event") == "error"), None)
            if err_ev:
                return f"❌ Breakpoint error: {err_ev.get('detail')}"
            bp_ev = next((e for e in events if e.get("event") == "breakpoint"), None)
            if not bp_ev:
                return "❌ Unexpected response setting breakpoint."
            _audit_jdwp(
                ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_set_breakpoint",
                f"{loc_clean} mode={mode} bp={bp_ev.get('bp_id')}",
            )
            return (
                f"✅ Breakpoint armed ({bp_ev.get('bp_id')}):\n"
                f"  • Location: {loc_clean}\n"
                f"  • Mode: {mode} | Armed locations: {bp_ev.get('armed')} | Pending class load: {bp_ev.get('pending')}"
            )

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_catch_exception(
        debug_session: str,
        exception_class: str,
        package_filter: str = "",
        caught: bool = True,
        uncaught: bool = True,
        hits: int = 1,
        expires_seconds: int = 600,
    ) -> str:
        """
        Capture snapshot breakpoints when `exception_class` is thrown inside `package_filter` (snapshot mode only).

        Args:
            debug_session: Debug session ID from jdwp_attach
            exception_class: Fully qualified exception class (e.g., 'java.lang.NullPointerException')
            package_filter: Comma-separated package prefixes (defaults to APPSERVER_APP_PACKAGES; one must be set)
            caught: Capture caught exceptions (default: True)
            uncaught: Capture uncaught exceptions (default: True)
            hits: Max captures (1-50, default: 1)
            expires_seconds: Expiry in seconds (10-3600, default: 600)
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=True)
        if err or dbg is None:
            return err or "❌ Invalid debug session."

        exc_cls = _valid(exception_class, _CLASS_NAME_RE, "exception_class")
        eff_filter = package_filter.strip() or ",".join(ctx.settings.app_packages)
        if not eff_filter:
            return (
                "❌ package_filter (or APPSERVER_APP_PACKAGES) is required for jdwp_catch_exception "
                "to avoid flooding the target JVM with container exceptions."
            )

        lst_evs, _ = dbg.send_command("list")
        active = next((len(e.get("breakpoints", [])) for e in lst_evs if e.get("event") == "list"), 0)
        if active >= MAX_ACTIVE_BREAKPOINTS:
            return f"❌ Maximum {MAX_ACTIVE_BREAKPOINTS} active breakpoints reached on {dbg.id}."

        params = {
            "class": exc_cls,
            "filter": eff_filter,
            "caught": "true" if caught else "false",
            "uncaught": "true" if uncaught else "false",
            "hits": _clamp(hits, 1, 50),
            "expires": _clamp(expires_seconds, 10, 3600),
        }

        def _work() -> str:
            events, serr = dbg.send_command("catch", params)
            if serr:
                return serr
            err_ev = next((e for e in events if e.get("event") == "error"), None)
            if err_ev:
                return f"❌ Exception catch error: {err_ev.get('detail')}"
            cev = next((e for e in events if e.get("event") == "catch"), None)
            if not cev:
                return "❌ Unexpected response setting exception catch."
            _audit_jdwp(
                ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_catch_exception",
                f"catch {exc_cls} filter={eff_filter} bp={cev.get('bp_id')}",
            )
            return (
                f"✅ Exception snapshot catch armed ({cev.get('bp_id')}):\n"
                f"  • Exception: {exc_cls} (caught={caught}, uncaught={uncaught})\n"
                f"  • Package filter: {eff_filter} | Armed: {cev.get('armed')} | Pending: {cev.get('pending')}"
            )

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_wait_for_hits(
        debug_session: str,
        timeout_seconds: int = 30,
        max_hits: int = 5,
    ) -> str:
        """
        Wait for and return captured breakpoint/exception snapshots (redacted, max 120s).

        Includes ±3 source lines around frame 0 when matching Java sources exist under APPSERVER_SOURCE_ROOTS.

        Args:
            debug_session: Debug session ID from jdwp_attach
            timeout_seconds: Max seconds to wait (0-120, default: 30)
            max_hits: Maximum snapshots to return (1-50, default: 5)
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=False)
        if err or dbg is None:
            return err or "❌ Invalid debug session."

        wait_s = _clamp(timeout_seconds, 0, 120)
        cap = _clamp(max_hits, 1, 50)

        def _work() -> str:
            snaps = dbg.wait_for_hits(timeout_seconds=wait_s, max_hits=cap)
            from appserver_mcp.triage_tools import record_snapshots

            record_snapshots(ctx, dbg, snaps)
            notices = list(dbg.async_notices)
            dbg.async_notices.clear()
            if not snaps:
                msg = f"ℹ️ No breakpoint hits arrived within {wait_s}s on {dbg.id}."
                if notices:
                    msg += "\n" + "\n".join(notices)
                return msg

            parts = [format_snapshot(s, source_roots=ctx.settings.source_roots) for s in snaps]
            if dbg.dropped_hits:
                parts.append(f"⚠️ Dropped {dbg.dropped_hits} older hit(s) due to 500-hit buffer limit.")
            if notices:
                parts.extend(notices)
            return "\n\n".join(parts)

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
    async def jdwp_list_breakpoints(debug_session: str) -> str:
        """
        List active and pending breakpoints/exception catches on a debug session.

        Args:
            debug_session: Debug session ID from jdwp_attach
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=False)
        if err or dbg is None:
            return err or "❌ Invalid debug session."

        def _work() -> str:
            events, serr = dbg.send_command("list")
            if serr:
                return serr
            lev = next((e for e in events if e.get("event") == "list"), None)
            bps = (lev or {}).get("breakpoints", [])
            if not bps:
                return f"ℹ️ No active breakpoints on {dbg.id}."
            lines = [f"📌 Active Breakpoints on {dbg.id} ({len(bps)}):"]
            for b in bps:
                loc = f"{b.get('class')}:{b.get('line')}" if b.get("kind") == "break" else f"catch:{b.get('class')}"
                cond = f" if ({b.get('condition')})" if b.get("condition") else ""
                lines.append(
                    f"  • {b.get('bp_id')} | {loc}{cond} | mode={b.get('mode')} | "
                    f"hits={b.get('hits')}/{b.get('max_hits')} | expires_in={b.get('expires_in')}s | "
                    f"armed={b.get('armed')} pending={b.get('pending')}"
                )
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
    async def jdwp_clear_breakpoint(debug_session: str, breakpoint_id: str = "") -> str:
        """
        Clear one breakpoint by ID, or all breakpoints when `breakpoint_id` is empty.

        Args:
            debug_session: Debug session ID from jdwp_attach
            breakpoint_id: Specific bp_id (empty = clear all)
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=True)
        if err or dbg is None:
            return err or "❌ Invalid debug session."
        target_bp = breakpoint_id.strip() or "all"

        def _work() -> str:
            events, serr = dbg.send_command("clear", {"bp_id": target_bp})
            if serr:
                return serr
            err_ev = next((e for e in events if e.get("event") == "error"), None)
            if err_ev:
                return f"❌ {err_ev.get('detail')}"
            cev = next((e for e in events if e.get("event") == "cleared"), None)
            cnt = (cev or {}).get("count", 0)
            _audit_jdwp(ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_clear_breakpoint", f"clear {target_bp} (count={cnt})")
            return f"✅ Cleared {cnt} breakpoint(s) on {dbg.id}."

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
    async def jdwp_find_classes(debug_session: str, pattern: str, limit: int = 100) -> str:
        """
        Search loaded classes in the target JVM matching `pattern`, showing classloader counts.

        Args:
            debug_session: Debug session ID from jdwp_attach
            pattern: Substring to match against fully qualified class names
            limit: Maximum classes to return (1-500, default: 100)
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=False)
        if err or dbg is None:
            return err or "❌ Invalid debug session."
        cap = _clamp(limit, 1, 500)

        def _work() -> str:
            events, serr = dbg.send_command("classes", {"pattern": pattern.strip(), "limit": cap})
            if serr:
                return serr
            cev = next((e for e in events if e.get("event") == "classes"), None)
            if not cev:
                return "❌ Unexpected response from classes command."
            items = cev.get("items", [])
            total = cev.get("total", len(items))
            if not items:
                return f"ℹ️ No loaded classes matching {pattern!r}."
            lines = [f"🔍 Loaded Classes matching {pattern!r} (showing {len(items)} of {total}):"]
            for it in items:
                lines.append(f"  • {it.get('name')} (loaders: {it.get('loaders')})")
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
    async def jdwp_threads(debug_session: str) -> str:
        """
        List live threads in the attached JVM with status, group, and suspended-by-us flag.

        Args:
            debug_session: Debug session ID from jdwp_attach
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=False)
        if err or dbg is None:
            return err or "❌ Invalid debug session."

        def _work() -> str:
            events, serr = dbg.send_command("threads")
            if serr:
                return serr
            tev = next((e for e in events if e.get("event") == "threads"), None)
            items = (tev or {}).get("items", [])
            lines = [f"🧵 Target JVM Threads ({len(items)}):"]
            for it in items:
                mark = " ⏸️ [SUSPENDED BY US]" if it.get("suspended_by_us") else (" (suspended)" if it.get("suspended") else "")
                lines.append(f"  • {redact_text(str(it.get('name', '?')))} [{it.get('status')}] group={it.get('group')}{mark}")
            return "\n".join(lines)

        return await anyio.to_thread.run_sync(_work)

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        )
    )
    @_guarded
    async def jdwp_step(debug_session: str, kind: str = "over") -> str:
        """
        Step the thread currently suspended by a suspend-mode breakpoint (`APPSERVER_ALLOW_SUSPEND=true`).

        Args:
            debug_session: Debug session ID from jdwp_attach
            kind: 'over', 'into', or 'out' (default: 'over')
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=True)
        if err or dbg is None:
            return err or "❌ Invalid debug session."
        if not ctx.settings.allow_suspend:
            return "❌ Suspend mode / stepping requires APPSERVER_ALLOW_SUSPEND=true."
        if kind not in ("over", "into", "out"):
            return "❌ kind must be 'over', 'into', or 'out'."

        def _work() -> str:
            events, serr = dbg.send_command("step", {"kind": kind}, timeout=20.0)
            if serr:
                return serr
            err_ev = next((e for e in events if e.get("event") == "error"), None)
            if err_ev:
                return f"❌ Step failed: {err_ev.get('detail')}"
            sev = next((e for e in events if e.get("event") == "step"), None)
            if not sev:
                return "❌ Unexpected response from step."
            _audit_jdwp(ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_step", f"step {kind}")
            return format_snapshot(sev, source_roots=ctx.settings.source_roots)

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
    async def jdwp_inspect(debug_session: str, path: str, frame: int = 0) -> str:
        """
        Inspect a local variable or `this.field` path on a suspended thread (never invokes methods).

        Args:
            debug_session: Debug session ID from jdwp_attach
            path: Local or field path, e.g. 'order', 'order.customer.id', or 'this.items'
            frame: Stack frame index (default: 0)
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=False)
        if err or dbg is None:
            return err or "❌ Invalid debug session."
        if not ctx.settings.allow_suspend:
            return "❌ jdwp_inspect requires a suspended thread (APPSERVER_ALLOW_SUSPEND=true)."
        clean_path = _valid(path, _INSPECT_PATH_RE, "inspect path")
        frame_idx = _clamp(frame, 0, 50)

        def _work() -> str:
            events, serr = dbg.send_command("inspect", {"path": clean_path, "frame": frame_idx})
            if serr:
                return serr
            err_ev = next((e for e in events if e.get("event") == "error"), None)
            if err_ev:
                return f"❌ Inspect failed: {err_ev.get('detail')}"
            iev = next((e for e in events if e.get("event") == "inspect"), None)
            if not iev:
                return "❌ Unexpected response from inspect."
            _audit_jdwp(ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_inspect", f"inspect {clean_path} frame={frame_idx}")
            import json
            from appserver_mcp.safety import redact_pairs

            leaf = clean_path.rsplit(".", 1)[-1]
            val = iev.get("value")
            if redact_pairs(leaf, "x") == "***":
                val = "***"
            elif isinstance(val, str):
                val = redact_pairs(leaf, val)
            return f"🔎 {clean_path} (frame {frame_idx}) = {json.dumps(val, ensure_ascii=False)}"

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
    async def jdwp_resume(debug_session: str) -> str:
        """
        Resume the thread currently suspended by this debug session.

        Args:
            debug_session: Debug session ID from jdwp_attach
        """
        dbg, err = _get_debug_session(ctx, debug_session, mutating=True)
        if err or dbg is None:
            return err or "❌ Invalid debug session."

        def _work() -> str:
            events, serr = dbg.send_command("resume")
            if serr:
                return serr
            rev = next((e for e in events if e.get("event") == "resume"), None)
            _audit_jdwp(ctx, dbg.ssh_session_name, dbg.target_alias, "jdwp_resume", f"resumed {(rev or {}).get('thread', '')}")
            if rev and rev.get("thread"):
                return f"✅ Resumed thread '{rev['thread']}' on {dbg.id}."
            return f"ℹ️ No suspended thread to resume on {dbg.id}."

        return await anyio.to_thread.run_sync(_work)
