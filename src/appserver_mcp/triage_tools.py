"""
CATEGORY 8: Triage helpers (2 tools): turn a stack trace into a debug plan, and
write the incident report at the end.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

import anyio
from mcp.types import ToolAnnotations

from appserver_mcp.jdwp.helper import format_snapshot
from appserver_mcp.jdwp.tools import _get_debug_session
from appserver_mcp.playbooks import match_playbooks
from appserver_mcp.safety import _NAME_RE, _clamp, _guarded, _valid, redact_text
from appserver_mcp.stacktrace import format_chain, parse_stack_trace

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext

MAX_STACK_CHARS = 200_000
MAX_TEXT_FIELD_CHARS = 20_000
REPORT_SNAPSHOTS = 5
REPORT_AUDIT_ENTRIES = 40


def record_snapshots(ctx: "AppContext", dbg: Any, snaps: list[dict[str, Any]]) -> None:
    """Keep delivered snapshots so appserver_incident_report can include them after detach."""
    store = getattr(ctx, "recent_snapshots", None)
    if store is None:
        return
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for snap in snaps:
        store.append(
            {
                "ts": ts,
                "debug_session": dbg.id,
                "session": dbg.ssh_session_name,
                "target": dbg.target_alias,
                "event": snap,
            }
        )


def _check_loaded(dbg: Any, class_name: str) -> str:
    events, err = dbg.send_command("classes", {"pattern": class_name, "limit": 20})
    if err:
        return "check failed"
    ev = next((e for e in events if e.get("event") == "classes"), None)
    items = (ev or {}).get("items", [])
    hit = next((it for it in items if it.get("name") == class_name), None)
    if hit is None:
        return "not loaded yet (the breakpoint will arm when the class loads)"
    return f"loaded ({hit.get('loaders')} class loader(s))"


def register_triage_tools(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register the 2 Category 8 triage tools on `mcp`."""

    @mcp.tool(
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        )
    )
    @_guarded
    async def jdwp_plan_from_stacktrace(
        stack_trace: str,
        debug_session: str = "",
        max_breakpoints: int = 3,
    ) -> str:
        """
        Turn a pasted Java stack trace into a debug plan: exception chain and root cause (follows `Caused by:`),
        ranked snapshot-breakpoint locations in application code, the exception to catch, and the matching playbook prompt.

        Reads nothing remote unless debug_session is given; then it also checks each class is loaded in the target JVM.
        Works without APPSERVER_ENABLE_DEBUG (the plan is still useful for reading code).

        Args:
            stack_trace: The stack trace text (log noise before the first exception line is ignored)
            debug_session: Optional debug session ID from jdwp_attach, to check which classes are loaded
            max_breakpoints: Maximum breakpoint locations to propose (1-10, default: 3)
        """
        if not stack_trace.strip():
            return "❌ stack_trace is empty."
        text = stack_trace[:MAX_STACK_CHARS]
        cap = _clamp(max_breakpoints, 1, 10)
        analysis = parse_stack_trace(text, ctx.settings.app_packages)
        if not analysis.chain:
            return "❌ No Java exception or stack frames found in stack_trace."

        dbg = None
        dbg_note = ""
        if debug_session.strip():
            dbg, derr = _get_debug_session(ctx, debug_session, mutating=False)
            if derr or dbg is None:
                dbg_note = f"⚠️ Class-load check skipped: {derr}"
                dbg = None

        def _work() -> str:
            root = analysis.root
            cands = analysis.candidates(cap)
            out = ["🧭 Debug plan from stack trace", "", "Exception chain:"]
            out += format_chain(analysis)
            if root is not None:
                out += ["", f"Root cause: {root.short}"]

            out += ["", "Snapshot breakpoint candidates (application code, root cause first):"]
            if not cands:
                hint = (
                    "set APPSERVER_APP_PACKAGES to your package prefixes"
                    if not ctx.settings.app_packages
                    else f"no frame with a line number is in {', '.join(ctx.settings.app_packages)}"
                )
                out.append(f"  (none found: {hint}; frames without line numbers cannot take a line breakpoint)")
            for i, c in enumerate(cands, start=1):
                loaded = f" — {_check_loaded(dbg, c.frame.cls)}" if dbg is not None else ""
                out.append(f"  {i}. {c.location}  in {c.frame.method}()  [{c.reason}]{loaded}")
            if dbg_note:
                out.append(f"  {dbg_note}")

            pkg_filter = analysis.package_filter()
            exc_cls = root.exc_class if root is not None and "." in root.exc_class else ""
            out += ["", "Exception to catch:"]
            if exc_cls and pkg_filter:
                out.append(f"  {exc_cls} thrown inside {pkg_filter}")
            elif exc_cls:
                out.append(f"  {exc_cls} (set APPSERVER_APP_PACKAGES so the catch can be limited to your code)")
            else:
                out.append("  (no exception class found)")

            pbs = match_playbooks(analysis.search_text())
            out += ["", "Matching playbook prompt(s):"]
            out += [f"  • {p.prompt} — {p.title}" for p in pbs] or ["  • debug_from_stacktrace (general workflow)"]

            sid = dbg.id if dbg is not None else "<debug_session from jdwp_attach>"
            out += ["", "Suggested calls (snapshot mode never pauses the server):"]
            step = 1
            if dbg is None:
                out.append(f"  {step}. jdwp_status(target=...) → jdwp_enable (preview + approval) if JDWP is off → jdwp_attach(target=...)")
                step += 1
            for c in cands:
                out.append(f"  {step}. jdwp_set_breakpoint(debug_session='{sid}', location='{c.location}', mode='snapshot', hits=3)")
                step += 1
            if exc_cls and pkg_filter:
                out.append(
                    f"  {step}. jdwp_catch_exception(debug_session='{sid}', exception_class='{exc_cls}', "
                    f"package_filter='{pkg_filter}', hits=3)"
                )
                step += 1
            out.append(f"  {step}. jdwp_wait_for_hits(debug_session='{sid}', timeout_seconds=60), then reproduce the request")
            out.append(f"  {step + 1}. jdwp_clear_breakpoint + jdwp_detach, then appserver_incident_report")
            return "\n".join(out)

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
    async def appserver_incident_report(
        target: str = "",
        session_name: str = "default",
        title: str = "",
        stack_trace: str = "",
        root_cause: str = "",
        fix: str = "",
        findings: str = "",
        save: bool = False,
    ) -> str:
        """
        Write a Markdown incident report: target details, the exception chain, snapshots captured by jdwp_wait_for_hits,
        the audited actions taken on this target, your findings, and a cleanup check (open debug sessions, JDWP still enabled).

        Runs no remote changes. All text is redacted. With save=true the report is also written to
        <cache dir>/reports/ on the machine running this MCP server.

        Args:
            target: Target alias or PID (optional if single non-helper JVM)
            session_name: SSH session name (default: 'default')
            title: Report title (default: built from the root cause)
            stack_trace: The original stack trace, if any
            root_cause: Your root-cause statement, based on captured evidence
            fix: The fix or next action you recommend
            findings: Any other findings or notes (Markdown allowed)
            save: Also save the report as a .md file locally (default: False)
        """
        clean_session = _valid(session_name, _NAME_RE, "session_name")

        def _field(value: str) -> str:
            return redact_text(value.strip()[:MAX_TEXT_FIELD_CHARS])

        def _work() -> str:
            now = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
            host, ssh_user = ctx.session_meta(clean_session)

            tgt = None
            tgt_note = ""
            if ctx.targets is not None and ctx.ssh.is_connected(clean_session):
                tgt, terr = ctx.targets.resolve(target, session_name=clean_session)
                if terr:
                    tgt_note = terr
            else:
                tgt_note = f"Session '{clean_session}' is not connected; target details and JDWP status not checked."
            alias = tgt.alias if tgt is not None else (target.strip() or "(not given)")

            analysis = parse_stack_trace(stack_trace[:MAX_STACK_CHARS], ctx.settings.app_packages) if stack_trace.strip() else None
            root = analysis.root if analysis and analysis.chain else None
            heading = _field(title) or (f"{root.exc_class.rsplit('.', 1)[-1]} on {alias}" if root else f"Incident on {alias}")

            md: list[str] = [f"# Incident report: {heading}", ""]
            md.append(f"- **Generated:** {now}")
            md.append(f"- **Host:** {host or '(unknown)'} (SSH user {ssh_user or '?'}, session `{clean_session}`)")
            if tgt is not None:
                md.append(
                    f"- **Target:** `{tgt.alias}` — {tgt.family}, PID {tgt.pid}, owner {tgt.owner}, "
                    f"Java {tgt.java_version or '?'}"
                )
            else:
                md.append(f"- **Target:** `{alias}`" + (f" ({redact_text(tgt_note)})" if tgt_note else ""))

            md += ["", "## Root cause", "", _field(root_cause) or "_Not stated._"]
            md += ["", "## Fix / next action", "", _field(fix) or "_Not stated._"]

            if analysis and analysis.chain:
                md += ["", "## Exception", "", "```text"]
                md += [line.strip() for line in format_chain(analysis)]
                md.append("```")

            snaps = [
                s for s in list(getattr(ctx, "recent_snapshots", []) or [])
                if s.get("session") == clean_session and s.get("target") == alias
            ][-REPORT_SNAPSHOTS:]
            md += ["", "## Live evidence (JDWP snapshots)", ""]
            if snaps:
                for s in snaps:
                    md.append(f"Captured {s['ts']} in debug session `{s['debug_session']}`:")
                    md += ["", "```text", format_snapshot(s["event"], source_roots=ctx.settings.source_roots), "```", ""]
            else:
                md.append("_No snapshots were captured for this target in this MCP server run._")

            entries = [
                e for e in ctx.audit.read_recent(500)
                if e.get("session") == clean_session and e.get("target") in (alias, "")
            ][:REPORT_AUDIT_ENTRIES]
            md += ["", "## Actions taken (audit log)", ""]
            if entries:
                md += ["| Time (UTC) | Tool | Result | Summary |", "| --- | --- | --- | --- |"]
                for e in reversed(entries):
                    summary = str(e.get("summary", "")).replace("|", "\\|").replace("\n", " ")
                    md.append(f"| {e.get('ts', '')} | {e.get('tool', '')} | {e.get('result', '')} | {summary} |")
            else:
                md.append("_No audited actions for this target._")

            if findings.strip():
                md += ["", "## Findings", "", _field(findings)]

            md += ["", "## Cleanup check", ""]
            open_dbg = [
                d for d in ctx.debug_sessions.values()
                if getattr(d, "ssh_session_name", None) == clean_session
                and getattr(d, "target_alias", None) == alias
                and getattr(d, "alive", False)
            ]
            if open_dbg:
                ids = ", ".join(f"`{d.id}`" for d in open_dbg)
                md.append(f"- ⚠️ Debug session(s) still attached: {ids}. Run jdwp_clear_breakpoint and jdwp_detach.")
            else:
                md.append("- ✅ No debug session attached to this target.")
            jd: Optional[Any] = getattr(tgt, "jdwp", None) if tgt is not None else None
            if jd is not None:
                bind = "loopback only" if getattr(jd, "bind", "") == "loopback" else f"bound to {getattr(jd, 'address', '?')}"
                md.append(
                    f"- ⚠️ The JDWP agent is still enabled on port {getattr(jd, 'port', '?')} ({bind}). "
                    "Run jdwp_disable (it needs a restart) when debugging is finished."
                )
            elif tgt is not None:
                md.append("- ✅ JDWP agent is not enabled on the running JVM.")

            report = "\n".join(md) + "\n"
            if save:
                reports_dir = Path(ctx.settings.cache_dir) / "reports"
                reports_dir.mkdir(parents=True, exist_ok=True)
                safe_alias = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in alias)[:60] or "target"
                path = reports_dir / f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{safe_alias}.md"
                path.write_text(report, encoding="utf-8")
                report += f"\n---\n💾 Saved to {path}\n"
            return report

        return await anyio.to_thread.run_sync(_work)
