"""
MCP Prompts: 3 guided triage workflows, 4 debugging playbooks, and the
stack-trace-to-incident-report workflow.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from appserver_mcp.playbooks import PLAYBOOKS, Playbook, render_playbook

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext


def _register_playbook(mcp: "FastMCP", pb: Playbook) -> None:
    def _prompt(target: str = "", session_name: str = "default", stack_trace: str = "") -> str:
        return render_playbook(pb, target, session_name, stack_trace)

    mcp.prompt(
        name=pb.prompt,
        description=f"Playbook: {pb.title}. Triggers: {', '.join(pb.triggers)}.",
    )(_prompt)


def register_prompts(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register the 8 MCP prompts on `mcp`."""
    for pb in PLAYBOOKS:
        _register_playbook(mcp, pb)

    @mcp.prompt()
    def debug_from_stacktrace(stack_trace: str, target: str = "", session_name: str = "default") -> str:
        """Full workflow: evidence, breakpoint plan from a stack trace, snapshot capture, diagnosis, cleanup and incident report."""
        tgt = repr(target) if target else "<target>"
        sess = repr(session_name)
        return (
            f"Debug this Java exception on target {tgt} (session {sess}). Read-only steps first; "
            "every change needs a preview and the user's approval.\n\n"
            "```\n" + stack_trace.strip()[:8000] + "\n```\n\n"
            f"1. Plan: jdwp_plan_from_stacktrace(stack_trace=<the trace above>). It gives the root cause, "
            "the ranked breakpoint locations, the exception to catch, and the matching playbook prompt. Follow that playbook's rules.\n"
            f"2. Evidence: appserver_exception_summary(target={tgt}, session_name={sess}) for count and first/last seen; "
            f"appserver_health_signals(target={tgt}, session_name={sess}); appserver_list_deployments(target={tgt}, session_name={sess}) "
            "to see whether it started after a deployment. If the evidence already explains the bug, stop here and report.\n"
            f"3. JDWP: jdwp_status(target={tgt}, session_name={sess}). If it is off, jdwp_enable gives a preview and plan_id; "
            "show it, apply only after approval, and restart only with appserver_restart's own approved plan.\n"
            f"4. Capture: jdwp_attach(target={tgt}, session_name={sess}); call jdwp_plan_from_stacktrace again with "
            "debug_session to check the classes are loaded; set the snapshot breakpoints and the exception catch it lists; "
            "jdwp_wait_for_hits(debug_session=..., timeout_seconds=60). Ask the user to reproduce the request if nothing arrives.\n"
            "5. Diagnose from captured values only: name the bad value, where it came from, and the fix. "
            "Say which conclusions are confirmed by a snapshot and which are inferred.\n"
            "6. Clean up: jdwp_clear_breakpoint, jdwp_detach, and offer jdwp_disable (it needs a restart, so ask).\n"
            f"7. Report: appserver_incident_report(target={tgt}, session_name={sess}, stack_trace=<the trace>, "
            "root_cause=..., fix=..., findings=..., save=true)."
        )


    @mcp.prompt()
    def triage_slow_or_hung_server(target: str, session_name: str = "default") -> str:
        """Guide the agent through diagnosing a slow or hung Java app server without mutating state."""
        return (
            f"Investigate slow or hung server '{target}' on session '{session_name}' using read-only diagnostics first:\n"
            f"1. Call appserver_health_signals(target='{target}', session_name='{session_name}') to check stuck threads, OOMs, pool exhaustion, and restarts.\n"
            f"2. Call jvm_hot_threads(target='{target}', session_name='{session_name}') to measure per-thread CPU usage.\n"
            f"3. Call jvm_thread_dump(target='{target}', session_name='{session_name}') to inspect deadlocks, lock contention, and thread-pool saturation.\n"
            f"4. Call jvm_gc_stats(target='{target}', session_name='{session_name}') and appserver_datasources(target='{target}', session_name='{session_name}') if GC or pool pressure appears.\n"
            "5. Summarize the root cause with concrete evidence (thread names, stack frames, signals, metrics). "
            "Do NOT make configuration changes or restart the server without generating a plan and getting explicit user approval."
        )

    @mcp.prompt()
    def triage_exception(target: str, exception_text: str, session_name: str = "default") -> str:
        """Guide the agent through triaging a recurring exception and correlating with deployments/restarts."""
        debug_note = (
            "If further live runtime data is required and the session is not protected, you may suggest a snapshot breakpoint at the first application frame."
            if ctx.settings.enable_debug
            else "Note: JDWP debugging is currently disabled (APPSERVER_ENABLE_DEBUG=false); do not propose jdwp_* calls unless enabled."
        )
        return (
            f"Triage exception matching {exception_text!r} on target '{target}' (session '{session_name}'):\n"
            f"1. Call appserver_exception_summary(target='{target}', session_name='{session_name}') and appserver_search_log(target='{target}', pattern={exception_text!r}, session_name='{session_name}').\n"
            "2. Note occurrence count, first/last seen timestamps, root cause class, and first application frame.\n"
            f"3. Correlate with appserver_list_deployments(target='{target}', session_name='{session_name}') and appserver_health_signals(target='{target}', session_name='{session_name}') for recent deployments or restarts.\n"
            f"4. {debug_note}"
        )

    @mcp.prompt()
    def safe_remote_debug(target: str, location: str, session_name: str = "default") -> str:
        """Guide the agent through safe, loopback-only snapshot remote debugging."""
        return (
            f"Safely snapshot-debug '{location}' on target '{target}' (session '{session_name}'):\n"
            f"1. Check jdwp_status(target='{target}', session_name='{session_name}').\n"
            f"2. If JDWP is off, call jdwp_enable(target='{target}', session_name='{session_name}') to preview, show the diff/security note to the user, get approval, and apply with plan_id + confirm=true (and restart with appserver_restart only after user approval).\n"
            f"3. Call jdwp_attach(target='{target}', session_name='{session_name}') to open the SSH tunnel and receive debug_session.\n"
            f"4. Call jdwp_set_breakpoint(debug_session=..., location='{location}', mode='snapshot') to capture without suspending the server.\n"
            "5. Call jdwp_wait_for_hits(debug_session=...) and explain the captured stack, locals, and fields.\n"
            "6. Clean up: call jdwp_clear_breakpoint, then jdwp_detach, and offer jdwp_disable so the JVM does not keep a JDWP agent enabled unnecessarily."
        )
