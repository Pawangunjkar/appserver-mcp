"""
MCP Prompts (3 guided triage/debugging workflows).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from appserver_mcp.context import AppContext


def register_prompts(mcp: "FastMCP", ctx: "AppContext") -> None:
    """Register the 3 standard MCP prompts on `mcp`."""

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
