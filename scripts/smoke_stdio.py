"""
Smoke test that starts appserver-mcp over stdio, verifies registered tools & prompts,
and invokes appserver_check_environment (and appserver_list_plans in phase 4+).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PHASE_1_TOOLS = {
    "appserver_connect",
    "appserver_disconnect",
    "appserver_list_sessions",
    "appserver_check_environment",
}

PHASE_2_TOOLS = PHASE_1_TOOLS | {
    "appserver_discover",
    "appserver_describe",
    "appserver_register_target",
    "appserver_list_logs",
    "appserver_tail_log",
    "appserver_search_log",
    "appserver_exception_summary",
    "appserver_health_signals",
    "appserver_jvm_options",
    "appserver_list_deployments",
    "appserver_datasources",
    "appserver_read_config",
}

PHASE_3_TOOLS = PHASE_2_TOOLS | {
    "jvm_thread_dump",
    "jvm_hot_threads",
    "jvm_heap_summary",
    "jvm_gc_stats",
    "jvm_class_histogram",
    "jvm_system_properties",
    "jvm_flags",
    "jvm_native_memory",
    "jvm_heap_dump",
    "jvm_jfr_start",
    "jvm_jfr_stop",
}

PHASE_4_TOOLS = PHASE_3_TOOLS | {
    "appserver_set_jvm_option",
    "appserver_restart",
    "appserver_wait_healthy",
    "appserver_list_plans",
    "appserver_audit_log",
}

PHASE_5_TOOLS = PHASE_4_TOOLS | {
    "jdwp_status",
    "jdwp_enable",
    "jdwp_disable",
    "jdwp_attach",
    "jdwp_detach",
    "jdwp_set_breakpoint",
    "jdwp_catch_exception",
    "jdwp_wait_for_hits",
    "jdwp_list_breakpoints",
    "jdwp_clear_breakpoint",
    "jdwp_find_classes",
    "jdwp_threads",
    "jdwp_step",
    "jdwp_inspect",
    "jdwp_resume",
}

PHASE_7_TOOLS = PHASE_5_TOOLS | {
    "jdwp_plan_from_stacktrace",
    "appserver_incident_report",
}

EXPECTED_PROMPTS = {
    "triage_slow_or_hung_server",
    "triage_exception",
    "safe_remote_debug",
}

PHASE_7_PROMPTS = EXPECTED_PROMPTS | {
    "debug_null_pointer",
    "debug_deadlock",
    "debug_kafka_deserialization",
    "debug_spring_transaction",
    "debug_from_stacktrace",
}

TOOLS_BY_PHASE = {
    1: PHASE_1_TOOLS,
    2: PHASE_2_TOOLS,
    3: PHASE_3_TOOLS,
    4: PHASE_4_TOOLS,
    5: PHASE_5_TOOLS,
    6: PHASE_5_TOOLS,
    7: PHASE_7_TOOLS,
}


def _extract_text(result) -> str:
    return "\n".join(getattr(block, "text", "") for block in (getattr(result, "content", []) or []))


async def run_smoke(phase: int, executable: str | None) -> int:
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    for var in ("SSH_HOST", "SSH_USERNAME", "SSH_PASSWORD", "SSH_KEY_PATH"):
        env.pop(var, None)

    if executable:
        command = executable
        args: list[str] = []
    else:
        command = sys.executable
        args = ["-m", "appserver_mcp"]

    params = StdioServerParameters(command=command, args=args, env=env, cwd=str(root))
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            tool_names = {t.name for t in tools_res.tools}
            expected = TOOLS_BY_PHASE[phase]
            if tool_names != expected:
                missing = sorted(expected - tool_names)
                extra = sorted(tool_names - expected)
                print(f"Tool mismatch for phase {phase}: missing={missing}, extra={extra}", file=sys.stderr)
                return 1

            prompts_res = await session.list_prompts()
            prompt_names = {p.name for p in prompts_res.prompts}
            want_prompts = PHASE_7_PROMPTS if phase >= 7 else EXPECTED_PROMPTS
            if phase >= 5 and prompt_names != want_prompts:
                print(f"Prompt mismatch: got {sorted(prompt_names)}, expected {sorted(want_prompts)}", file=sys.stderr)
                return 1

            env_res = await session.call_tool("appserver_check_environment", {})
            env_text = _extract_text(env_res)
            if not env_text or "Environment Check" not in env_text:
                print(f"Unexpected appserver_check_environment output: {env_text!r}", file=sys.stderr)
                return 1

            if "appserver_list_plans" in tool_names:
                plans_res = await session.call_tool("appserver_list_plans", {})
                plans_text = _extract_text(plans_res)
                if not plans_text:
                    print("Empty appserver_list_plans output", file=sys.stderr)
                    return 1

            print(f"smoke_stdio OK (phase={phase}, tools={len(tool_names)}, prompts={len(prompt_names)})")
            return 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", type=int, default=7, choices=sorted(TOOLS_BY_PHASE))
    parser.add_argument("--executable", default="")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run_smoke(args.phase, args.executable or None)))


if __name__ == "__main__":
    main()
