"""
Verify exact registration of all 49 tools and 8 prompts, docstrings with Args:, and ToolAnnotations.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import inspect
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ["APPSERVER_CACHE_DIR"] = tempfile.mkdtemp()

from appserver_mcp import server  # noqa: E402


EXPECTED_TOOLS = {
    # Category 1 (4)
    "appserver_connect",
    "appserver_disconnect",
    "appserver_list_sessions",
    "appserver_check_environment",
    # Category 2 (3)
    "appserver_discover",
    "appserver_describe",
    "appserver_register_target",
    # Category 3 (5)
    "appserver_list_logs",
    "appserver_tail_log",
    "appserver_search_log",
    "appserver_exception_summary",
    "appserver_health_signals",
    # Category 4 (4)
    "appserver_jvm_options",
    "appserver_list_deployments",
    "appserver_datasources",
    "appserver_read_config",
    # Category 5 (11)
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
    # Category 6 (5)
    "appserver_set_jvm_option",
    "appserver_restart",
    "appserver_wait_healthy",
    "appserver_list_plans",
    "appserver_audit_log",
    # Category 7 (15)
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
    # Category 8 (2)
    "jdwp_plan_from_stacktrace",
    "appserver_incident_report",
}

EXPECTED_PROMPTS = {
    "triage_slow_or_hung_server",
    "triage_exception",
    "safe_remote_debug",
    "debug_null_pointer",
    "debug_deadlock",
    "debug_kafka_deserialization",
    "debug_spring_transaction",
    "debug_from_stacktrace",
}


class ServerRegistrationTests(unittest.TestCase):
    def test_exact_49_tools_and_8_prompts_with_docs_and_annotations(self):
        tools = {t.name: t for t in server.mcp._tool_manager.list_tools()}
        self.assertEqual(len(tools), 49)
        self.assertEqual(set(tools.keys()), EXPECTED_TOOLS)

        for name, tool in tools.items():
            self.assertIsNotNone(tool.annotations, f"Missing ToolAnnotations on {name}")
            sig = inspect.signature(tool.fn)
            if sig.parameters:
                doc = tool.description or inspect.getdoc(tool.fn) or ""
                self.assertIn("Args:", doc, f"Tool {name} has parameters but lacks 'Args:' in docstring")

        prompts = {p.name for p in server.mcp._prompt_manager.list_prompts()}
        self.assertEqual(prompts, EXPECTED_PROMPTS)


if __name__ == "__main__":
    unittest.main()
