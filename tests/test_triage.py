"""
Unit tests for Category 8: stack-trace parsing, jdwp_plan_from_stacktrace,
appserver_incident_report, and the playbook prompts.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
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
from appserver_mcp.audit import AuditLog  # noqa: E402
from appserver_mcp.context import Settings  # noqa: E402
from appserver_mcp.discovery import TargetRegistry  # noqa: E402
from appserver_mcp.ssh_manager import CommandResult  # noqa: E402
from appserver_mcp.stacktrace import parse_stack_trace  # noqa: E402
from tests.fake_remote import FakeRunner  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"

WRAPPED_NPE = """\
2026-12-07 10:15:02,331 ERROR [http-nio-8080-exec-7] o.a.c.c.C.[.[.[/].[dispatcherServlet] Servlet.service() threw
org.springframework.web.util.NestedServletException: Request processing failed; nested exception is java.lang.IllegalStateException: order failed
\tat org.springframework.web.servlet.FrameworkServlet.processRequest(FrameworkServlet.java:1014)
\tat jakarta.servlet.http.HttpServlet.service(HttpServlet.java:590)
\tat com.acme.web.OrderController$$EnhancerBySpringCGLIB$$1a2b.place(<generated>)
\tat com.acme.web.OrderController.place(OrderController.java:31)
Caused by: java.lang.IllegalStateException: order failed
\tat com.acme.service.OrderService.place(OrderService.java:58)
\tat com.acme.web.OrderController.place(OrderController.java:31)
\t... 40 more
Caused by: java.lang.NullPointerException: Cannot invoke "com.acme.model.Customer.getTier()" because "customer" is null
\tat java.base/java.util.Objects.requireNonNull(Objects.java:233)
\tat app//com.acme.service.PricingService.discount(PricingService.java:42)
\tat com.acme.service.PricingService.lambda$price$0(PricingService.java:27)
\tat com.acme.service.OrderService.place(OrderService.java:55)
\tat com.acme.util.Native.call(Native Method)
\t... 42 more
"""


class StackTraceParserTests(unittest.TestCase):
    def test_root_cause_is_deepest_caused_by_and_ranked_first(self):
        a = parse_stack_trace(WRAPPED_NPE)
        self.assertEqual([l.kind for l in a.chain], ["thrown", "caused_by", "caused_by"])
        self.assertEqual(a.thrown.exc_class, "org.springframework.web.util.NestedServletException")
        self.assertEqual(a.root.exc_class, "java.lang.NullPointerException")
        self.assertIn('"customer" is null', a.root.message)
        self.assertEqual(a.chain[1].omitted, 40)

        locs = [c.location for c in a.candidates(10)]
        # Root-cause app frames first (module/loader prefixes stripped), then outer causes, no duplicates.
        self.assertEqual(
            locs,
            [
                "com.acme.service.PricingService:42",
                "com.acme.service.PricingService:27",
                "com.acme.service.OrderService:55",
                "com.acme.service.OrderService:58",
                "com.acme.web.OrderController:31",
            ],
        )
        # Framework frames, CGLIB proxies and frames without a line number are never proposed.
        self.assertFalse(any("springframework" in l or "$$" in l or "Native" in l for l in locs))
        self.assertEqual(a.package_filter(), "com.acme")

    def test_app_packages_setting_limits_candidates(self):
        a = parse_stack_trace(WRAPPED_NPE, app_packages=("com.acme.web",))
        self.assertEqual([c.location for c in a.candidates(5)], ["com.acme.web.OrderController:31"])
        self.assertEqual(a.package_filter(), "com.acme.web")

    def test_exception_in_thread_header_and_frames_only(self):
        a = parse_stack_trace('Exception in thread "main" java.lang.IllegalArgumentException: bad id\n\tat com.x.app.Main.run(Main.java:9)\n')
        self.assertEqual(a.root.exc_class, "java.lang.IllegalArgumentException")
        self.assertEqual(a.candidates(1)[0].location, "com.x.app.Main:9")

        b = parse_stack_trace("at com.x.app.Main.run(Main.java:9)\nat com.x.app.Main.main(Main.java:3)")
        self.assertEqual(b.root.exc_class, "(unknown exception)")
        self.assertEqual(len(b.candidates(5)), 2)

    def test_messages_are_redacted(self):
        a = parse_stack_trace("java.lang.IllegalStateException: login failed password=hunter2\n\tat com.x.A.b(A.java:1)")
        self.assertNotIn("hunter2", a.root.message)


class _StubDebugSession:
    def __init__(self, loaded: set[str]):
        self.id = "dbg-test1"
        self.alive = True
        self.ssh_session_name = "uat"
        self.target_alias = "tomcat-app1"
        self.loaded = loaded
        self.commands: list[tuple[str, dict]] = []

    def send_command(self, verb, params=None, timeout=20.0):
        self.commands.append((verb, dict(params or {})))
        if verb != "classes":
            raise AssertionError(f"plan tool must only read classes, got {verb}")
        name = params["pattern"]
        items = [{"name": name, "loaders": 1}] if name in self.loaded else []
        return [{"event": "classes", "total": len(items), "items": items}], None


class TriageToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.orig = (server.ctx.settings, server.ctx.audit, server.ctx.targets)
        server.ctx.settings = Settings(cache_dir=self.tmp, audit_log_path=self.tmp / "audit.jsonl", enable_debug=True)
        server.ctx.remote.settings = server.ctx.settings
        server.ctx.audit = AuditLog(self.tmp / "audit.jsonl")
        server.ctx.targets = TargetRegistry(server.ctx)
        server.ctx.recent_snapshots.clear()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        server.ctx.settings, server.ctx.audit, server.ctx.targets = self.orig
        server.ctx.remote.settings = server.ctx.settings
        server.ctx.debug_sessions.pop("dbg-test1", None)
        server.ctx.recent_snapshots.clear()

    def _tool(self, name):
        return server.mcp._tool_manager.get_tool(name).fn

    def test_plan_without_session_lists_root_cause_catch_and_playbook(self):
        out = asyncio.run(self._tool("jdwp_plan_from_stacktrace")(stack_trace=WRAPPED_NPE, max_breakpoints=2))
        self.assertIn("Root cause: java.lang.NullPointerException", out)
        self.assertIn("1. com.acme.service.PricingService:42", out)
        self.assertIn("2. com.acme.service.PricingService:27", out)
        self.assertNotIn("OrderService:55", out)  # capped at 2
        self.assertIn("exception_class='java.lang.NullPointerException', package_filter='com.acme'", out)
        self.assertIn("debug_null_pointer", out)
        self.assertIn("jdwp_enable", out)  # no session yet: tells the agent how to get one

    def test_plan_with_session_checks_loaded_classes_read_only(self):
        stub = _StubDebugSession(loaded={"com.acme.service.PricingService"})
        server.ctx.debug_sessions[stub.id] = stub
        out = asyncio.run(
            self._tool("jdwp_plan_from_stacktrace")(stack_trace=WRAPPED_NPE, debug_session=stub.id, max_breakpoints=3)
        )
        self.assertIn("PricingService:42  in discount()", out)
        self.assertIn("loaded (1 class loader(s))", out)
        self.assertIn("not loaded yet", out)  # OrderService
        self.assertIn("debug_session='dbg-test1'", out)
        self.assertTrue(all(verb == "classes" for verb, _ in stub.commands))

    def test_plan_rejects_text_without_java_exception(self):
        out = asyncio.run(self._tool("jdwp_plan_from_stacktrace")(stack_trace="hello world"))
        self.assertTrue(out.startswith("❌"))

    def test_incident_report_includes_evidence_actions_cleanup_and_redacts(self):
        fake = FakeRunner(ssh_user="root")
        fake.add_rule(r"^bash -s$", CommandResult(stdout=(FIXTURES / "discovery" / "multi_family.txt").read_text(encoding="utf-8"), exit_code=0))
        fake.add_rule(r"-version", CommandResult(stdout='openjdk version "17.0.9"', exit_code=0))
        fake.add_rule(r"systemctl show -p Environment", CommandResult(stdout="", exit_code=0))
        fake.add_rule(r"servers/nodeagent", CommandResult(stdout="STANDALONE\n", exit_code=0))
        fake.attach(server.ctx, session_name="uat", host="10.0.0.55")
        self.addCleanup(lambda: fake.detach(server.ctx, "uat"))

        server.ctx.audit.record(session="uat", host="10.0.0.55", ssh_user="root", target="tomcat-app1",
                                tool="jdwp_set_breakpoint", summary="com.acme.service.PricingService:42 mode=snapshot")
        server.ctx.audit.record(session="uat", host="10.0.0.55", ssh_user="root", target="other-jvm",
                                tool="appserver_restart", summary="unrelated")

        class _Dbg:
            id = "dbg-x"
            ssh_session_name = "uat"
            target_alias = "tomcat-app1"

        from appserver_mcp.triage_tools import record_snapshots

        record_snapshots(server.ctx, _Dbg(), [{
            "event": "hit", "bp_id": "bp1", "thread": "http-nio-8080-exec-7",
            "location": {"class": "com.acme.service.PricingService", "method": "discount", "source": "PricingService.java", "line": 42},
            "locals": [{"name": "customer", "value": "null"}, {"name": "dbPassword", "value": "s3cr3t-value"}],
            "frames": ["com.acme.service.PricingService.discount(PricingService.java:42)"],
        }])

        out = asyncio.run(self._tool("appserver_incident_report")(
            target="tomcat-app1", session_name="uat", stack_trace=WRAPPED_NPE,
            root_cause="customer is null for guest checkouts; token=abc123secret leaked in logs",
            fix="Default guest customers to Tier.STANDARD", save=True,
        ))
        self.assertIn("# Incident report: NullPointerException on tomcat-app1", out)
        self.assertIn("tomcat, PID", out)
        self.assertIn("Caused by: java.lang.NullPointerException", out)
        self.assertIn('customer = "null"', out)
        self.assertIn("first app frame: com.acme.web.OrderController.place(OrderController.java:31)", out)
        self.assertIn("jdwp_set_breakpoint", out)
        self.assertNotIn("unrelated", out)
        self.assertIn("No debug session attached", out)
        self.assertNotIn("s3cr3t-value", out)
        self.assertNotIn("abc123secret", out)
        saved = list((self.tmp / "reports").glob("*-tomcat-app1.md"))
        self.assertEqual(len(saved), 1)
        self.assertIn("Default guest customers", saved[0].read_text(encoding="utf-8"))
        # Report building must not send anything but discovery to the host.
        self.assertTrue(all(c == "bash -s" or "-version" in c or "systemctl show" in c or "nodeagent" in c for c in fake.commands))

    def test_incident_report_works_without_connection(self):
        out = asyncio.run(self._tool("appserver_incident_report")(target="app1", session_name="nosuch", title="Checkout 500s"))
        self.assertIn("# Incident report: Checkout 500s", out)
        self.assertIn("not connected", out)


class PlaybookPromptTests(unittest.TestCase):
    def test_playbook_prompts_render_with_target_and_trace(self):
        async def run():
            res = await server.mcp.get_prompt(
                "debug_spring_transaction", {"target": "tomcat-app1", "session_name": "uat", "stack_trace": "x.UnexpectedRollbackException"}
            )
            return "\n".join(m.content.text for m in res.messages)

        text = asyncio.run(run())
        self.assertIn("Spring transaction debugger", text)
        self.assertIn("appserver_datasources(target='tomcat-app1', session_name='uat')", text)
        self.assertIn("Never suspend request threads", text)
        self.assertIn("appserver_incident_report", text)

    def test_debug_from_stacktrace_prompt_orders_plan_evidence_capture_cleanup(self):
        async def run():
            res = await server.mcp.get_prompt("debug_from_stacktrace", {"stack_trace": WRAPPED_NPE, "target": "app1"})
            return "\n".join(m.content.text for m in res.messages)

        text = asyncio.run(run())
        order = [text.index(s) for s in ("jdwp_plan_from_stacktrace", "appserver_exception_summary", "jdwp_attach", "jdwp_detach", "appserver_incident_report")]
        self.assertEqual(order, sorted(order))


if __name__ == "__main__":
    unittest.main()
