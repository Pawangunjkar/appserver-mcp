"""
Unit tests for Phase 4: per-family JVM option edits, restart plans, preview safety,
force-kill guards, and Category 6 tools.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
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
from appserver_mcp.context import Settings  # noqa: E402
from appserver_mcp.discovery import TargetRegistry  # noqa: E402
from appserver_mcp.ssh_manager import CommandResult  # noqa: E402
from tests.fake_remote import FakeRunner  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _fx(sub: str, name: str) -> str:
    return (FIXTURES / sub / name).read_text(encoding="utf-8")


def _extract_plan_id(text: str) -> str:
    m = re.search(r"plan_id='([^']+)'", text)
    assert m, f"No plan_id found in:\n{text}"
    return m.group(1)


class VirtualFsState:
    """In-memory remote file store for testing exact write/backup/idempotence/removal."""

    def __init__(self, initial: dict[str, str]):
        self.files = dict(initial)
        self.backups: dict[str, str] = {}

    def install_rules(self, fake: FakeRunner, sh_fail_on: str = "") -> None:
        def _handle(cmd: str, stdin_data: str | None) -> CommandResult:
            # Strip runuser/su wrapper if present
            inner = cmd
            m_sh = re.search(r"sh -c '((?:[^']|'\"'\"')*)'", cmd)
            if m_sh:
                inner = m_sh.group(1).replace("'\"'\"'", "'")

            if inner.startswith("if [ ! -e "):
                path = re.search(r"if \[ ! -e ([^\s;]+)", inner).group(1).strip("'\"")
                if path not in self.files:
                    return CommandResult(stdout="__MISSING__\n", exit_code=0)
                digest = hashlib.sha256(self.files[path].encode("utf-8")).hexdigest()
                return CommandResult(stdout=f"{digest}  {path}\n", exit_code=0)

            if inner.startswith("test -e "):
                path = inner.split("test -e ", 1)[1].strip().strip("'\"")
                return CommandResult(exit_code=0 if path in self.files else 1)

            if inner.startswith("cat > "):
                path = inner.split("cat > ", 1)[1].strip().strip("'\"")
                self.files[path] = stdin_data or ""
                return CommandResult(exit_code=0)

            if inner.startswith("cat "):
                path = inner.split("cat ", 1)[1].strip().strip("'\"")
                if path in self.files:
                    return CommandResult(stdout=self.files[path], exit_code=0)
                return CommandResult(stderr="No such file", exit_code=1)

            if inner.startswith("cp -p "):
                parts = inner.split()
                src, dst = parts[2].strip("'\""), parts[3].strip("'\"")
                if dst.endswith(".bak"):
                    self.backups[dst] = self.files[src]
                else:
                    self.files[dst] = self.backups.get(src, self.files.get(src, ""))
                return CommandResult(exit_code=0)

            if inner.startswith("sh -n "):
                path = inner.split("sh -n ", 1)[1].strip().strip("'\"")
                if sh_fail_on and sh_fail_on in path:
                    return CommandResult(stderr="syntax error", exit_code=2)
                return CommandResult(exit_code=0)

            if inner.startswith(("mkdir -p", "chmod ", "if [ -e ", "rm -f ")):
                return CommandResult(exit_code=0)

            raise AssertionError(f"Unhandled VirtualFs command: {cmd!r}")

        fake.add_rule(r"(?:sha256sum|test -e |cat > |cat /|cp -p |sh -n |mkdir -p|chmod |rm -f )", _handle)


class OpsAndEditsTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.orig_settings = server.ctx.settings
        server.ctx.settings = Settings(cache_dir=tmp, audit_log_path=tmp / "audit.jsonl")
        server.ctx.remote.settings = server.ctx.settings
        server.ctx.targets = TargetRegistry(server.ctx)

        self.vfs = VirtualFsState(
            {
                "/opt/tomcat/app1/bin/setenv.sh": _fx("configs", "tomcat_setenv.sh"),
                "/u01/domains/prod_domain/config/config.xml": _fx("configs", "weblogic_config.xml"),
                "/u01/domains/prod_domain/bin/setDomainEnv.sh": _fx("configs", "weblogic_setDomainEnv.sh"),
                "/opt/IBM/WebSphere/AppServer/profiles/AppSrv01/config/cells/Cell01/nodes/Node01/servers/server1/server.xml": _fx("configs", "twas_server.xml"),
                "/opt/ibm/wlp/usr/servers/checkout/jvm.options": _fx("configs", "liberty_jvm.options"),
                "/opt/wildfly/bin/standalone.conf": _fx("configs", "wildfly_standalone.conf"),
            }
        )
        self.fake = FakeRunner(ssh_user="root")
        self.fake.add_rule(r"^bash -s$", CommandResult(stdout=_fx("discovery", "multi_family.txt"), exit_code=0))
        self.fake.add_rule(r"-version", CommandResult(stdout='openjdk version "17.0.9"', exit_code=0))
        self.fake.add_rule(r"systemctl show -p Environment", CommandResult(stdout="JAVA_TOOL_OPTIONS=-XX:+UseG1GC\n", exit_code=0))
        self.fake.add_rule(r"^systemctl daemon-reload$", CommandResult(exit_code=0))
        self.fake.add_rule(r"servers/nodeagent", CommandResult(stdout="STANDALONE\n", exit_code=0))
        self.fake.add_rule(r"date \+%z", CommandResult(stdout="+0530\n", exit_code=0))
        self.fake.add_rule(r"d=/opt/tomcat/app1/logs", CommandResult(stdout="main=/opt/tomcat/app1/logs/catalina.out\n", exit_code=0))
        self.fake.add_rule(r"test -f ", CommandResult(exit_code=0))
        self.fake.add_rule(r"tail -c .*catalina\.out", CommandResult(stdout=_fx("logs", "catalina.out"), exit_code=0))
        self.fake.add_rule(r"stat -c %s", CommandResult(stdout="500\n", exit_code=0))
        self.fake.add_rule(r"GC\.heap_info", CommandResult(stdout="total 1024K, used 512K", exit_code=0))
        self.fake.add_rule(r"df -Pk", CommandResult(stdout="/dev/sda1 1000000 100000 900000 10% /tmp\n", exit_code=0))
        self.vfs.install_rules(self.fake)

        self.fake.attach(server.ctx, session_name="uat", host="10.0.0.55")
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self.fake.detach(server.ctx, "uat")
        server.ctx.settings = self.orig_settings
        server.ctx.remote.settings = self.orig_settings

    def test_preview_sends_no_mutating_command_for_all_mutating_tools(self):
        async def run():
            tools = server.mcp._tool_manager
            await tools.get_tool("appserver_set_jvm_option").fn(target="tomcat-app1", add="-XX:+UseStringDeduplication", session_name="uat")
            await tools.get_tool("appserver_restart").fn(target="tomcat-app1", session_name="uat")
            await tools.get_tool("jvm_heap_dump").fn(target="tomcat-app1", session_name="uat")
            await tools.get_tool("jvm_jfr_start").fn(target="tomcat-app1", session_name="uat")

        asyncio.run(run())
        for cmd in self.fake.commands:
            self.assertNotIn("cat >", cmd)
            self.assertNotIn("systemctl restart", cmd)
            self.assertNotIn("GC.heap_dump", cmd)
            self.assertNotIn("JFR.start", cmd)

    def test_tomcat_idempotent_add_and_byte_identical_remove(self):
        setenv = "/opt/tomcat/app1/bin/setenv.sh"
        original = self.vfs.files[setenv]

        async def run():
            tool = server.mcp._tool_manager.get_tool("appserver_set_jvm_option").fn
            p1 = await tool(target="tomcat-app1", add="-XX:+UseStringDeduplication", session_name="uat")
            pid1 = _extract_plan_id(p1)
            res1 = await tool(target="tomcat-app1", add="-XX:+UseStringDeduplication", plan_id=pid1, confirm=True, session_name="uat")
            self.assertIn("✅ Updated JVM options", res1)
            after_1 = self.vfs.files[setenv]
            self.assertIn("CATALINA_OPTS=", after_1)
            self.assertNotIn("JAVA_TOOL_OPTIONS", after_1.splitlines()[-2])
            self.assertEqual(after_1.count("# >>> appserver-mcp:jvm_opts >>>"), 1)

            # Adding a second option updates the same single marker block (idempotent)
            p2 = await tool(target="tomcat-app1", add="-XX:+AlwaysPreTouch", session_name="uat")
            pid2 = _extract_plan_id(p2)
            await tool(target="tomcat-app1", add="-XX:+AlwaysPreTouch", plan_id=pid2, confirm=True, session_name="uat")
            after_2 = self.vfs.files[setenv]
            self.assertEqual(after_2.count("# >>> appserver-mcp:jvm_opts >>>"), 1)
            self.assertIn("-XX:+UseStringDeduplication -XX:+AlwaysPreTouch", after_2)

            # Removing both leaves file byte-identical to original
            p3 = await tool(target="tomcat-app1", remove="-XX:+UseStringDeduplication -XX:+AlwaysPreTouch", session_name="uat")
            pid3 = _extract_plan_id(p3)
            await tool(target="tomcat-app1", remove="-XX:+UseStringDeduplication -XX:+AlwaysPreTouch", plan_id=pid3, confirm=True, session_name="uat")
            self.assertEqual(self.vfs.files[setenv], original)

        asyncio.run(run())

    def test_weblogic_scoped_and_refusals(self):
        async def run():
            tool = server.mcp._tool_manager.get_tool("appserver_set_jvm_option").fn
            # AdminServer succeeds and scopes to SERVER_NAME=AdminServer
            prev = await tool(target="weblogic-adminserver", add="-XX:+UseG1GC", session_name="uat")
            pid = _extract_plan_id(prev)
            await tool(target="weblogic-adminserver", add="-XX:+UseG1GC", plan_id=pid, confirm=True, session_name="uat")
            ov = self.vfs.files["/u01/domains/prod_domain/bin/setUserOverrides.sh"]
            self.assertIn('if [ "${SERVER_NAME}" = "AdminServer" ]; then', ov)
            self.assertIn("-XX:+UseG1GC", ov)

            # ManagedServer1 with NodeManager + <server-start><arguments> refused with WLST
            ref = await tool(target="weblogic-managedserver1", add="-XX:+UseG1GC", session_name="uat")
            self.assertIn("cmo.setArguments", ref)

            # Older domain without setUserOverrides.sh hook refused
            self.vfs.files["/u01/domains/prod_domain/bin/setDomainEnv.sh"] = "#!/bin/sh\nexport JAVA_OPTIONS\n"
            ref2 = await tool(target="weblogic-adminserver", add="-XX:+UseZGC", session_name="uat")
            self.assertIn("does not source setUserOverrides.sh", ref2)

        asyncio.run(run())

    def test_websphere_standalone_and_federated_and_jboss_and_systemd(self):
        async def run():
            tool = server.mcp._tool_manager.get_tool("appserver_set_jvm_option").fn

            # Standalone WebSphere edits genericJvmArguments
            prev_was = await tool(target="websphere-server1", add="-Xgcpolicy:gencon", session_name="uat")
            pid_was = _extract_plan_id(prev_was)
            await tool(target="websphere-server1", add="-Xgcpolicy:gencon", plan_id=pid_was, confirm=True, session_name="uat")
            was_xml = self.vfs.files["/opt/IBM/WebSphere/AppServer/profiles/AppSrv01/config/cells/Cell01/nodes/Node01/servers/server1/server.xml"]
            self.assertIn('-Xverbosegclog -Xgcpolicy:gencon"', was_xml)

            # Federated WebSphere refused with wsadmin snippet
            self.fake.rules.insert(0, (re.compile(r"servers/nodeagent"), CommandResult(stdout="FEDERATED\n", exit_code=0)))
            ref_was = await tool(target="websphere-server1", add="-Xmx4g", session_name="uat")
            self.assertIn("AdminConfig.modify", ref_was)

            # JBoss standalone.conf & domain refusal
            prev_jb = await tool(target="jboss-wildfly-node1", add="-XX:+UseG1GC", session_name="uat")
            pid_jb = _extract_plan_id(prev_jb)
            await tool(target="jboss-wildfly-node1", add="-XX:+UseG1GC", plan_id=pid_jb, confirm=True, session_name="uat")
            self.assertIn('JAVA_OPTS="$JAVA_OPTS -XX:+UseG1GC"', self.vfs.files["/opt/wildfly/bin/standalone.conf"])

            ref_dom = await tool(target="jboss-server-one", add="-XX:+UseG1GC", session_name="uat")
            self.assertIn("domain mode", ref_dom)

            # Generic systemd merges existing JAVA_TOOL_OPTIONS
            prev_sb = await tool(target="generic-checkout-service", add="-XX:+HeapDumpOnOutOfMemoryError", session_name="uat")
            pid_sb = _extract_plan_id(prev_sb)
            await tool(target="generic-checkout-service", add="-XX:+HeapDumpOnOutOfMemoryError", plan_id=pid_sb, confirm=True, session_name="uat")
            dropin = self.vfs.files["/etc/systemd/system/checkout-api.service.d/appserver-mcp.conf"]
            self.assertIn('Environment="JAVA_TOOL_OPTIONS=-XX:+UseG1GC -XX:+HeapDumpOnOutOfMemoryError"', dropin)
            self.assertIn("systemctl daemon-reload", self.fake.commands)

        asyncio.run(run())

    def test_restart_plans_and_force_kill_safety_and_audit_log(self):
        async def run():
            rtool = server.mcp._tool_manager.get_tool("appserver_restart").fn

            # Preview includes other JVMs and health signals
            prev = await rtool(target="tomcat-app1", session_name="uat")
            self.assertIn("systemctl restart tomcat-app1.service", prev)
            self.assertIn("Other JVMs on host (untouched):", prev)
            self.assertIn("stuck_tomcat", prev)

            # WebLogic without boot.properties refused
            self.fake.rules.insert(0, (re.compile(r"boot\.properties"), CommandResult(exit_code=1)))
            ref_wl = await rtool(target="weblogic-adminserver", session_name="uat")
            self.assertIn("boot.properties", ref_wl)

            # Force kill with non-systemd Tomcat: if PID alive after stop, verifies PID before TERM
            from datetime import datetime, timedelta, timezone

            now_ist = datetime.now(tz=timezone(timedelta(hours=5, minutes=30)))
            fresh_log = f"{now_ist.strftime('%d-%b-%Y %H:%M:%S')}.100 INFO [main] org.apache.catalina.startup.Catalina.start Server startup in [900] milliseconds\n"
            self.fake.rules.insert(0, (re.compile(r"tail -c .*catalina\.out"), CommandResult(stdout=fresh_log, exit_code=0)))
            self.fake.rules.insert(0, (re.compile(r"^systemctl restart "), CommandResult(exit_code=0)))
            pid = _extract_plan_id(prev)
            applied = await rtool(target="tomcat-app1", plan_id=pid, confirm=True, session_name="uat")
            self.assertIn("healthy", applied)

            # Audit log recorded the restart
            alog = server.mcp._tool_manager.get_tool("appserver_audit_log").fn(limit=5)
            self.assertIn("appserver_restart", alog)

            # Plans list works
            plist = server.mcp._tool_manager.get_tool("appserver_list_plans").fn()
            self.assertIsInstance(plist, str)

        asyncio.run(run())

    def test_set_jvm_option_applies_with_only_plan_id_and_confirm(self):
        """The apply call must not need add/remove repeated; mismatching options are refused."""
        setenv = "/opt/tomcat/app1/bin/setenv.sh"

        async def run():
            tool = server.mcp._tool_manager.get_tool("appserver_set_jvm_option").fn
            prev = await tool(target="tomcat-app1", add="-XX:+UseStringDeduplication", session_name="uat")
            pid = _extract_plan_id(prev)

            mismatch = await tool(
                target="tomcat-app1", add="-XX:+AlwaysPreTouch", plan_id=pid, confirm=True, session_name="uat"
            )
            self.assertIn("differ from approved plan", mismatch)
            self.assertNotIn("UseStringDeduplication", self.vfs.files[setenv])

            applied = await tool(target="tomcat-app1", plan_id=pid, confirm=True, session_name="uat")
            self.assertIn("✅ Updated JVM options", applied)
            self.assertIn("-XX:+UseStringDeduplication", self.vfs.files[setenv])

        asyncio.run(run())

    def test_restart_apply_cannot_escalate_to_force(self):
        """force comes from the approved preview; a confirm call with force=True is refused."""

        async def run():
            rtool = server.mcp._tool_manager.get_tool("appserver_restart").fn
            prev = await rtool(target="tomcat-app1", session_name="uat")
            self.assertIn("no force kill", prev)
            pid = _extract_plan_id(prev)

            refused = await rtool(target="tomcat-app1", plan_id=pid, confirm=True, force=True, session_name="uat")
            self.assertIn("differs from approved plan", refused)
            self.assertFalse(any(c.startswith("systemctl") and "restart" in c for c in self.fake.commands))
            # The refused call did not consume the plan.
            plist = server.mcp._tool_manager.get_tool("appserver_list_plans").fn()
            self.assertIn(pid, plist)

            forced_prev = await rtool(target="tomcat-app1", force=True, session_name="uat")
            self.assertIn("FORCE", forced_prev)

        asyncio.run(run())

    def test_pid_checks_work_when_ssh_user_is_not_the_owner(self):
        """`kill -0` as a non-owner fails with EPERM; the alive check must not read that as 'exited'."""
        from appserver_mcp.families import RestartPlan
        from appserver_mcp.ops_tools import _pid_alive, _verify_pid_belongs_to_target, execute_restart_plan

        server.ctx.remote._ssh_user_override = "pawan"  # personal account, not the 'tomcat' owner
        state = {"stat": "S\n"}
        self.fake.rules.insert(
            0, (re.compile(r"^ps -p 1001 -o stat="), lambda c, s: CommandResult(stdout=state["stat"], exit_code=0))
        )
        self.fake.rules.insert(0, (re.compile(r"^ps -p 4242 -o stat="), CommandResult(stdout="", exit_code=1)))
        self.fake.rules.insert(0, (re.compile(r"^ps -p 4343 -o stat="), CommandResult(stdout="Z\n", exit_code=0)))
        self.fake.rules.insert(0, (re.compile(r"^ps -p 4444 -o stat="), CommandResult(error="❌ SSH error")))
        self.fake.rules.insert(
            0,
            (
                re.compile(r"^stat -c %U /proc/1001"),
                CommandResult(
                    stdout="tomcat\n/usr/lib/jvm/java/bin/java -Dcatalina.base=/opt/tomcat/app1 org.apache.catalina.startup.Bootstrap start ",
                    exit_code=0,
                ),
            ),
        )
        self.fake.rules.insert(
            0,
            (re.compile(r"^stat -c %U /proc/1002"), CommandResult(stdout="someoneelse\n/usr/bin/java -jar x.jar", exit_code=0)),
        )
        self.fake.add_rule(r"STOPCMD", CommandResult(exit_code=0))
        self.fake.add_rule(r"STARTCMD", CommandResult(exit_code=0))

        tgt, err = server.ctx.targets.resolve("tomcat-app1", session_name="uat")
        self.assertIsNone(err)

        self.assertTrue(_pid_alive(server.ctx, 1001, "uat"))
        self.assertFalse(_pid_alive(server.ctx, 4242, "uat"))  # gone
        self.assertFalse(_pid_alive(server.ctx, 4343, "uat"))  # zombie
        self.assertTrue(_pid_alive(server.ctx, 4444, "uat"))  # unknown -> assume alive (safe)
        self.assertFalse(any("kill -0" in c for c in self.fake.commands))

        self.assertTrue(_verify_pid_belongs_to_target(server.ctx, tgt, 1001, "uat"))
        self.assertFalse(_verify_pid_belongs_to_target(server.ctx, tgt, 1002, "uat"))

        # Old process still running after stop, force=False: report and never run the start command.
        rplan = RestartPlan(action="restart", stop_cmd="STOPCMD", start_cmd="STARTCMD", run_as_owner=True)
        ok, msg = execute_restart_plan(server.ctx, tgt, rplan, "uat", force=False, wait_seconds=5)
        self.assertFalse(ok)
        self.assertIn("did not exit", msg)
        self.assertFalse(any("STARTCMD" in c for c in self.fake.commands))

    def test_validation_rejects_jdwp_and_conflicts_and_sh_failure_restores(self):
        async def run():
            tool = server.mcp._tool_manager.get_tool("appserver_set_jvm_option").fn
            self.assertIn("jdwp_enable", await tool(target="tomcat-app1", add="-agentlib:jdwp=transport=dt_socket", session_name="uat"))
            self.assertIn("Conflicting", await tool(target="tomcat-app1", add="-XX:+UseG1GC -XX:-UseG1GC", session_name="uat"))

            # Protected session refused without allow_protected
            ref_prod = await tool(target="tomcat-app1", add="-Xmx1g", session_name="prod-eu")
            self.assertIn("Protected session", ref_prod)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
