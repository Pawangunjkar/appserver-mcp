"""
Unit tests for JVM discovery, family identification, JDWP detection, and TargetRegistry.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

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

from appserver_mcp.context import AppContext, Settings  # noqa: E402
from appserver_mcp.discovery import TargetRegistry  # noqa: E402
from appserver_mcp.ssh_manager import CommandResult  # noqa: E402
from tests.fake_remote import FakeRunner  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class DiscoveryTests(unittest.TestCase):
    def _setup_ctx(self) -> tuple[AppContext, FakeRunner]:
        tmp = Path(tempfile.mkdtemp())
        settings = Settings(cache_dir=tmp, audit_log_path=tmp / "audit.jsonl")
        ctx = AppContext.from_env()
        ctx.settings = settings
        ctx.remote.settings = settings
        ctx.targets = TargetRegistry(ctx)

        disc_out = (FIXTURES / "discovery" / "multi_family.txt").read_text(encoding="utf-8")
        fake = FakeRunner(ssh_user="root")
        fake.add_rule(r"^bash -s$", CommandResult(stdout=disc_out, exit_code=0))
        fake.add_rule(r"java-8-openjdk/bin/java.*-version", CommandResult(stdout='openjdk version "1.8.0_392"\nOpenJDK 64-Bit Server VM', exit_code=0))
        fake.add_rule(r"WebSphere/AppServer/java.*-version", CommandResult(stdout='java version "1.8.0_381"\nEclipse OpenJ9 VM (build openj9-0.40)', exit_code=0))
        fake.add_rule(r"jdk-17/bin/java.*-version", CommandResult(stdout='openjdk version "17.0.9"\nOpenJDK 64-Bit Server VM', exit_code=0))
        fake.add_rule(r"jdk-21/bin/java.*-version", CommandResult(stdout='openjdk version "21.0.2"\nOpenJDK 64-Bit Server VM', exit_code=0))
        fake.attach(ctx, host="10.0.0.55")
        return ctx, fake

    def test_discovers_all_six_families_and_roles(self):
        ctx, fake = self._setup_ctx()
        try:
            targets = ctx.targets.discover(refresh=True)
        finally:
            fake.detach(ctx)

        by_pid = {t.pid: t for t in targets}
        self.assertEqual(len(targets), 11)

        # Tomcat (Java 8 bare port 5005 => network-bound 'all'!)
        tc = by_pid[1001]
        self.assertEqual(tc.family, "tomcat")
        self.assertEqual(tc.server_name, "app1")
        self.assertEqual(tc.owner, "tomcat")
        self.assertTrue(tc.private_tmp)
        self.assertEqual(tc.systemd_unit, "tomcat-app1.service")
        self.assertIn(8080, tc.listen_ports)
        self.assertIsNotNone(tc.jdwp)
        self.assertEqual(tc.jdwp.bind, "all")
        self.assertEqual(tc.jdwp.port, 5005)
        self.assertTrue(tc.jdwp.confirmed_listening)
        # argv secret redacted
        self.assertIn("-Ddb.password=***", tc.argv)
        self.assertNotIn("TopSecret123", " ".join(tc.argv))

        # WebLogic Admin, Managed1 (loopback), Managed2 (*:5015 -> all), NodeManager (helper)
        wls_admin = by_pid[2001]
        self.assertEqual(wls_admin.family, "weblogic")
        self.assertEqual(wls_admin.server_name, "AdminServer")
        self.assertEqual(wls_admin.role, "server")
        self.assertIsNone(wls_admin.jdwp)

        wls_m1 = by_pid[2002]
        self.assertEqual(wls_m1.managed_by, "nodemanager")
        self.assertEqual(wls_m1.jdwp.bind, "loopback")
        self.assertEqual(wls_m1.jdwp.port, 5011)

        wls_m2 = by_pid[2003]
        self.assertEqual(wls_m2.jdwp.bind, "all")
        self.assertEqual(wls_m2.jdwp.port, 5015)

        wls_nm = by_pid[2000]
        self.assertEqual(wls_nm.family, "weblogic")
        self.assertEqual(wls_nm.role, "nodemanager")
        self.assertTrue(wls_nm.is_helper)

        # WebSphere traditional (OpenJ9 + nodeagent helper)
        was1 = by_pid[3001]
        self.assertEqual(was1.family, "websphere")
        self.assertEqual(was1.jvm_vendor, "openj9")
        self.assertEqual(was1.extra.get("cell"), "Cell01")
        self.assertEqual(was1.extra.get("node"), "Node01")
        was_na = by_pid[3002]
        self.assertEqual(was_na.role, "nodeagent")
        self.assertTrue(was_na.is_helper)

        # Liberty with JDWP in JAVA_TOOL_OPTIONS
        lib = by_pid[4001]
        self.assertEqual(lib.family, "liberty")
        self.assertEqual(lib.server_name, "checkout")
        self.assertIsNotNone(lib.jdwp)
        self.assertEqual(lib.jdwp.source, "JAVA_TOOL_OPTIONS")
        self.assertEqual(lib.jdwp.bind, "loopback")

        # JBoss standalone & domain
        wf = by_pid[5001]
        self.assertEqual(wf.family, "jboss")
        self.assertEqual(wf.extra.get("config_file"), "standalone-ha.xml")
        wf_dom = by_pid[5002]
        self.assertEqual(wf_dom.family, "jboss")
        self.assertEqual(wf_dom.role, "domain-server")

        # Generic Spring Boot
        sb = by_pid[6001]
        self.assertEqual(sb.family, "generic")
        self.assertEqual(sb.server_name, "checkout-service")
        self.assertEqual(sb.systemd_unit, "checkout-api.service")
        self.assertNotIn("Passw0rd!", " ".join(sb.argv))

    def test_aliases_stable_unique_and_empty_target_resolution(self):
        ctx, fake = self._setup_ctx()
        try:
            t1 = ctx.targets.discover(refresh=True)
            aliases_1 = [t.alias for t in t1]
            self.assertEqual(len(aliases_1), len(set(aliases_1)))

            t2 = ctx.targets.discover(refresh=True)
            self.assertEqual([t.alias for t in t2], aliases_1)

            # Multiple non-helper JVMs -> empty target refused with list
            _, err = ctx.targets.resolve("")
            self.assertIn("Multiple or zero", err)
            self.assertIn("tomcat-app1", err)

            # Resolve by alias and by PID
            tgt_a, err_a = ctx.targets.resolve("tomcat-app1")
            self.assertIsNone(err_a)
            self.assertEqual(tgt_a.pid, 1001)
            tgt_p, err_p = ctx.targets.resolve("2002")
            self.assertIsNone(err_p)
            self.assertEqual(tgt_p.server_name, "ManagedServer1")
        finally:
            fake.detach(ctx)

    def test_single_non_helper_allows_empty_target_and_manual_registration(self):
        tmp = Path(tempfile.mkdtemp())
        settings = Settings(cache_dir=tmp, audit_log_path=tmp / "audit.jsonl")
        ctx = AppContext.from_env()
        ctx.settings = settings
        ctx.remote.settings = settings
        ctx.targets = TargetRegistry(ctx)

        one_jvm = (
            "@@PORTS_START\n@@PORTS_END\n@@CGROUP_MEM\n"
            "@@PID 2000\nPPID=1\nUSER=weblogic\nETIMES=90\nEXE=/usr/bin/java\nCWD=/u01/dom\n"
            "CMDLINE=/usr/bin/java\x1fweblogic.NodeManager\nRSS=10000 kB\nUNIT=\nPRIVATE_TMP=\n"
            "@@PID 1001\nPPID=1\nUSER=tomcat\nETIMES=90\nEXE=/usr/bin/java\nCWD=/opt/tc\n"
            "CMDLINE=/usr/bin/java\x1f-Dcatalina.base=/opt/tc\x1f-Dcatalina.home=/opt/tc\x1forg.apache.catalina.startup.Bootstrap\n"
            "RSS=50000 kB\nUNIT=\nPRIVATE_TMP=\n"
        )
        fake = FakeRunner(ssh_user="root")
        fake.add_rule(r"^bash -s$", CommandResult(stdout=one_jvm, exit_code=0))
        fake.add_rule(r"-version", CommandResult(stdout='openjdk version "17.0.9"', exit_code=0))
        fake.add_rule(r"\[ -e /opt/stopped-tc/bin/catalina\.sh \]", CommandResult(stdout="OK\n", exit_code=0))
        fake.attach(ctx, host="10.0.0.77")
        try:
            tgt, err = ctx.targets.resolve("")
            self.assertIsNone(err)
            self.assertEqual(tgt.pid, 1001)

            reg_msg = ctx.targets.register_manual("stopped-tc", "tomcat", "/opt/stopped-tc")
            self.assertIn("✅ Registered target 'stopped-tc'", reg_msg)
            all_tgts = ctx.targets.discover(refresh=True)
            self.assertIn("stopped-tc", [t.alias for t in all_tgts])
        finally:
            fake.detach(ctx)


if __name__ == "__main__":
    unittest.main()
