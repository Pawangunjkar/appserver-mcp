"""
Unit tests for all 6 family adapters (read side) and Categories 2-4 tools.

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
from appserver_mcp.discovery import TargetRegistry  # noqa: E402
from appserver_mcp.families import get_adapter, parse_xml_safe  # noqa: E402
from appserver_mcp.ssh_manager import CommandResult  # noqa: E402
from tests.fake_remote import FakeRunner  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _fx(sub: str, name: str) -> str:
    return (FIXTURES / sub / name).read_text(encoding="utf-8")


class FamilyAdapterTests(unittest.TestCase):
    def setUp(self):
        server.ctx.targets = TargetRegistry(server.ctx)
        self.disc_out = _fx("discovery", "multi_family.txt")
        self.fake = FakeRunner(ssh_user="root")
        self.fake.add_rule(r"^bash -s$", CommandResult(stdout=self.disc_out, exit_code=0))
        self.fake.add_rule(r"java-8-openjdk/bin/java.*-version", CommandResult(stdout='openjdk version "1.8.0_392"', exit_code=0))
        self.fake.add_rule(r"WebSphere/AppServer/java.*-version", CommandResult(stdout='java version "1.8.0_381"\nEclipse OpenJ9 VM', exit_code=0))
        self.fake.add_rule(r"-version", CommandResult(stdout='openjdk version "17.0.9"', exit_code=0))

        # File reads for configs
        self.fake.add_rule(r"cat /opt/tomcat/app1/conf/server\.xml", CommandResult(stdout=_fx("configs", "tomcat_server.xml"), exit_code=0))
        self.fake.add_rule(r"cat /opt/tomcat/app1/conf/context\.xml", CommandResult(stdout=_fx("configs", "tomcat_context.xml"), exit_code=0))
        self.fake.add_rule(r"cat /opt/tomcat/app1/bin/setenv\.sh", CommandResult(stdout=_fx("configs", "tomcat_setenv.sh"), exit_code=0))
        self.fake.add_rule(r"ls -1 /opt/tomcat/app1/conf/Catalina/localhost", CommandResult(stdout="", exit_code=0))
        self.fake.add_rule(r"ls -1 /opt/tomcat/app1/webapps/", CommandResult(stdout="", exit_code=0))
        self.fake.add_rule(r"stat -c .* /opt/tomcat/app1/webapps/", CommandResult(stdout="directory|2026-12-01 09:00:00|/opt/tomcat/app1/webapps/ROOT\n", exit_code=0))

        self.fake.add_rule(r"cat /u01/domains/prod_domain/config/config\.xml", CommandResult(stdout=_fx("configs", "weblogic_config.xml"), exit_code=0))
        self.fake.add_rule(r"cat /u01/domains/prod_domain/config/jdbc/AppDS-jdbc\.xml", CommandResult(stdout=_fx("configs", "weblogic_AppDS_jdbc.xml"), exit_code=0))
        self.fake.add_rule(r"ls -1 /u01/domains/prod_domain/config/jdbc/", CommandResult(stdout="/u01/domains/prod_domain/config/jdbc/AppDS-jdbc.xml\n", exit_code=0))
        self.fake.add_rule(r"cat /u01/domains/prod_domain/bin/setUserOverrides\.sh", CommandResult(stderr="No such file", exit_code=1))
        self.fake.add_rule(r"cat /u01/domains/prod_domain/bin/setDomainEnv\.sh", CommandResult(stdout=_fx("configs", "weblogic_setDomainEnv.sh"), exit_code=0))

        self.fake.add_rule(r"cat .*servers/server1/server\.xml", CommandResult(stdout=_fx("configs", "twas_server.xml"), exit_code=0))
        self.fake.add_rule(r"cat .*servers/server1/resources\.xml", CommandResult(stdout=_fx("configs", "twas_resources.xml"), exit_code=0))
        self.fake.add_rule(r"cat .*resources\.xml", CommandResult(stderr="No such file", exit_code=1))
        self.fake.add_rule(r"ls -1d .*applications/\*\.ear", CommandResult(stdout="/opt/IBM/WebSphere/AppServer/profiles/AppSrv01/config/cells/Cell01/applications/Billing.ear\n", exit_code=0))
        self.fake.add_rule(r"servers/nodeagent", CommandResult(stdout="FEDERATED\n", exit_code=0))

        self.fake.add_rule(r"cat /opt/ibm/wlp/usr/servers/checkout/server\.env", CommandResult(stderr="No such file", exit_code=1))
        self.fake.add_rule(r"cat /opt/ibm/wlp/usr/servers/checkout/server\.xml", CommandResult(stdout=_fx("configs", "liberty_server.xml"), exit_code=0))
        self.fake.add_rule(r"cat /opt/ibm/wlp/usr/servers/checkout/jvm\.options", CommandResult(stdout=_fx("configs", "liberty_jvm.options"), exit_code=0))
        self.fake.add_rule(r"cat /opt/ibm/wlp/usr/shared/jvm\.options", CommandResult(stderr="No such file", exit_code=1))
        self.fake.add_rule(r"ls -1 /opt/ibm/wlp/usr/servers/checkout/dropins", CommandResult(stdout="", exit_code=0))

        self.fake.add_rule(r"cat /opt/wildfly/standalone/configuration/standalone-ha\.xml", CommandResult(stdout=_fx("configs", "wildfly_standalone.xml"), exit_code=0))
        self.fake.add_rule(r"cat /opt/wildfly/bin/standalone\.conf", CommandResult(stdout=_fx("configs", "wildfly_standalone.conf"), exit_code=0))
        self.fake.add_rule(r"ls -1 /opt/wildfly/standalone/deployments/", CommandResult(stdout="checkout.war\ncheckout.war.deployed\n", exit_code=0))

        self.fake.add_rule(r"systemctl show -p FragmentPath", CommandResult(stdout="/etc/systemd/system/checkout-api.service\n", exit_code=0))
        self.fake.add_rule(r"cat /etc/systemd/system/checkout-api\.service\.d/appserver-mcp\.conf", CommandResult(stderr="No such file", exit_code=1))
        self.fake.add_rule(r"tail -c .*catalina\.out", CommandResult(stdout=_fx("logs", "catalina.out"), exit_code=0))
        self.fake.add_rule(r"stat -c %s", CommandResult(stdout="1024\n", exit_code=0))
        self.fake.add_rule(r"date \+%z", CommandResult(stdout="+0530\n", exit_code=0))
        self.fake.add_rule(r"d=/opt/tomcat/app1/logs", CommandResult(stdout="main=/opt/tomcat/app1/logs/catalina.out\n", exit_code=0))
        self.fake.add_rule(r"stat -c .*F\|.*s\|", CommandResult(stdout="regular file|1024|2026-12-07 10:15:30\n", exit_code=0))
        self.fake.add_rule(r"ls -lh /opt/tomcat/app1/logs", CommandResult(stdout="-rw-r--r-- 1 tomcat tomcat 1.0K catalina.out\n", exit_code=0))
        self.fake.add_rule(r"test -f ", CommandResult(exit_code=0))

        self.fake.attach(server.ctx, session_name="uat", host="10.0.0.55")
        self.addCleanup(self.fake.detach, server.ctx, "uat")

    def test_xml_rejects_doctype_and_entity(self):
        with self.assertRaises(ValueError):
            parse_xml_safe('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>')

    def test_tomcat_datasources_threads_deployments(self):
        tgt, _ = server.ctx.targets.resolve("tomcat-app1", session_name="uat")
        ad = get_adapter("tomcat")
        ds, _ = ad.datasources(server.ctx, tgt, "uat")
        self.assertEqual(len(ds), 2)
        self.assertNotIn("pgpass", ds[0].url)
        self.assertNotIn("s3cret", ds[1].url)
        self.assertNotIn("inlinepass", ds[1].url)
        pools, _ = ad.thread_pools(server.ctx, tgt, "uat")
        self.assertGreaterEqual(len(pools), 2)
        deps = ad.deployments(server.ctx, tgt, "uat")
        self.assertEqual(deps[0].name, "ROOT")
        locs = ad.jvm_option_locations(server.ctx, tgt, "uat")
        self.assertEqual(locs[0].variable, "CATALINA_OPTS")

    def test_weblogic_namespaced_xml_and_nodemanager_refusal(self):
        tgt, _ = server.ctx.targets.resolve("weblogic-managedserver1", session_name="uat")
        ad = get_adapter("weblogic")
        deps = ad.deployments(server.ctx, tgt, "uat")
        self.assertEqual(deps[0].name, "checkout-ear")
        ds, _ = ad.datasources(server.ctx, tgt, "uat")
        self.assertEqual(ds[0].jndi, "jdbc/AppDS")
        self.assertEqual(ds[0].username, "checkout_user")
        refusal = ad.refusal_reason(server.ctx, tgt, "uat", "jvm_options")
        self.assertIn("cmo.setArguments", refusal)

    def test_websphere_datasources_and_federated_refusal(self):
        tgt, _ = server.ctx.targets.resolve("websphere-server1", session_name="uat")
        ad = get_adapter("websphere")
        ds, notes = ad.datasources(server.ctx, tgt, "uat")
        self.assertEqual(ds[0].jndi, "jdbc/OrderDS")
        self.assertIn("Node01/db2auth", ds[0].notes)
        self.assertIn("never resolved", notes[0])
        pools, _ = ad.thread_pools(server.ctx, tgt, "uat")
        self.assertEqual(pools[0].name, "WebContainer")
        refusal = ad.refusal_reason(server.ctx, tgt, "uat", "jvm_options")
        self.assertIn("AdminConfig.modify", refusal)

    def test_liberty_and_jboss_and_generic(self):
        lib, _ = server.ctx.targets.resolve("liberty-checkout", session_name="uat")
        lad = get_adapter("liberty")
        lds, lnotes = lad.datasources(server.ctx, lib, "uat")
        self.assertEqual(lds[0].jndi, "jdbc/CheckoutDS")
        self.assertIn("include", lnotes[0])
        self.assertEqual(lad.jvm_option_locations(server.ctx, lib, "uat")[0].variable, "jvm.options")

        wf, _ = server.ctx.targets.resolve("jboss-wildfly-node1", session_name="uat")
        jad = get_adapter("jboss")
        jds, _ = jad.datasources(server.ctx, wf, "uat")
        self.assertEqual(jds[0].jndi, "java:jboss/datasources/CheckoutDS")
        self.assertEqual(jad.deployments(server.ctx, wf, "uat")[0].name, "checkout.war")

        wf_dom, _ = server.ctx.targets.resolve("jboss-server-one", session_name="uat")
        self.assertIn("domain mode", jad.refusal_reason(server.ctx, wf_dom, "uat", "jvm_options"))

        sb, _ = server.ctx.targets.resolve("generic-checkout-service", session_name="uat")
        gad = get_adapter("generic")
        sds, _ = gad.datasources(server.ctx, sb, "uat")
        self.assertIn("***", sds[0].url)
        self.assertNotIn("Passw0rd!", sds[0].url)

    def test_tools_discover_describe_jvm_options_read_config(self):
        async def run_all():
            disc = await server.mcp._tool_manager.get_tool("appserver_discover").fn(session_name="uat", refresh=True)
            self.assertIn("tomcat-app1", disc)
            self.assertIn("NETWORK:5005", disc)

            desc = await server.mcp._tool_manager.get_tool("appserver_describe").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("PrivateTmp: True", desc)
            self.assertIn("JDWP is reachable from the network", desc)

            opts = await server.mcp._tool_manager.get_tool("appserver_jvm_options").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("CATALINA_OPTS", opts)
            self.assertIn("-XX:+HeapDumpOnOutOfMemoryError is missing", opts)

            cfg = await server.mcp._tool_manager.get_tool("appserver_read_config").fn(target="tomcat-app1", file="context", session_name="uat")
            self.assertNotIn("s3cret", cfg)
            self.assertNotIn("inlinepass", cfg)

            logs = await server.mcp._tool_manager.get_tool("appserver_list_logs").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("catalina.out", logs)

            srch = await server.mcp._tool_manager.get_tool("appserver_search_log").fn(target="tomcat-app1", pattern="HikariPool", session_name="uat")
            self.assertIn("HikariPool-1", srch)

            excs = await server.mcp._tool_manager.get_tool("appserver_exception_summary").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("OutOfMemoryError", excs)

            sigs = await server.mcp._tool_manager.get_tool("appserver_health_signals").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("stuck_tomcat", sigs)
            self.assertIn("pool_exhaustion", sigs)

            deps = await server.mcp._tool_manager.get_tool("appserver_list_deployments").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("ROOT", deps)

            dss = await server.mcp._tool_manager.get_tool("appserver_datasources").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("jdbc/AppDS", dss)

        asyncio.run(run_all())


if __name__ == "__main__":
    unittest.main()
