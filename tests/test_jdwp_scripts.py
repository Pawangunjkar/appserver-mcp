"""
Unit tests for JDWP config enable/disable scripts, gating rules, and SSHTunnel.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

import paramiko

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ["APPSERVER_CACHE_DIR"] = tempfile.mkdtemp()

from appserver_mcp import server  # noqa: E402
from appserver_mcp.context import Settings  # noqa: E402
from appserver_mcp.discovery import TargetRegistry  # noqa: E402
from appserver_mcp.ssh_manager import CommandResult, SSHTunnel  # noqa: E402
from tests.fake_remote import FakeRunner  # noqa: E402
from tests.test_plans_and_ops import VirtualFsState, _extract_plan_id, _fx  # noqa: E402


class JdwpScriptsAndGatingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.orig_settings = server.ctx.settings
        server.ctx.settings = Settings(
            cache_dir=self.tmp,
            audit_log_path=self.tmp / "audit.jsonl",
            enable_debug=True,
        )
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
        self.fake.add_rule(r"ss -ltnH", CommandResult(stdout="LISTEN 0 100 0.0.0.0:8080\n", exit_code=0))
        self.fake.add_rule(r"systemctl show -p Environment", CommandResult(stdout="JAVA_TOOL_OPTIONS=-XX:+UseG1GC\n", exit_code=0))
        self.fake.add_rule(r"^systemctl daemon-reload$", CommandResult(exit_code=0))
        self.fake.add_rule(r"servers/nodeagent", CommandResult(stdout="STANDALONE\n", exit_code=0))
        self.fake.add_rule(r"ls -1 /u01/domains/prod_domain/config/jdbc", CommandResult(stdout="", exit_code=0))
        self.vfs.install_rules(self.fake)
        self.fake.attach(server.ctx, session_name="uat", host="10.0.0.55")
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self.fake.detach(server.ctx, "uat")
        server.ctx.settings = self.orig_settings
        server.ctx.remote.settings = self.orig_settings

    def test_gating_debug_disabled_protected_session_and_read_only(self):
        async def run():
            server.ctx.settings = Settings(cache_dir=self.tmp, enable_debug=False)
            self.assertIn("APPSERVER_ENABLE_DEBUG=false", await server.mcp._tool_manager.get_tool("jdwp_status").fn(target="weblogic-adminserver", session_name="uat"))
            self.assertIn("APPSERVER_ENABLE_DEBUG=false", await server.mcp._tool_manager.get_tool("jdwp_enable").fn(target="weblogic-adminserver", session_name="uat"))

            server.ctx.settings = Settings(cache_dir=self.tmp, enable_debug=True, protected_sessions=("prod*",))
            self.assertIn("Protected session", await server.mcp._tool_manager.get_tool("jdwp_status").fn(target="weblogic-adminserver", session_name="prod-eu"))
            self.assertIn("Protected session", await server.mcp._tool_manager.get_tool("jdwp_enable").fn(target="weblogic-adminserver", session_name="prod-eu"))

            server.ctx.settings = Settings(cache_dir=self.tmp, enable_debug=True, read_only=True)
            self.assertIn("Read-only mode", await server.mcp._tool_manager.get_tool("jdwp_enable").fn(target="weblogic-adminserver", session_name="uat"))

        asyncio.run(run())

    def test_enable_refuses_when_already_configured(self):
        async def run():
            # tomcat-app1 already has JDWP on 5005 in discovery
            out = await server.mcp._tool_manager.get_tool("jdwp_enable").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("already active", out)

        asyncio.run(run())

    def test_enable_and_disable_across_families(self):
        async def run():
            en = server.mcp._tool_manager.get_tool("jdwp_enable").fn
            dis = server.mcp._tool_manager.get_tool("jdwp_disable").fn

            # 1. WebLogic AdminServer: loopback only, server-scoped
            prev = await en(target="weblogic-adminserver", session_name="uat")
            self.assertIn("127.0.0.1:", prev)
            pid = _extract_plan_id(prev)
            res = await en(target="weblogic-adminserver", plan_id=pid, confirm=True, session_name="uat")
            self.assertIn("✅ Loopback JDWP enabled", res)
            ov = self.vfs.files["/u01/domains/prod_domain/bin/setUserOverrides.sh"]
            self.assertIn("address=127.0.0.1:", ov)
            self.assertIn('SERVER_NAME}" = "AdminServer"', ov)

            # Disable removes it cleanly
            dprev = await dis(target="weblogic-adminserver", session_name="uat")
            dpid = _extract_plan_id(dprev)
            await dis(target="weblogic-adminserver", plan_id=dpid, confirm=True, session_name="uat")
            self.assertNotIn("jdwp", self.vfs.files["/u01/domains/prod_domain/bin/setUserOverrides.sh"])

            # 2. WebSphere standalone: records token and removes cleanly
            wprev = await en(target="websphere-server1", session_name="uat")
            wpid = _extract_plan_id(wprev)
            await en(target="websphere-server1", plan_id=wpid, confirm=True, session_name="uat")
            was_xml = self.vfs.files["/opt/IBM/WebSphere/AppServer/profiles/AppSrv01/config/cells/Cell01/nodes/Node01/servers/server1/server.xml"]
            self.assertIn("address=127.0.0.1:", was_xml)
            wdprev = await dis(target="websphere-server1", session_name="uat")
            wdpid = _extract_plan_id(wdprev)
            await dis(target="websphere-server1", plan_id=wdpid, confirm=True, session_name="uat")
            was_xml_after = self.vfs.files["/opt/IBM/WebSphere/AppServer/profiles/AppSrv01/config/cells/Cell01/nodes/Node01/servers/server1/server.xml"]
            self.assertNotIn("jdwp", was_xml_after)

            # 3. JBoss standalone
            jprev = await en(target="jboss-wildfly-node1", session_name="uat")
            jpid = _extract_plan_id(jprev)
            await en(target="jboss-wildfly-node1", plan_id=jpid, confirm=True, session_name="uat")
            self.assertIn("address=127.0.0.1:", self.vfs.files["/opt/wildfly/bin/standalone.conf"])

            # 4. External JDWP (Liberty has it in JAVA_TOOL_OPTIONS, no marker) -> disable refuses
            ext_ref = await dis(target="liberty-checkout", session_name="uat")
            self.assertIn("Refusing to edit external configuration", ext_ref)

        asyncio.run(run())


class SSHTunnelLocalTests(unittest.TestCase):
    def test_ssh_tunnel_forwards_tcp_bytes(self):
        # Local echo server simulating JDWP target port on 127.0.0.1
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(2)
        echo_port = echo_srv.getsockname()[1]

        def _echo_loop():
            try:
                conn, _ = echo_srv.accept()
                with conn:
                    data = conn.recv(1024)
                    if data:
                        conn.sendall(b"ECHO:" + data)
            except OSError:
                pass

        threading.Thread(target=_echo_loop, daemon=True).start()

        host_key = paramiko.RSAKey.generate(2048)

        class _TestSshServer(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                return paramiko.AUTH_SUCCESSFUL

            def check_channel_direct_tcpip_request(self, chanid, origin, destination):
                return paramiko.OPEN_SUCCEEDED

        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        ssh_port = srv_sock.getsockname()[1]

        def _ssh_accept():
            conn, _ = srv_sock.accept()
            t = paramiko.Transport(conn)
            t.add_server_key(host_key)
            t.start_server(server=_TestSshServer())
            chan = t.accept(timeout=5)
            if chan is not None:
                remote = socket.create_connection(("127.0.0.1", echo_port), timeout=5)
                def _cp(src, dst):
                    try:
                        while True:
                            buf = src.recv(4096)
                            if not buf:
                                break
                            dst.sendall(buf)
                    except Exception:
                        pass
                    finally:
                        try:
                            dst.close()
                        except Exception:
                            pass
                threading.Thread(target=_cp, args=(chan, remote), daemon=True).start()
                threading.Thread(target=_cp, args=(remote, chan), daemon=True).start()

        threading.Thread(target=_ssh_accept, daemon=True).start()

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect("127.0.0.1", port=ssh_port, username="u", password="p", allow_agent=False, look_for_keys=False)
        tunnel = SSHTunnel(client.get_transport(), echo_port)
        try:
            lport = tunnel.start()
            with socket.create_connection(("127.0.0.1", lport), timeout=5) as c:
                c.sendall(b"JDWP-Handshake")
                reply = c.recv(1024)
            self.assertEqual(reply, b"ECHO:JDWP-Handshake")
        finally:
            tunnel.close()
            client.close()
            srv_sock.close()
            echo_srv.close()


if __name__ == "__main__":
    unittest.main()
