"""
Optional read-only remote SSH integration tests.

Skipped unless APPSERVER_IT_SSH_HOST is set. Never mutates or restarts anything.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from appserver_mcp import server  # noqa: E402


@unittest.skipUnless(os.environ.get("APPSERVER_IT_SSH_HOST"), "APPSERVER_IT_SSH_HOST not set")
class RemoteSshReadOnlyIntegrationTests(unittest.TestCase):
    def test_connect_discover_describe_tail_threaddump_signals(self):
        host = os.environ["APPSERVER_IT_SSH_HOST"]
        user = os.environ.get("APPSERVER_IT_SSH_USER", "root")
        key_path = os.environ.get("APPSERVER_IT_SSH_KEY", "")
        password = os.environ.get("APPSERVER_IT_SSH_PASSWORD", "")
        port = int(os.environ.get("APPSERVER_IT_SSH_PORT", "22"))
        sess = "it-remote"

        async def run():
            tools = server.mcp._tool_manager
            conn = await tools.get_tool("appserver_connect").fn(
                host=host,
                username=user,
                password=password,
                key_path=key_path,
                port=port,
                session_name=sess,
            )
            self.assertIn("✅ Connected", conn)
            try:
                disc = await tools.get_tool("appserver_discover").fn(session_name=sess, refresh=True)
                self.assertTrue(disc)
                targets = server.ctx.targets.discover(session_name=sess, refresh=False)
                if not targets:
                    return
                first = targets[0].alias

                desc = await tools.get_tool("appserver_describe").fn(target=first, session_name=sess)
                self.assertIn(first, desc)

                tail = await tools.get_tool("appserver_tail_log").fn(target=first, log="main", lines=50, session_name=sess)
                self.assertTrue(tail)

                sigs = await tools.get_tool("appserver_health_signals").fn(target=first, session_name=sess)
                self.assertIn("Health Signals", sigs)

                td = await tools.get_tool("jvm_thread_dump").fn(target=first, session_name=sess)
                self.assertIn("Thread Dump Analysis", td)
            finally:
                tools.get_tool("appserver_disconnect").fn(session_name=sess)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
