"""
Unit tests for PlanStore, RemoteRunner owner elevation, and AuditLog.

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

from appserver_mcp.audit import AuditLog  # noqa: E402
from appserver_mcp.context import AppContext, Settings  # noqa: E402
from appserver_mcp.plans import PlanStore  # noqa: E402
from appserver_mcp.ssh_manager import CommandResult  # noqa: E402
from tests.fake_remote import FakeRunner  # noqa: E402


class PlanStoreTests(unittest.TestCase):
    def test_preview_then_apply_and_reject_reuse_and_mismatch(self):
        store = PlanStore(ttl_seconds=900)
        plan = store.create(
            tool="dummy_edit",
            session_name="uat",
            target_alias="tomcat-app",
            summary="Add -Xmx1g",
            preview_text="--- a\n+++ b\n+-Xmx1g",
            file_hashes={"/opt/tomcat/bin/setenv.sh": "abc123"},
            payload={"option": "-Xmx1g"},
        )
        preview = store.format_preview(plan)
        self.assertIn(plan.plan_id, preview)
        self.assertIn("confirm=true", preview)

        # Wrong tool
        _, err = store.validate(plan.plan_id, "other_tool", "uat", "tomcat-app", {"/opt/tomcat/bin/setenv.sh": "abc123"})
        self.assertIn("belongs to 'dummy_edit'", err)

        # Wrong target
        _, err = store.validate(plan.plan_id, "dummy_edit", "uat", "other-target", {"/opt/tomcat/bin/setenv.sh": "abc123"})
        self.assertIn("belongs to target", err)

        # Changed file hash
        _, err = store.validate(plan.plan_id, "dummy_edit", "uat", "tomcat-app", {"/opt/tomcat/bin/setenv.sh": "changed"})
        self.assertIn("changed since preview", err)

        # Valid apply
        got, err = store.validate(plan.plan_id, "dummy_edit", "uat", "tomcat-app", {"/opt/tomcat/bin/setenv.sh": "abc123"})
        self.assertIsNone(err)
        self.assertEqual(got.payload["option"], "-Xmx1g")

        # Cannot reuse
        _, err = store.validate(plan.plan_id, "dummy_edit", "uat", "tomcat-app", {"/opt/tomcat/bin/setenv.sh": "abc123"})
        self.assertIn("already been applied", err)

    def test_expired_plan_rejected(self):
        store = PlanStore(ttl_seconds=10)
        plan = store.create("dummy_edit", "uat", "t1", "sum", "prev")
        plan.created_monotonic -= 20
        _, err = store.validate(plan.plan_id, "dummy_edit", "uat", "t1")
        self.assertIn("expired", err)


class RemoteRunnerTests(unittest.TestCase):
    def _ctx(self, use_sudo: bool = False) -> AppContext:
        tmp = Path(tempfile.mkdtemp())
        settings = Settings(cache_dir=tmp, audit_log_path=tmp / "audit.jsonl", use_sudo=use_sudo)
        ctx = AppContext.from_env()
        ctx.settings = settings
        ctx.remote.settings = settings
        ctx.audit = AuditLog(tmp / "audit.jsonl")
        return ctx

    def test_run_as_root_uses_runuser(self):
        ctx = self._ctx()
        fake = FakeRunner(ssh_user="root")
        fake.add_rule(r"runuser -u tomcat", CommandResult(stdout="ok", exit_code=0))
        fake.attach(ctx)
        try:
            res = ctx.remote.run_as("tomcat", "jcmd 123 VM.version")
            self.assertTrue(res.ok)
            self.assertIn("runuser -u tomcat -- sh -c 'jcmd 123 VM.version'", fake.commands[-1])
        finally:
            fake.detach(ctx)

    def test_run_as_sudo_prompts_error_handled(self):
        ctx = self._ctx(use_sudo=True)
        fake = FakeRunner(ssh_user="ops")
        fake.add_rule(r"sudo -n -u weblogic", CommandResult(stderr="sudo: a password is required", exit_code=1))
        fake.attach(ctx)
        try:
            res = ctx.remote.run_as("weblogic", "jcmd 456 VM.version")
            self.assertFalse(res.ok)
            self.assertIn("sudo needs a password for weblogic", res.error)
        finally:
            fake.detach(ctx)

    def test_write_file_preserving_owner_restores_on_sh_syntax_error(self):
        ctx = self._ctx()
        fake = FakeRunner(ssh_user="tomcat")
        fake.add_rule(r"^test -e ", CommandResult(exit_code=0))
        fake.add_rule(r"^cp -p .*\.bak$", CommandResult(exit_code=0))
        fake.add_rule(r"^cat > ", CommandResult(exit_code=0))
        fake.add_rule(r"^sh -n ", CommandResult(stderr="syntax error: unexpected EOF", exit_code=2))
        fake.add_rule(r"^cp -p .*\.bak ", CommandResult(exit_code=0))
        fake.attach(ctx)
        try:
            ok, bak, err = ctx.remote.write_file_preserving_owner(
                "/opt/tomcat/bin/setenv.sh",
                "if [ broken",
                owner="tomcat",
                validate_sh=True,
            )
            self.assertFalse(ok)
            self.assertIn("restored previous state", err)
            self.assertTrue(bak.endswith(".bak"))
            self.assertIn("sh -n /opt/tomcat/bin/setenv.sh", fake.commands)
        finally:
            fake.detach(ctx)

    def test_audit_log_redacts_and_reads_newest_first(self):
        tmp = Path(tempfile.mkdtemp())
        audit = AuditLog(tmp / "audit.jsonl")
        audit.record(
            session="uat",
            host="10.0.0.1",
            ssh_user="ops",
            target="tomcat-1",
            tool="dummy",
            plan_id="abcd1234",
            summary="set -Ddb.password=secret123",
            result="ok",
        )
        entries = audit.read_recent(10)
        self.assertEqual(len(entries), 1)
        self.assertIn("-Ddb.password=***", entries[0]["summary"])
        self.assertNotIn("secret123", entries[0]["summary"])


if __name__ == "__main__":
    unittest.main()
