"""
Unit tests for safety helpers, quoting, validation, redaction, and HTTP security.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ["APPSERVER_CACHE_DIR"] = tempfile.mkdtemp()

from appserver_mcp.context import Settings  # noqa: E402
from appserver_mcp.safety import (  # noqa: E402
    _HOST_RE,
    _NAME_RE,
    _USER_RE,
    _p,
    _q,
    _valid,
    check_protected,
    check_read_only,
    is_secret_name,
    redact_pairs,
    redact_text,
    validate_jvm_option,
    validate_path,
)
from appserver_mcp import server  # noqa: E402


class QuotingAndValidationTests(unittest.TestCase):
    def test_q_quotes_shell_metacharacters(self):
        evil = "hello; rm -rf / #"
        self.assertEqual(shlex.split(f"echo {_q(evil)}"), ["echo", evil])

    def test_p_prefixes_leading_dash(self):
        self.assertEqual(shlex.split(f"cat {_p('-rf')}"), ["cat", "./-rf"])
        self.assertEqual(shlex.split(f"cat {_p('/opt/tomcat/logs/catalina.out')}"), ["cat", "/opt/tomcat/logs/catalina.out"])

    def test_valid_rejects_metacharacters_and_leading_dash(self):
        with self.assertRaises(ValueError):
            _valid("prod; id", _NAME_RE, "session_name")
        with self.assertRaises(ValueError):
            _valid("-evil", _NAME_RE, "session_name")
        with self.assertRaises(ValueError):
            _valid("host$(whoami)", _HOST_RE, "host")
        with self.assertRaises(ValueError):
            _valid("root;id", _USER_RE, "username")
        self.assertEqual(_valid("uat-box_1", _NAME_RE, "session_name"), "uat-box_1")

    def test_validate_path_rejects_leading_dash_and_newlines(self):
        with self.assertRaises(ValueError):
            validate_path("-rf")
        with self.assertRaises(ValueError):
            validate_path("/tmp/a\nb")
        with self.assertRaises(ValueError):
            validate_path("")
        self.assertEqual(validate_path("/opt/app/setenv.sh"), "/opt/app/setenv.sh")

    def test_validate_jvm_option(self):
        self.assertEqual(validate_jvm_option("-Xmx2g"), "-Xmx2g")
        self.assertEqual(validate_jvm_option("-XX:+HeapDumpOnOutOfMemoryError"), "-XX:+HeapDumpOnOutOfMemoryError")
        self.assertEqual(validate_jvm_option("-Dapp.env=uat"), "-Dapp.env=uat")
        for bad in ("-Xmx2g; id", "Xmx2g", "-Dfoo=$(id)", "-Dfoo=`id`", "-Xms1g -Xmx2g"):
            with self.assertRaises(ValueError):
                validate_jvm_option(bad)

    def test_connect_rejects_bad_host_and_session(self):
        import asyncio

        out = asyncio.run(server.appserver_connect(host="evil;id"))
        self.assertIn("❌ Invalid host", out)
        out2 = asyncio.run(server.appserver_connect(host="10.0.0.1", session_name="-bad"))
        self.assertIn("❌ Invalid session_name", out2)


class RedactionTests(unittest.TestCase):
    def test_secret_names_and_pan_word_boundary(self):
        for name in ("password", "db.passwd", "pwd", "client_secret", "authToken", "api_key", "api-key",
                     "private_key", "authorization", "cookie", "JSESSIONID", "cvv", "pan", "card.pan", "pan_number"):
            self.assertTrue(is_secret_name(name), f"Expected secret: {name}")
        for safe in ("company", "companyName", "expand", "panel", "span", "orderId", "customerName"):
            self.assertFalse(is_secret_name(safe), f"Did not expect secret: {safe}")

    def test_redact_pairs_preserves_company_and_masks_pan(self):
        self.assertEqual(redact_pairs("company", "Acme Corp"), "Acme Corp")
        self.assertEqual(redact_pairs("expand", "items"), "items")
        self.assertEqual(redact_pairs("card.pan", "4111111111111111"), "***")
        self.assertEqual(redact_pairs("db.password", "s3cret"), "***")

    def test_redact_text_covers_all_patterns(self):
        sample = (
            "company=Acme expand=true "
            "-Ddb.password=hunter2 "
            '{"apiKey": "tok12345", "company": "Acme"} '
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def "
            "Authorization: Basic dXNlcjpwYXNz "
            "url=jdbc:postgresql://scott:tiger@db.internal:5432/app?password=secret123;ssl=true "
            "wl={AES256}AbCdEf12345== was={xor}Lz4sLCwx "
            "card=4111111111111111 nonluhn=4111111111111112"
        )
        red = redact_text(sample)
        self.assertIn("company=Acme", red)
        self.assertIn("expand=true", red)
        self.assertIn("-Ddb.password=***", red)
        self.assertNotIn("hunter2", red)
        self.assertIn('"apiKey": "***"', red)
        self.assertNotIn("tok12345", red)
        self.assertIn("Authorization: Bearer ***", red)
        self.assertNotIn("eyJhbGci", red)
        self.assertIn("Authorization: Basic ***", red)
        self.assertNotIn("dXNlcjpwYXNz", red)
        self.assertIn("jdbc:postgresql://scott:***@db.internal:5432/app?password=***;ssl=true", red)
        self.assertNotIn("tiger", red)
        self.assertNotIn("secret123", red)
        self.assertIn("{AES256}***", red)
        self.assertIn("{xor}***", red)
        self.assertNotIn("AbCdEf12345", red)
        self.assertIn("****1111", red)
        self.assertNotIn("4111111111111111", red)
        self.assertIn("4111111111111112", red)


class PolicyAndHttpTests(unittest.TestCase):
    def test_read_only_and_protected_checks(self):
        ro = Settings(cache_dir=Path(tempfile.gettempdir()), read_only=True)
        self.assertIn("Read-only mode", check_read_only(ro, "appserver_restart"))

        rw = Settings(cache_dir=Path(tempfile.gettempdir()), read_only=False, protected_sessions=("prod*", "live*"))
        self.assertIsNone(check_read_only(rw, "appserver_restart"))
        self.assertIn("allow_protected=true", check_protected(rw, "prod-eu", "appserver_restart", allow_protected=False))
        self.assertIsNone(check_protected(rw, "prod-eu", "appserver_restart", allow_protected=True))
        self.assertIn("JDWP tools are always disabled", check_protected(rw, "live1", "jdwp_enable", allow_protected=True, is_jdwp=True))
        self.assertIsNone(check_protected(rw, "uat-1", "jdwp_enable", allow_protected=False, is_jdwp=True))

    def test_http_non_loopback_requires_token(self):
        env = {"MCP_TRANSPORT": "streamable-http", "HOST": "0.0.0.0"}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("APPSERVER_HTTP_TOKEN", None)
            with self.assertRaises(SystemExit) as cm:
                server.main()
            self.assertEqual(cm.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
