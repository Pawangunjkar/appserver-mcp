"""
Unit tests for log timestamp parsing, windowing, exception fingerprinting, and signal catalogue.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ["APPSERVER_CACHE_DIR"] = tempfile.mkdtemp()

from appserver_mcp.logs import (  # noqa: E402
    LogWindow,
    TimestampedLine,
    extract_exception_groups,
    filter_lines_since,
    normalize_exception_message,
    parse_log_timestamp,
    scan_signals,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "logs"


def _lines_from_fixture(name: str, tz: timezone = timezone(timedelta(hours=5, minutes=30))) -> list[TimestampedLine]:
    raw = (FIXTURES / name).read_text(encoding="utf-8").splitlines()
    out: list[TimestampedLine] = []
    last_ts = None
    for idx, line in enumerate(raw, start=1):
        ts = parse_log_timestamp(line, default_tz=tz)
        if ts is not None:
            last_ts = ts
        out.append(TimestampedLine(line_no=idx, text=line, ts=last_ts))
    return out


class LogParsingTests(unittest.TestCase):
    def test_all_six_timestamp_formats_and_continuation(self):
        ist = timezone(timedelta(hours=5, minutes=30))
        self.assertIsNotNone(parse_log_timestamp("07-Dec-2026 10:15:30.123 SEVERE [main] hi", ist))
        self.assertIsNotNone(parse_log_timestamp("####<Dec 7, 2026 10:15:30,123 AM IST> <Error> <WLS>", ist))
        self.assertIsNotNone(parse_log_timestamp("<Dec 7, 2026, 10:15:30,123 PM IST> <Info> <WLS>", ist))
        self.assertIsNotNone(parse_log_timestamp("[12/7/26 10:15:30:123 IST] 00000045 ThreadMonitor W WSVR0605W", ist))
        self.assertIsNotNone(parse_log_timestamp("[12/7/26, 10:15:30:123 IST] 0000001a id A CWWKF0011I", ist))
        self.assertIsNotNone(parse_log_timestamp("2026-12-07 10:15:30,123 ERROR [org.jboss] (t1) msg", ist))
        ts_iso = parse_log_timestamp("2026-12-07T10:15:30.123+05:30 ERROR 1234 --- [main] msg", ist)
        self.assertIsNotNone(ts_iso)
        self.assertEqual(ts_iso.utcoffset(), ist.utcoffset(None))

        # Continuation lines inherit previous timestamp
        lines = _lines_from_fixture("catalina.out", ist)
        self.assertIsNotNone(lines[4].ts)
        self.assertEqual(lines[4].ts, lines[2].ts)

    def test_since_minutes_filtering(self):
        ist = timezone(timedelta(hours=5, minutes=30))
        lines = _lines_from_fixture("catalina.out", ist)
        w = LogWindow("main", "/opt/tc/logs/catalina.out", 1.0, lines, lines[0].ts, lines[-1].ts, ist)
        # last line is 10:15:30, first line is 10:00:01 -> since_minutes=5 excludes 10:00:01
        recent = filter_lines_since(w, 5)
        self.assertFalse(any("Server startup" in item.text for item in recent))
        self.assertTrue(any("OutOfMemoryError" in item.text for item in recent))

    def test_fingerprint_groups_different_ids_and_classifies(self):
        lines = _lines_from_fixture("spring_boot.log")
        groups = extract_exception_groups(lines, app_packages=("com.acme",), debug_enabled=True, top=10)
        by_cls = {g.root_class: g for g in groups}
        self.assertIn("java.lang.NullPointerException", by_cls)
        npe = by_cls["java.lang.NullPointerException"]
        self.assertEqual(npe.count, 3)
        self.assertEqual(npe.classification, "Application bug")
        self.assertIn("jdwp_set_breakpoint", npe.next_step)
        self.assertEqual(npe.first_app_frame, "com.acme.checkout.CartService.total")

        nsme = by_cls["java.lang.NoSuchMethodError"]
        self.assertEqual(nsme.classification, "Classpath / dependency conflict")

        # Normalization replaces UUIDs/IPs/digits
        norm = normalize_exception_message("Order 12345 from 10.20.30.40 uuid 9a1b2c3d-4e5f-6789-abcd-0123456789ef failed")
        self.assertNotIn("12345", norm)
        self.assertNotIn("10.20.30.40", norm)
        self.assertNotIn("9a1b2c3d", norm)

    def test_exception_classification_nested_and_pool_and_oom(self):
        wl_lines = _lines_from_fixture("weblogic.log")
        wl_groups = extract_exception_groups(wl_lines, app_packages=("com.acme",))
        self.assertEqual(wl_groups[0].top_class, "java.lang.IllegalStateException")
        self.assertEqual(wl_groups[0].root_class, "java.net.SocketTimeoutException")
        self.assertIn("Downstream network", wl_groups[0].classification)

        tc_lines = _lines_from_fixture("catalina.out")
        tc_groups = extract_exception_groups(tc_lines, app_packages=("com.acme",))
        classes = {g.root_class: g.classification for g in tc_groups}
        self.assertEqual(classes["java.lang.OutOfMemoryError"], "OutOfMemoryError (Heap)")
        self.assertEqual(classes["java.sql.SQLTransientConnectionException"], "Datasource pool exhaustion")

    def test_signal_catalogue_fires_on_respective_fixtures(self):
        tc_sigs, tc_restarts = scan_signals(_lines_from_fixture("catalina.out"), "tomcat", [r"Server startup in"])
        tc_ids = {s.id for s in tc_sigs}
        self.assertEqual(tc_restarts, 1)
        self.assertEqual(tc_ids, {"stuck_tomcat", "pool_exhaustion", "oom"})

        wl_sigs, wl_restarts = scan_signals(_lines_from_fixture("weblogic.log"), "weblogic", [r"BEA-000360"])
        self.assertEqual(wl_restarts, 1)
        self.assertEqual({s.id for s in wl_sigs}, {"stuck_weblogic"})

        was_sigs, was_restarts = scan_signals(_lines_from_fixture("SystemOut.log"), "websphere", [r"WSVR0001I"])
        self.assertEqual(was_restarts, 1)
        self.assertEqual({s.id for s in was_sigs}, {"stuck_twas", "twas_cpu_starvation", "pool_exhaustion"})

        lib_sigs, lib_restarts = scan_signals(_lines_from_fixture("liberty_messages.log"), "liberty", [r"CWWKF0011I"])
        self.assertEqual(lib_restarts, 1)
        self.assertEqual({s.id for s in lib_sigs}, {"stuck_liberty", "startup_failure"})

        wf_sigs, wf_restarts = scan_signals(_lines_from_fixture("wildfly_server.log"), "jboss", [r"WFLYSRV0025", r"WFLYSRV0026"])
        self.assertEqual(wf_restarts, 1)
        self.assertEqual({s.id for s in wf_sigs}, {"pool_exhaustion", "startup_failure"})


if __name__ == "__main__":
    unittest.main()
