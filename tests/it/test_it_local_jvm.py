"""
Local JDK integration tests:
1. jcmd Thread.print -l & GC.heap_info against SampleApp
2. Real AppServerDebug JDI helper against SampleApp over JDWP (snapshot, condition,
   non-suspension heartbeat check, exception catch, pending class, expiry,
   suspend + step + inspect + watchdog auto-resume, detach).

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ["APPSERVER_CACHE_DIR"] = tempfile.mkdtemp()

from appserver_mcp.context import AppContext, Settings  # noqa: E402
from appserver_mcp.jdwp.helper import DebugSession, format_snapshot  # noqa: E402
from appserver_mcp.server import find_local_jdk  # noqa: E402
from appserver_mcp.threaddump import analyze_hotspot_dump  # noqa: E402


def _free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LocalJvmAndJdiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jdk_home, _, cls.has_jdi = find_local_jdk()
        if cls.jdk_home is None:
            raise unittest.SkipTest("No local JDK 11+ found")
        ext = ".exe" if os.name == "nt" else ""
        cls.java_bin = cls.jdk_home / "bin" / f"java{ext}"
        cls.javac_bin = cls.jdk_home / "bin" / f"javac{ext}"
        cls.jcmd_bin = cls.jdk_home / "bin" / f"jcmd{ext}"
        if not cls.jcmd_bin.is_file() or not cls.has_jdi:
            raise unittest.SkipTest("Local JDK with jcmd and jdk.jdi required")

        cls.tmp_classes = Path(tempfile.mkdtemp())
        cls.sample_java = Path(__file__).resolve().parent / "SampleApp.java"
        comp = subprocess.run(
            [str(cls.javac_bin), "-g", "-d", str(cls.tmp_classes), str(cls.sample_java)],
            capture_output=True,
            text=True,
            check=False,
        )
        if comp.returncode != 0:
            raise RuntimeError(f"Failed to compile SampleApp.java: {comp.stderr}")

    def _start_sample_app(self, jdwp_port: int = 0):
        cmd = [str(self.java_bin)]
        if jdwp_port > 0:
            cmd.append(f"-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:{jdwp_port}")
        cmd.extend(["-cp", str(self.tmp_classes), "com.example.sample.SampleApp"])
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        heartbeats: list[int] = []
        heartbeats2: list[int] = []
        self.heartbeats2 = heartbeats2

        def _drain():
            assert proc.stdout is not None
            for line in proc.stdout:
                m = re.search(r"HEARTBEAT=(\d+)", line)
                if m:
                    heartbeats.append(int(m.group(1)))
                m2 = re.search(r"HEARTBEAT2=(\d+)", line)
                if m2:
                    heartbeats2.append(int(m2.group(1)))

        threading.Thread(target=_drain, daemon=True).start()
        return proc, heartbeats

    def _stop_proc(self, proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def test_jcmd_thread_dump_and_heap_info_against_sample_app(self):
        proc, _ = self._start_sample_app()
        try:
            time.sleep(1.2)
            td = subprocess.run(
                [str(self.jcmd_bin), str(proc.pid), "Thread.print", "-l"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(td.returncode, 0, td.stderr)
            analysis = analyze_hotspot_dump(td.stdout)
            self.assertIn("sample-worker", [t.name for t in analysis.threads])

            hi = subprocess.run(
                [str(self.jcmd_bin), str(proc.pid), "GC.heap_info"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(hi.returncode, 0, hi.stderr)
            self.assertIn("used", hi.stdout.lower())
        finally:
            self._stop_proc(proc)

    def test_jdi_snapshot_pending_catch_expiry_and_suspend_watchdog(self):
        jdwp_port = _free_local_port()
        proc, heartbeats = self._start_sample_app(jdwp_port=jdwp_port)

        tmp_cache = Path(tempfile.mkdtemp())
        ctx = AppContext.from_env()
        ctx.settings = Settings(
            cache_dir=tmp_cache,
            audit_log_path=tmp_cache / "audit.jsonl",
            enable_debug=True,
            allow_suspend=True,
            suspend_timeout_seconds=3,
            source_roots=(str(Path(__file__).resolve().parent),),
        )

        # Wait until SampleApp is listening on jdwp_port
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if heartbeats:
                break
            time.sleep(0.1)

        dbg = DebugSession(
            debug_session_id="dbg-it01",
            ssh_session_name="local",
            target_alias="sample-app",
            ctx=ctx,
            direct_port=jdwp_port,
        )
        try:
            ok, msg = dbg.start()
            self.assertTrue(ok, msg)

            # 1. classes lookup
            cevs, cerr = dbg.send_command("classes", {"pattern": "SampleApp", "limit": 20})
            self.assertIsNone(cerr)
            names = [it["name"] for it in cevs[0]["items"]]
            self.assertIn("com.example.sample.SampleApp", names)

            # 2. Pending breakpoint on LateClass (loaded after 3s)
            p_evs, _ = dbg.send_command(
                "break",
                {"class": "com.example.sample.LateClass", "line": 70, "mode": "snapshot", "hits": 1, "expires": 30},
            )
            self.assertTrue(p_evs[0]["pending"], f"Expected LateClass pending=True: {p_evs}")

            # 3. Snapshot breakpoint in SampleApp.process (line 52) with condition
            s_evs, _ = dbg.send_command(
                "break",
                {"class": "com.example.sample.SampleApp", "line": 52, "mode": "snapshot", "cond": "orderId!=0", "hits": 2, "expires": 60, "depth": 10, "objdepth": 1},
            )
            self.assertEqual(s_evs[0]["event"], "breakpoint", f"Unexpected break response: {s_evs}")
            self.assertGreaterEqual(s_evs[0]["armed"], 1)

            hits = dbg.wait_for_hits(timeout_seconds=10, max_hits=2)
            self.assertGreaterEqual(len(hits), 1)
            rendered = format_snapshot(hits[0], source_roots=ctx.settings.source_roots)
            self.assertIn("SampleApp.process", rendered)
            self.assertIn('"***"', rendered)  # password & localSecret redacted
            self.assertNotIn("SuperSecretSamplePassword", rendered)

            # Assert heartbeat keeps increasing during and after snapshot hits!
            hb_at_hit = heartbeats[-1] if heartbeats else 0
            time.sleep(1.3)
            self.assertGreater(heartbeats[-1], hb_at_hit, "SampleApp heartbeat stopped after snapshot hit!")

            # 4. Exception catch on NullPointerException inside com.example.sample
            ex_evs, _ = dbg.send_command(
                "catch",
                {"class": "java.lang.NullPointerException", "filter": "com.example.sample", "caught": "true", "uncaught": "true", "hits": 1, "expires": 30},
            )
            self.assertEqual(ex_evs[0]["event"], "catch")

            # Wait for exception catch and/or LateClass pending breakpoint hit
            got_exc = False
            got_late = False
            wait_end = time.monotonic() + 10.0
            while time.monotonic() < wait_end and not (got_exc and got_late):
                batch = dbg.wait_for_hits(timeout_seconds=3, max_hits=10)
                for h in batch:
                    if h.get("exception"):
                        got_exc = True
                    if (h.get("location") or {}).get("class") == "com.example.sample.LateClass":
                        got_late = True
            self.assertTrue(got_exc, "Expected NullPointerException snapshot hit")
            self.assertTrue(got_late, "Expected pending LateClass snapshot hit")

            # Clear remaining breakpoints before suspend test
            dbg.send_command("clear", {"bp_id": "all"})

            # 5. Breakpoint expiry test (10s minimum expiry)
            exp_evs, _ = dbg.send_command(
                "break",
                {"class": "com.example.sample.SampleApp", "line": 52, "mode": "snapshot", "cond": "orderId==-999", "hits": 1, "expires": 10},
            )
            bp_exp_id = exp_evs[0]["bp_id"]
            time.sleep(11.0)
            lst_evs, _ = dbg.send_command("list")
            remaining_ids = [b["bp_id"] for b in lst_evs[0]["breakpoints"]]
            self.assertNotIn(bp_exp_id, remaining_ids)

            # 6. Suspend mode: step over, inspect (redacted + items), and watchdog auto-resume (3s)
            susp_evs, _ = dbg.send_command(
                "break",
                {"class": "com.example.sample.SampleApp", "line": 50, "mode": "suspend", "hits": 1, "expires": 60},
            )
            self.assertEqual(susp_evs[0]["event"], "breakpoint")
            shits = dbg.wait_for_hits(timeout_seconds=5, max_hits=1)
            self.assertEqual(len(shits), 1)

            step_evs, _ = dbg.send_command("step", {"kind": "over"})
            self.assertEqual(step_evs[0]["event"], "step")

            insp_pw, _ = dbg.send_command("inspect", {"path": "this.password", "frame": 0})
            self.assertEqual(insp_pw[0]["value"], "***")

            insp_items, _ = dbg.send_command("inspect", {"path": "this.items", "frame": 0})
            self.assertIn("size=2", str(insp_items[0]["value"]))

            # Wait > 3s for watchdog auto-resume and verify heartbeat advances again
            hb_while_suspended = heartbeats[-1]
            time.sleep(4.2)
            self.assertTrue(any("Watchdog auto-resumed" in n for n in dbg.async_notices))
            self.assertGreater(heartbeats[-1], hb_while_suspended)

            # 7. Detach leaves SampleApp running
            dbg.close()
            self.assertIsNone(proc.poll(), "SampleApp should stay alive after detach")
        finally:
            dbg.close()
            self._stop_proc(proc)

    def test_suspend_second_thread_hit_is_not_left_suspended(self):
        """Two threads hit one suspend breakpoint: only the first is held; the other must keep running."""
        jdwp_port = _free_local_port()
        proc, heartbeats = self._start_sample_app(jdwp_port=jdwp_port)
        heartbeats2 = self.heartbeats2

        tmp_cache = Path(tempfile.mkdtemp())
        ctx = AppContext.from_env()
        ctx.settings = Settings(
            cache_dir=tmp_cache,
            audit_log_path=tmp_cache / "audit.jsonl",
            enable_debug=True,
            allow_suspend=True,
            # Long watchdog so the test proves the fix, not the watchdog.
            suspend_timeout_seconds=120,
        )

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not (heartbeats and heartbeats2):
            time.sleep(0.1)

        dbg = DebugSession(
            debug_session_id="dbg-it02",
            ssh_session_name="local",
            target_alias="sample-app",
            ctx=ctx,
            direct_port=jdwp_port,
        )
        try:
            ok, msg = dbg.start()
            self.assertTrue(ok, msg)

            evs, _ = dbg.send_command(
                "break",
                {"class": "com.example.sample.SampleApp", "line": 50, "mode": "suspend", "hits": 2, "expires": 60},
            )
            self.assertEqual(evs[0]["event"], "breakpoint", evs)

            hits: list = []
            collect_end = time.monotonic() + 10.0
            while len(hits) < 2 and time.monotonic() < collect_end:
                hits.extend(dbg.wait_for_hits(timeout_seconds=2, max_hits=2 - len(hits)))
            self.assertEqual(len(hits), 2, f"Expected both threads to hit: {hits}")
            self.assertEqual(len({h.get("thread") for h in hits}), 2, "Hits should come from two different threads")
            # The notice line follows the hit line; give the reader thread a moment to process it.
            notice_end = time.monotonic() + 3.0
            while time.monotonic() < notice_end and not any(
                "captured as a snapshot and resumed" in n for n in dbg.async_notices
            ):
                time.sleep(0.1)
            self.assertTrue(
                any("captured as a snapshot and resumed" in n for n in dbg.async_notices),
                f"Expected a suspend_skipped notice: {dbg.async_notices}",
            )

            # Exactly one worker is held; the other keeps beating.
            hb1, hb2 = heartbeats[-1], heartbeats2[-1]
            time.sleep(2.5)
            advanced = [heartbeats[-1] > hb1, heartbeats2[-1] > hb2]
            self.assertEqual(sorted(advanced), [False, True], f"Expected one held, one running: {advanced}")

            # One resume must release the held thread; afterwards both workers run.
            r_evs, _ = dbg.send_command("resume")
            self.assertEqual(r_evs[0]["event"], "resume", r_evs)
            hb1, hb2 = heartbeats[-1], heartbeats2[-1]
            time.sleep(2.5)
            self.assertGreater(heartbeats[-1], hb1, "sample-worker still suspended after resume")
            self.assertGreater(heartbeats2[-1], hb2, "sample-worker-2 still suspended after resume")
        finally:
            dbg.close()
            self._stop_proc(proc)


if __name__ == "__main__":
    unittest.main()
