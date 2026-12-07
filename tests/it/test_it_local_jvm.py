"""
Local JDK integration tests (jcmd Thread.print -l & GC.heap_info against SampleApp).
JDWP / JDI helper tests are added in Phase 5.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from appserver_mcp.server import find_local_jdk  # noqa: E402
from appserver_mcp.threaddump import analyze_hotspot_dump  # noqa: E402


class LocalJcmdIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jdk_home, _, cls.has_jdi = find_local_jdk()
        if cls.jdk_home is None:
            raise unittest.SkipTest("No local JDK 11+ found")
        ext = ".exe" if os.name == "nt" else ""
        cls.java_bin = cls.jdk_home / "bin" / f"java{ext}"
        cls.javac_bin = cls.jdk_home / "bin" / f"javac{ext}"
        cls.jcmd_bin = cls.jdk_home / "bin" / f"jcmd{ext}"
        if not cls.jcmd_bin.is_file():
            raise unittest.SkipTest("Local jcmd not found")

        cls.tmp_classes = Path(tempfile.mkdtemp())
        sample_java = Path(__file__).resolve().parent / "SampleApp.java"
        comp = subprocess.run(
            [str(cls.javac_bin), "-g", "-d", str(cls.tmp_classes), str(sample_java)],
            capture_output=True,
            text=True,
            check=False,
        )
        if comp.returncode != 0:
            raise RuntimeError(f"Failed to compile SampleApp.java: {comp.stderr}")

    def test_jcmd_thread_dump_and_heap_info_against_sample_app(self):
        proc = subprocess.Popen(
            [str(self.java_bin), "-cp", str(self.tmp_classes), "com.example.sample.SampleApp"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # Wait briefly for sample-worker thread to start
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
            names = [t.name for t in analysis.threads]
            self.assertIn("sample-worker", names)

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
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
