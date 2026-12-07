"""
Unit tests for HotSpot/OpenJ9 thread dump parsing, hot-thread CPU math, and Category 5 tools.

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
from appserver_mcp.ssh_manager import CommandResult  # noqa: E402
from appserver_mcp.threaddump import (  # noqa: E402
    analyze_hotspot_dump,
    analyze_openj9_javacore,
    compute_hot_threads,
    parse_openj9_meminfo,
    parse_proc_task_stats,
)
from tests.fake_remote import FakeRunner  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class ThreadDumpAndHotThreadsTests(unittest.TestCase):
    def test_hotspot_analysis_deadlock_contention_pool_stacks_stuck(self):
        raw = (FIXTURES / "threaddumps" / "hotspot_deadlock.txt").read_text(encoding="utf-8")
        analysis = analyze_hotspot_dump(raw, top_stacks=5)
        self.assertEqual(len(analysis.deadlocks), 1)
        self.assertGreaterEqual(len(analysis.contention), 1)
        self.assertEqual(analysis.contention[0]["waiters_count"], 4)
        self.assertEqual(analysis.contention[0]["owner"], "http-nio-8080-exec-1")
        self.assertTrue(any(p["pool"] == "http-nio-8080-exec" and p["busy_pct"] >= 90 for p in analysis.pool_saturation))
        self.assertGreaterEqual(len(analysis.identical_stacks), 1)
        self.assertEqual(len(analysis.weblogic_stuck), 1)

        rendered = analysis.format(top_stacks=5)
        self.assertIn("Cycle #1", rendered)
        self.assertIn("⚠️", rendered)
        self.assertIn("[STUCK]", rendered)

    def test_openj9_javacore_and_meminfo(self):
        raw = (FIXTURES / "threaddumps" / "openj9_javacore.txt").read_text(encoding="utf-8")
        analysis = analyze_openj9_javacore(raw)
        self.assertEqual(analysis.vendor, "openj9")
        self.assertEqual(analysis.total_threads, 3)
        self.assertEqual(len(analysis.deadlocks), 1)
        mem = parse_openj9_meminfo(raw)
        self.assertEqual(mem["used_bytes"], "1610612736")

    def test_proc_stat_with_spaces_and_parens_and_cpu_join(self):
        # Thread name "(pool (1) worker)" has spaces and parentheses; utime=100, stime=50 -> 150
        s1 = "257 (pool (1) worker) R 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 1000\n"
        s2 = "257 (pool (1) worker) R 1 1 1 0 -1 0 0 0 0 0 250 100 0 0 20 0 1 0 1000\n"
        p1 = parse_proc_task_stats(s1)
        p2 = parse_proc_task_stats(s2)
        self.assertEqual(p1[257], ("pool (1) worker", 150))
        self.assertEqual(p2[257], ("pool (1) worker", 350))

        raw = (FIXTURES / "threaddumps" / "hotspot_deadlock.txt").read_text(encoding="utf-8")
        threads = analyze_hotspot_dump(raw).threads
        hot, gc_cpu = compute_hot_threads(p1, p2, clk_tck=100, sample_seconds=2.0, threads=threads, top=5)
        self.assertEqual(len(hot), 1)
        # (350 - 150) / (100 * 2) * 100 = 100.0%
        self.assertAlmostEqual(float(hot[0]["cpu_pct"]), 100.0)
        self.assertEqual(hot[0]["name"], "http-nio-8080-exec-1")  # nid 0x101 == 257!
        self.assertEqual(gc_cpu, 0.0)


class JvmToolsTests(unittest.TestCase):
    def setUp(self):
        server.ctx.targets = TargetRegistry(server.ctx)
        disc_out = (FIXTURES / "discovery" / "multi_family.txt").read_text(encoding="utf-8")
        dump_out = (FIXTURES / "threaddumps" / "hotspot_deadlock.txt").read_text(encoding="utf-8")
        self.fake = FakeRunner(ssh_user="root")
        self.fake.add_rule(r"^bash -s$", CommandResult(stdout=disc_out, exit_code=0))
        self.fake.add_rule(r"-version", CommandResult(stdout='openjdk version "17.0.9"', exit_code=0))
        self.fake.add_rule(r"Thread\.print -l", CommandResult(stdout=dump_out, exit_code=0))
        self.fake.add_rule(r"GC\.heap_info", CommandResult(stdout="garbage-first heap total 2097152K, used 1048576K", exit_code=0))
        self.fake.add_rule(r"VM\.flags -all", CommandResult(stdout="size_t MaxHeapSize = 2147483648 {product}\nbool UseG1GC = true {command line}\n", exit_code=0))
        self.fake.add_rule(r"VM\.flags", CommandResult(stdout="-XX:+UseG1GC -XX:MaxHeapSize=2147483648", exit_code=0))
        self.fake.add_rule(r"VM\.system_properties", CommandResult(stdout="db.password=Secret123\napp.name=checkout\n", exit_code=0))
        self.fake.add_rule(r"VM\.native_memory summary", CommandResult(stdout="Native memory tracking is not enabled", exit_code=0))
        self.fake.add_rule(r"GC\.class_histogram -all", CommandResult(stdout=" num #instances #bytes class name\n 1: 1000 64000 [B\nTotal 1000 64000\n", exit_code=0))
        self.fake.add_rule(r"df -Pk", CommandResult(stdout="/dev/sda1 10000000 1000000 9000000 10% /u01\n", exit_code=0))
        self.fake.add_rule(r"GC\.heap_dump", CommandResult(stdout="Dumping heap to /u01/dump.hprof ...\nHeap dump file created", exit_code=0))
        self.fake.add_rule(r"chmod 600", CommandResult(exit_code=0))
        self.fake.add_rule(r"stat -c %s", CommandResult(stdout="524288000\n", exit_code=0))
        self.fake.attach(server.ctx, session_name="uat", host="10.0.0.55")
        self.addCleanup(self.fake.detach, server.ctx, "uat")

    def test_thread_dump_private_tmp_uses_nsenter_and_saves_file(self):
        async def run():
            out = await server.mcp._tool_manager.get_tool("jvm_thread_dump").fn(target="tomcat-app1", session_name="uat")
            self.assertIn("Cycle #1", out)
            self.assertIn("Raw dump saved locally:", out)
            self.assertTrue(any("nsenter -t 1001 -m" in c for c in self.fake.commands))

        asyncio.run(run())

    def test_properties_redacted_and_heap_dump_plan_confirmed(self):
        async def run():
            props = await server.mcp._tool_manager.get_tool("jvm_system_properties").fn(target="weblogic-adminserver", session_name="uat")
            self.assertIn("db.password=***", props)
            self.assertNotIn("Secret123", props)

            nmt = await server.mcp._tool_manager.get_tool("jvm_native_memory").fn(target="weblogic-adminserver", session_name="uat")
            self.assertIn("NativeMemoryTracking=summary", nmt)

            # Preview does NOT run GC.heap_dump
            prev = await server.mcp._tool_manager.get_tool("jvm_heap_dump").fn(target="weblogic-adminserver", session_name="uat")
            self.assertIn("PAUSE WARNING", prev)
            self.assertFalse(any("GC.heap_dump" in c for c in self.fake.commands))

            import re

            m = re.search(r"plan_id='([^']+)'", prev)
            self.assertIsNotNone(m)
            pid = m.group(1)
            applied = await server.mcp._tool_manager.get_tool("jvm_heap_dump").fn(
                target="weblogic-adminserver", plan_id=pid, confirm=True, session_name="uat"
            )
            self.assertIn("✅ Heap dump written", applied)
            self.assertTrue(any("GC.heap_dump" in c for c in self.fake.commands))

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
