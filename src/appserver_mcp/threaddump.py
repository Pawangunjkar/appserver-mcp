"""
HotSpot & OpenJ9 thread dump parsers, analyzers, and hot-thread CPU joiner.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from appserver_mcp.safety import redact_text


@dataclass
class ParsedThread:
    name: str
    tid: str = ""
    nid: str = ""  # hex string like '0x1a2b' or decimal
    nid_int: Optional[int] = None
    daemon: bool = False
    prio: str = ""
    state: str = "UNKNOWN"
    frames: list[str] = field(default_factory=list)
    locked_monitors: list[tuple[str, str]] = field(default_factory=list)  # (addr, class)
    waiting_to_lock: Optional[tuple[str, str]] = None  # (addr, class)
    waiting_on: Optional[tuple[str, str]] = None
    parking_to_wait: Optional[tuple[str, str]] = None
    ownable_syncs: list[tuple[str, str]] = field(default_factory=list)
    weblogic_tag: str = ""  # STUCK / HOGGING


@dataclass
class DeadlockCycle:
    threads: list[dict[str, object]]  # [{name, waits, holds, frames}]


@dataclass
class ThreadDumpAnalysis:
    vendor: str  # "hotspot" | "openj9"
    total_threads: int
    daemon_count: int
    virtual_thread_count: int
    state_counts: dict[str, int]
    deadlocks: list[DeadlockCycle]
    contention: list[dict[str, object]]
    parking_groups: list[dict[str, object]]
    pool_saturation: list[dict[str, object]]
    identical_stacks: list[dict[str, object]]
    weblogic_stuck: list[str]
    threads: list[ParsedThread]
    verdict: str

    def format(self, top_stacks: int = 10) -> str:
        lines = [
            f"🧵 Thread Dump Analysis ({self.vendor})",
            f"  • Total threads: {self.total_threads} (daemon: {self.daemon_count}"
            + (f", virtual: {self.virtual_thread_count}" if self.virtual_thread_count else "")
            + ")",
            "  • States: " + ", ".join(f"{k}={v}" for k, v in sorted(self.state_counts.items())),
        ]

        if self.weblogic_stuck:
            lines.append(f"\n⚠️ WebLogic [STUCK]/[HOGGING] Threads ({len(self.weblogic_stuck)}):")
            for name in self.weblogic_stuck[:20]:
                lines.append(f"  • {name}")

        if self.deadlocks:
            lines.append(f"\n🔴 DEADLOCKS DETECTED ({len(self.deadlocks)}):")
            for idx, dl in enumerate(self.deadlocks, start=1):
                chain = " → ".join(
                    f"{t['name']} (holds {t.get('holds') or '?'}, waits {t.get('waits') or '?'})"
                    for t in dl.threads
                )
                lines.append(f"  Cycle #{idx}: {chain}")
                for t in dl.threads:
                    lines.append(f"    [{t['name']}]")
                    for fr in (t.get("frames") or [])[:5]:
                        lines.append(f"      at {fr}")

        if self.contention:
            lines.append("\n🔒 Lock Contention (BLOCKED threads):")
            for grp in self.contention[:10]:
                owner = grp.get("owner") or "(unknown owner)"
                lines.append(
                    f"  • {grp['waiters_count']} thread(s) waiting on <{grp['addr']}> ({grp['cls']}) — held by: {owner}"
                )
                for fr in (grp.get("owner_frames") or [])[:8]:
                    lines.append(f"      at {fr}")

        if self.parking_groups:
            lines.append("\n⏸️ Shared Synchronizer Waiting (>3 threads parking):")
            for pg in self.parking_groups[:10]:
                lines.append(f"  • {pg['count']} thread(s) parking on <{pg['addr']}> ({pg['cls']})")

        if self.pool_saturation:
            lines.append("\n🏊 Thread Pool Saturation:")
            for p in self.pool_saturation:
                pct = p["busy_pct"]
                flag = " ⚠️" if pct >= 90 else ""
                lines.append(
                    f"  • {p['pool']}: total={p['total']}, busy={p['busy']}, idle={p['idle']} ({pct:.0f}% busy){flag}"
                )

        if self.identical_stacks:
            lines.append(f"\n📚 Identical Stack Groups (top {top_stacks}, >=3 threads):")
            for idx, grp in enumerate(self.identical_stacks[:top_stacks], start=1):
                samples = ", ".join(grp["samples"][:4])
                lines.append(f"  [{idx}] {grp['count']} threads (e.g. {samples}):")
                for fr in grp["frames"]:
                    lines.append(f"      at {fr}")

        lines.append(f"\n💡 Verdict: {self.verdict}")
        return redact_text("\n".join(lines))


# ============================================================
# HotSpot parser
# ============================================================

_HS_HEADER_RE = re.compile(
    r'^"(.+?)"\s+(?:#(\d+)\s+)?(?:(\[[^\]]+\]\s+)*)(daemon\s+)?(?:prio=(\d+)\s+)?'
    r'(?:os_prio=\S+\s+)?(?:cpu=\S+\s+)?(?:elapsed=\S+\s+)?(?:tid=(0x[0-9a-fA-F]+)\s+)?'
    r'(?:nid=(0x[0-9a-fA-F]+|\d+)\s+)?(.*)$'
)
_HS_STATE_RE = re.compile(r"^\s*java\.lang\.Thread\.State:\s*([A-Z_]+)")
_HS_AT_RE = re.compile(r"^\s*at\s+(.+?)\s*$")
_HS_LOCKED_RE = re.compile(r"^\s*-\s+locked\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_WAIT_LOCK_RE = re.compile(r"^\s*-\s+waiting to lock\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_WAIT_ON_RE = re.compile(r"^\s*-\s+waiting on\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_PARK_RE = re.compile(r"^\s*-\s+parking to wait for\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")
_HS_OWNABLE_RE = re.compile(r"^\s*-\s+<(0x[0-9a-fA-F]+)>\s+\(a\s+([^)]+)\)")


def _parse_nid(nid_str: str) -> Optional[int]:
    if not nid_str:
        return None
    try:
        return int(nid_str, 16) if nid_str.startswith("0x") else int(nid_str)
    except ValueError:
        return None


def _strip_pool_prefix(name: str) -> Optional[str]:
    # WebLogic: [ACTIVE] ExecuteThread: '12' for queue: 'weblogic.kernel.Default (self-tuning)'
    m_wl = re.search(r"for queue:\s*'([^']+)'", name)
    if m_wl:
        return m_wl.group(1)
    # WebSphere: WebContainer : 12
    m_ws = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*\d+$", name)
    if m_ws:
        return m_ws.group(1)
    # Tomcat / Undertow / Liberty: http-nio-8080-exec-17, default task-12, Default Executor-thread-4
    m_num = re.match(r"^(.+?)[-_ ]+\d+$", name)
    if m_num:
        return m_num.group(1).strip()
    return None


_IDLE_FRAME_MARKERS = (
    "ThreadPoolExecutor.getTask",
    "TaskQueue.take",
    "LinkedBlockingQueue.take",
    "ArrayBlockingQueue.take",
    "SynchronousQueue.transfer",
    "ExecuteThread.waitForRequest",
    "ForkJoinPool.awaitWork",
    "ForkJoinPool.scan",
    "BoundedBuffer.waitAndTake",
    "SelectorImpl.select",
    "EPoll.wait",
    "KQueue.poll",
)

_FRAMEWORK_APP_EXCLUDES = (
    "java.", "javax.", "jakarta.", "jdk.", "sun.", "com.sun.",
    "org.apache.", "org.springframework.", "weblogic.", "com.ibm.", "org.jboss.", "io.undertow.",
)


def _is_idle_thread(t: ParsedThread) -> bool:
    if t.state == "RUNNABLE":
        # Selector wait can be RUNNABLE in sun.nio.ch.EPoll.wait
        if any("EPoll.wait" in f or "SelectorImpl.doSelect" in f or "PlainSocketImpl.socketAccept" in f for f in t.frames[:4]):
            return True
        return False
    if any(marker in f for f in t.frames for marker in _IDLE_FRAME_MARKERS):
        return True
    # Waiting/timed_waiting with no app frames is idle
    has_app = any(not f.startswith(_FRAMEWORK_APP_EXCLUDES) for f in t.frames)
    return not has_app


def _build_analysis(
    vendor: str,
    threads: list[ParsedThread],
    deadlocks: list[DeadlockCycle],
    virtual_count: int,
    top_stacks: int,
) -> ThreadDumpAnalysis:
    state_counts: dict[str, int] = {}
    daemon_count = 0
    weblogic_stuck: list[str] = []

    # Map monitor addr -> owning thread
    lock_owners: dict[str, ParsedThread] = {}
    for t in threads:
        state_counts[t.state] = state_counts.get(t.state, 0) + 1
        if t.daemon:
            daemon_count += 1
        if t.weblogic_tag:
            weblogic_stuck.append(f"[{t.weblogic_tag}] {t.name}")
        for addr, _ in t.locked_monitors:
            lock_owners[addr] = t
        for addr, _ in t.ownable_syncs:
            lock_owners.setdefault(addr, t)

    # Lock contention (BLOCKED waiting_to_lock)
    waiters_by_addr: dict[str, tuple[str, list[ParsedThread]]] = {}
    for t in threads:
        if t.waiting_to_lock:
            addr, cls = t.waiting_to_lock
            if addr not in waiters_by_addr:
                waiters_by_addr[addr] = (cls, [])
            waiters_by_addr[addr][1].append(t)

    contention: list[dict[str, object]] = []
    for addr, (cls, waiters) in sorted(waiters_by_addr.items(), key=lambda kv: -len(kv[1][1])):
        owner_t = lock_owners.get(addr)
        contention.append(
            {
                "addr": addr,
                "cls": cls,
                "waiters_count": len(waiters),
                "owner": owner_t.name if owner_t else "",
                "owner_frames": owner_t.frames[:8] if owner_t else [],
            }
        )

    # Parking synchronizers (>3 threads)
    park_by_addr: dict[str, tuple[str, int]] = {}
    for t in threads:
        if t.parking_to_wait:
            addr, cls = t.parking_to_wait
            prev_cls, prev_n = park_by_addr.get(addr, (cls, 0))
            park_by_addr[addr] = (prev_cls, prev_n + 1)
    parking_groups = [
        {"addr": addr, "cls": cls, "count": cnt}
        for addr, (cls, cnt) in sorted(park_by_addr.items(), key=lambda kv: -kv[1][1])
        if cnt > 3
    ]

    # Pool saturation
    pools: dict[str, list[ParsedThread]] = {}
    for t in threads:
        prefix = _strip_pool_prefix(t.name)
        if prefix:
            pools.setdefault(prefix, []).append(t)
    pool_saturation: list[dict[str, object]] = []
    for pool_name, members in sorted(pools.items(), key=lambda kv: -len(kv[1])):
        if len(members) < 2:
            continue
        idle = sum(1 for m in members if _is_idle_thread(m))
        busy = len(members) - idle
        pct = (busy / len(members)) * 100.0 if members else 0.0
        pool_saturation.append(
            {"pool": pool_name, "total": len(members), "busy": busy, "idle": idle, "busy_pct": pct}
        )

    # Identical stack groups (>=3 threads, top 10 frames)
    stack_map: dict[tuple[str, ...], list[str]] = {}
    for t in threads:
        if not t.frames:
            continue
        key = tuple(t.frames[:10])
        stack_map.setdefault(key, []).append(t.name)
    identical_stacks = [
        {"count": len(names), "samples": names[:5], "frames": list(key)}
        for key, names in sorted(stack_map.items(), key=lambda kv: -len(kv[1]))
        if len(names) >= 3
    ][: max(1, top_stacks)]

    # Verdict
    verdict_parts: list[str] = []
    if deadlocks:
        verdict_parts.append(f"Deadlock detected ({len(deadlocks)} cycle(s)) — restart or break lock cycle; inspect frames above.")
    if contention and int(contention[0]["waiters_count"]) >= 3:
        top_c = contention[0]
        verdict_parts.append(
            f"{top_c['waiters_count']} threads are BLOCKED on {top_c['cls']} held by '{top_c['owner'] or 'unknown'}'."
        )
    saturated = [p for p in pool_saturation if float(p["busy_pct"]) >= 90.0]
    if saturated:
        names = ", ".join(str(p["pool"]) for p in saturated)
        verdict_parts.append(f"Thread pool saturation (>=90% busy) in {names} — check downstream calls or appserver_datasources.")
    if weblogic_stuck:
        verdict_parts.append(f"{len(weblogic_stuck)} WebLogic [STUCK]/[HOGGING] thread(s) present.")
    if not verdict_parts:
        runnable = state_counts.get("RUNNABLE", 0)
        verdict_parts.append(
            f"No deadlocks or severe pool saturation detected ({runnable} RUNNABLE of {len(threads)} threads). "
            "If CPU is high, run jvm_hot_threads; if memory is growing, run jvm_heap_summary."
        )

    return ThreadDumpAnalysis(
        vendor=vendor,
        total_threads=len(threads),
        daemon_count=daemon_count,
        virtual_thread_count=virtual_count,
        state_counts=state_counts,
        deadlocks=deadlocks,
        contention=contention,
        parking_groups=parking_groups,
        pool_saturation=pool_saturation,
        identical_stacks=identical_stacks,
        weblogic_stuck=weblogic_stuck,
        threads=threads,
        verdict=" ".join(verdict_parts),
    )


def _parse_hotspot_deadlocks(raw: str, thread_map: dict[str, ParsedThread]) -> list[DeadlockCycle]:
    cycles: list[DeadlockCycle] = []
    sections = re.split(r"Found one Java-level deadlock:\s*=+", raw)
    for sec in sections[1:]:
        end = re.split(r"\nFound \d+ deadlock|\nJNI global", sec, maxsplit=1)[0]
        entries: list[dict[str, object]] = []
        cur: Optional[dict[str, object]] = None
        for line in end.splitlines():
            m_thr = re.match(r'^"(.+?)":\s*$', line.strip())
            if m_thr:
                name = m_thr.group(1)
                t = thread_map.get(name)
                cur = {"name": name, "waits": "", "holds": "", "frames": t.frames[:5] if t else []}
                entries.append(cur)
                continue
            if cur is not None:
                mw = re.search(r"waiting to lock monitor\s+(0x[0-9a-fA-F]+).*?\(object\s+(0x[0-9a-fA-F]+)", line)
                if mw:
                    cur["waits"] = mw.group(2)
                elif "waiting to lock" in line:
                    m2 = re.search(r"<(0x[0-9a-fA-F]+)>", line)
                    if m2:
                        cur["waits"] = m2.group(1)
                mh = re.search(r"which is held by\s+\"(.+?)\"", line)
                if mh:
                    cur["held_by"] = mh.group(1)
        if entries:
            # Fill holds from what the next thread waits on if needed
            for idx, e in enumerate(entries):
                if not e["holds"] and len(entries) > 1:
                    nxt = entries[(idx + 1) % len(entries)]
                    e["holds"] = nxt.get("waits", "")
            cycles.append(DeadlockCycle(threads=entries))
    return cycles


def analyze_hotspot_dump(raw: str, top_stacks: int = 10) -> ThreadDumpAnalysis:
    """Parse and analyze a HotSpot thread dump (`jcmd Thread.print -l` or `kill -3`)."""
    threads: list[ParsedThread] = []
    cur: Optional[ParsedThread] = None
    in_ownable = False
    virtual_count = 0

    for line in raw.splitlines():
        if line.startswith("Found one Java-level deadlock"):
            cur = None
            in_ownable = False
            break

        if line.startswith('"') and "virtual" in line.lower() and "tid=" in line:
            virtual_count += 1

        mh = _HS_HEADER_RE.match(line)
        if mh:
            name = mh.group(1)
            tid = mh.group(6) or ""
            nid = mh.group(7) or ""
            tail = mh.group(8) or ""
            wl_tag = ""
            if "[STUCK]" in name or "[STUCK]" in line:
                wl_tag = "STUCK"
            elif "[HOGGING]" in name or "[HOGGING]" in line:
                wl_tag = "HOGGING"
            state = "RUNNABLE" if "runnable" in tail.lower() else "UNKNOWN"
            cur = ParsedThread(
                name=name,
                tid=tid,
                nid=nid,
                nid_int=_parse_nid(nid),
                daemon=bool(mh.group(4)),
                prio=mh.group(5) or "",
                state=state,
                weblogic_tag=wl_tag,
            )
            threads.append(cur)
            in_ownable = False
            continue

        if cur is None:
            continue

        ms = _HS_STATE_RE.match(line)
        if ms:
            cur.state = ms.group(1)
            continue

        if "Locked ownable synchronizers:" in line:
            in_ownable = True
            continue

        if in_ownable:
            mo = _HS_OWNABLE_RE.match(line)
            if mo:
                cur.ownable_syncs.append((mo.group(1), mo.group(2)))
            elif line.strip() == "":
                in_ownable = False
            continue

        ma = _HS_AT_RE.match(line)
        if ma:
            cur.frames.append(ma.group(1))
            continue
        ml = _HS_LOCKED_RE.match(line)
        if ml:
            cur.locked_monitors.append((ml.group(1), ml.group(2)))
            continue
        mwl = _HS_WAIT_LOCK_RE.match(line)
        if mwl:
            cur.waiting_to_lock = (mwl.group(1), mwl.group(2))
            continue
        mwo = _HS_WAIT_ON_RE.match(line)
        if mwo:
            cur.waiting_on = (mwo.group(1), mwo.group(2))
            continue
        mp = _HS_PARK_RE.match(line)
        if mp:
            cur.parking_to_wait = (mp.group(1), mp.group(2))
            continue

    thread_map = {t.name: t for t in threads}
    deadlocks = _parse_hotspot_deadlocks(raw, thread_map)
    return _build_analysis("hotspot", threads, deadlocks, virtual_count, top_stacks)


# ============================================================
# OpenJ9 / IBM J9 javacore parser (section 11.3)
# ============================================================

_J9_THREAD_RE = re.compile(
    r'^3XMTHREADINFO\s+"(.+?)"\s+J9VMThread:(0x[0-9a-fA-F]+).*?\bstate:([A-Z]+),\s*prio=(\d+)'
)
_J9_NATIVE_RE = re.compile(r"^3XMTHREADINFO1\s+.*?\bnative thread ID:(0x[0-9a-fA-F]+|\d+)")
_J9_BLOCK_RE = re.compile(r"^3XMTHREADBLOCK\s+(?:Blocked on|Waiting on):\s*(.+?)(?:\s+owned by\s+\"(.+?)\".*)?$")
_J9_STACK_RE = re.compile(r"^4XESTACKTRACE\s+at\s+(.+?)\s*$")
_J9_STATE_MAP = {
    "R": "RUNNABLE",
    "CW": "TIMED_WAITING",
    "W": "WAITING",
    "B": "BLOCKED",
    "P": "WAITING",
    "S": "WAITING",
}


def analyze_openj9_javacore(raw: str, top_stacks: int = 10) -> ThreadDumpAnalysis:
    """Parse and analyze an IBM J9 / OpenJ9 javacore file."""
    threads: list[ParsedThread] = []
    cur: Optional[ParsedThread] = None
    deadlocks: list[DeadlockCycle] = []

    in_deadlock = False
    dl_entries: list[dict[str, object]] = []
    cur_dl: Optional[dict[str, object]] = None
    expect_owner = False

    for line in raw.splitlines():
        if line.startswith("1LKDEADLOCK"):
            in_deadlock = True
            dl_entries = []
            cur_dl = None
            expect_owner = False
            continue
        if in_deadlock:
            if (line.startswith("NULL") and dl_entries and line.strip() == "NULL") or (
                line and line[0].isdigit() and not line.startswith(("1LK", "2LK", "3LK", "4LK"))
            ):
                if dl_entries:
                    deadlocks.append(DeadlockCycle(threads=dl_entries))
                in_deadlock = False
                cur_dl = None
                expect_owner = False
                # Do not swallow a 3XMTHREADINFO line that ended the deadlock section!
                if not line.startswith("3XM"):
                    continue
            else:
                m_thr = re.search(r'^2LKDEADLOCKTHR\s+Thread\s+"(.+?)"', line)
                if m_thr:
                    if expect_owner:
                        expect_owner = False
                    else:
                        cur_dl = {"name": m_thr.group(1), "waits": "", "holds": "", "frames": []}
                        dl_entries.append(cur_dl)
                    continue
                if "3LKDEADLOCKOWN" in line:
                    expect_owner = True
                    continue
                m_obj = re.search(r"^4LKDEADLOCKOBJ\s+(.+)$", line)
                if m_obj and cur_dl is not None:
                    cur_dl["waits"] = m_obj.group(1).strip()
                    continue
                continue

        mt = _J9_THREAD_RE.match(line)
        if mt:
            st = _J9_STATE_MAP.get(mt.group(3), mt.group(3))
            cur = ParsedThread(
                name=mt.group(1),
                tid=mt.group(2),
                prio=mt.group(4),
                state=st,
                daemon=("(daemon)" in line.lower() or "daemon" in line.lower()),
            )
            threads.append(cur)
            continue

        if cur is None:
            continue

        mn = _J9_NATIVE_RE.match(line)
        if mn:
            cur.nid = mn.group(1)
            cur.nid_int = _parse_nid(cur.nid)
            continue

        mb = _J9_BLOCK_RE.match(line)
        if mb:
            mon_desc = mb.group(1).strip()
            addr_m = re.search(r"(0x[0-9a-fA-F]+)", mon_desc)
            addr = addr_m.group(1) if addr_m else mon_desc
            if "Blocked on" in line:
                cur.waiting_to_lock = (addr, mon_desc)
            else:
                cur.waiting_on = (addr, mon_desc)
            continue

        ms = _J9_STACK_RE.match(line)
        if ms:
            cur.frames.append(ms.group(1))
            continue

    # Attach top 5 frames to deadlock entries
    tmap = {t.name: t for t in threads}
    for dl in deadlocks:
        for entry in dl.threads:
            t = tmap.get(str(entry["name"]))
            if t:
                entry["frames"] = t.frames[:5]

    return _build_analysis("openj9", threads, deadlocks, 0, top_stacks)


def parse_openj9_meminfo(raw: str) -> dict[str, str]:
    """Extract MEMINFO heap totals from an OpenJ9 javacore."""
    info: dict[str, str] = {}
    for line in raw.splitlines():
        if line.startswith("1STHEAPTOTAL"):
            m = re.search(r"Total memory:\s*(\d+)", line)
            if m:
                info["total_bytes"] = m.group(1)
        elif line.startswith("1STHEAPINUSE"):
            m = re.search(r"In use memory:\s*(\d+)", line)
            if m:
                info["used_bytes"] = m.group(1)
        elif line.startswith("1STHEAPFREE"):
            m = re.search(r"Free memory:\s*(\d+)", line)
            if m:
                info["free_bytes"] = m.group(1)
    return info


# ============================================================
# Hot threads CPU parser (section 11.4)
# ============================================================

def parse_proc_task_stats(stat_text: str) -> dict[int, tuple[str, int]]:
    """
    Parse lines of `/proc/<pid>/task/<tid>/stat` into {tid: (comm, utime + stime)}.

    Splits after the LAST ')' so thread names with spaces or ')' parse cleanly.
    """
    out: dict[int, tuple[str, int]] = {}
    for line in stat_text.splitlines():
        line = line.strip()
        if not line:
            continue
        lparen = line.find("(")
        rparen = line.rfind(")")
        if lparen <= 0 or rparen <= lparen:
            continue
        tid_str = line[:lparen].strip()
        if not tid_str.isdigit():
            continue
        tid = int(tid_str)
        comm = line[lparen + 1:rparen]
        rest = line[rparen + 1:].split()
        # Field 3 (state) is index 0 -> field 14 (utime) is index 11, field 15 (stime) is index 12
        if len(rest) <= 12:
            continue
        try:
            ticks = int(rest[11]) + int(rest[12])
        except ValueError:
            continue
        out[tid] = (comm, ticks)
    return out


_GC_THREAD_RE = re.compile(r"^(GC Thread|G1 |VM Thread|ParGC|CMS |ZDirector|ZWorker|Shenandoah|GC Helper)", re.IGNORECASE)


def compute_hot_threads(
    sample1: dict[int, tuple[str, int]],
    sample2: dict[int, tuple[str, int]],
    clk_tck: int,
    sample_seconds: float,
    threads: list[ParsedThread],
    top: int = 10,
) -> tuple[list[dict[str, object]], float]:
    """Compute per-thread CPU % and join with thread dump on native thread ID."""
    by_nid: dict[int, ParsedThread] = {t.nid_int: t for t in threads if t.nid_int is not None}
    denom = max(1.0, float(clk_tck) * max(0.1, float(sample_seconds)))
    rows: list[dict[str, object]] = []
    gc_cpu_total = 0.0

    for tid, (comm2, ticks2) in sample2.items():
        if tid not in sample1:
            continue
        _, ticks1 = sample1[tid]
        delta = max(0, ticks2 - ticks1)
        cpu_pct = (delta / denom) * 100.0
        matched = by_nid.get(tid)
        java_name = matched.name if matched else comm2
        state = matched.state if matched else "?"
        frames = matched.frames[:8] if matched else []
        if _GC_THREAD_RE.search(java_name) or _GC_THREAD_RE.search(comm2):
            gc_cpu_total += cpu_pct
        rows.append(
            {
                "tid": tid,
                "nid_hex": hex(tid),
                "cpu_pct": cpu_pct,
                "name": java_name,
                "state": state,
                "frames": frames,
            }
        )

    rows.sort(key=lambda r: -float(r["cpu_pct"]))
    return rows[: max(1, top)], gc_cpu_total
