"""
Log windowing, multi-format timestamp parsing, exception fingerprinting, and signal catalogue.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Optional

from appserver_mcp.safety import _clamp, _p, redact_text

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext
    from appserver_mcp.discovery import Target


_HOST_TZ_CACHE: dict[str, timezone] = {}

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def parse_tz_offset(raw: str) -> timezone:
    """Parse `+0530` or `-04:00` into a datetime.timezone, defaulting to UTC."""
    m = re.search(r"([+-])(\d{2}):?(\d{2})", raw or "")
    if not m:
        return timezone.utc
    sign = 1 if m.group(1) == "+" else -1
    hours = int(m.group(2))
    mins = int(m.group(3))
    return timezone(sign * timedelta(hours=hours, minutes=mins))


def get_host_timezone(ctx: "AppContext", session_name: str) -> timezone:
    """Fetch and cache the remote host's UTC offset via `date +%z`."""
    if session_name in _HOST_TZ_CACHE:
        return _HOST_TZ_CACHE[session_name]
    res = ctx.remote.run("date +%z", session_name=session_name, timeout=10)
    tz = parse_tz_offset(res.stdout) if res.ok else timezone.utc
    _HOST_TZ_CACHE[session_name] = tz
    return tz


# ============================================================
# Timestamp parsing (section 10.2)
# ============================================================

# 1. Tomcat JULI: 07-Dec-2026 10:15:30.123
_TS_TOMCAT_RE = re.compile(
    r"^(\d{2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?"
)

# 2. WebLogic .log / .out: ####<Dec 7, 2026 10:15:30,123 AM IST> or <Dec 7, 2026, 10:15:30,123 AM IST>
_TS_WEBLOGIC_RE = re.compile(
    r"^(?:####)?<([A-Za-z]{3})\s+(\d{1,2}),\s+(\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,3}))?(?:\s+(AM|PM))?(?:\s+[A-Za-z0-9_+-]+)?>"
)

# 3/4. WebSphere SystemOut / Liberty messages.log: [12/7/26 10:15:30:123 IST] or [12/7/26, 10:15:30:123 IST]
_TS_WAS_RE = re.compile(
    r"^\[(\d{1,2})/(\d{1,2})/(\d{2,4}),?\s+(\d{1,2}):(\d{2}):(\d{2})[:.](\d{1,3})(?:\s+[A-Za-z0-9_+-]+)?\]"
)

# 5/6. ISO & space-separated (JBoss, Spring Boot, Logback, Log4j2):
# 2026-12-07T10:15:30.123+05:30 or 2026-12-07 10:15:30,123
_TS_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,6}))?(Z|[+-]\d{2}:?\d{2})?"
)


def parse_log_timestamp(line: str, default_tz: timezone = timezone.utc) -> Optional[datetime]:
    """Parse a timestamp from any supported app server log format."""
    if not line:
        return None

    m = _TS_ISO_RE.match(line)
    if m:
        yr, mo, dy, hr, mn, sc = (int(m.group(i)) for i in range(1, 7))
        frac = m.group(7) or "0"
        us = int(frac.ljust(6, "0")[:6])
        tz_raw = m.group(8)
        if tz_raw == "Z":
            tz = timezone.utc
        elif tz_raw:
            tz = parse_tz_offset(tz_raw)
        else:
            tz = default_tz
        try:
            return datetime(yr, mo, dy, hr, mn, sc, us, tzinfo=tz)
        except ValueError:
            return None

    m = _TS_TOMCAT_RE.match(line)
    if m:
        dy = int(m.group(1))
        mo = _MONTHS.get(m.group(2).title(), 0)
        yr = int(m.group(3))
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        if mo:
            try:
                return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
            except ValueError:
                return None

    m = _TS_WEBLOGIC_RE.match(line)
    if m:
        mo = _MONTHS.get(m.group(1).title(), 0)
        dy, yr = int(m.group(2)), int(m.group(3))
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        ampm = (m.group(8) or "").upper()
        if ampm == "PM" and hr < 12:
            hr += 12
        elif ampm == "AM" and hr == 12:
            hr = 0
        if mo:
            try:
                return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
            except ValueError:
                return None

    m = _TS_WAS_RE.match(line)
    if m:
        mo, dy, yr_raw = int(m.group(1)), int(m.group(2)), int(m.group(3))
        yr = 2000 + yr_raw if yr_raw < 100 else yr_raw
        hr, mn, sc = int(m.group(4)), int(m.group(5)), int(m.group(6))
        ms = int((m.group(7) or "0").ljust(3, "0")[:3])
        try:
            return datetime(yr, mo, dy, hr, mn, sc, ms * 1000, tzinfo=default_tz)
        except ValueError:
            return None

    return None


@dataclass
class TimestampedLine:
    line_no: int
    text: str
    ts: Optional[datetime]


@dataclass
class LogWindow:
    key: str
    path: str
    scanned_mb: float
    lines: list[TimestampedLine]
    first_ts: Optional[datetime]
    last_ts: Optional[datetime]
    host_tz: timezone

    def header(self) -> str:
        if self.path.startswith("journal:"):
            span = (
                f" ({self.first_ts.strftime('%Y-%m-%d %H:%M')} → {self.last_ts.strftime('%Y-%m-%d %H:%M')})"
                if self.first_ts and self.last_ts
                else ""
            )
            return f"Scanned {self.path}{span}"
        mb_str = f"{self.scanned_mb:.1f} MB" if self.scanned_mb < 1 else f"{int(round(self.scanned_mb))} MB"
        if self.first_ts and self.last_ts:
            return (
                f"Scanned last {mb_str} ({self.first_ts.strftime('%Y-%m-%d %H:%M')} "
                f"→ {self.last_ts.strftime('%Y-%m-%d %H:%M')})"
            )
        return f"Scanned last {mb_str} of {self.path}"


def fetch_log_window(
    ctx: "AppContext",
    target: "Target",
    log_key: str,
    log_path: str,
    scan_mb: int = 20,
    since_minutes: int = 0,
    session_name: str = "default",
) -> tuple[Optional[LogWindow], Optional[str]]:
    """Fetch up to `scan_mb` MB from the tail of `log_path` (or journalctl) and parse timestamps."""
    capped_mb = _clamp(scan_mb, 1, 200)
    byte_limit = capped_mb * 1024 * 1024
    host_tz = get_host_timezone(ctx, session_name)

    if log_path.startswith("journal:"):
        unit = log_path.split(":", 1)[1]
        since_flag = f'--since "-{max(1, int(since_minutes))} min" ' if since_minutes > 0 else ""
        cmd = f"journalctl -u {_p(unit)} {since_flag}--no-pager 2>&1 | tail -c {byte_limit}"
        res = ctx.remote.run(cmd, session_name=session_name, timeout=45, max_output=byte_limit + 4096)
        raw = res.stdout
        if not res.ok and not raw.strip():
            return None, f"❌ Could not read {log_path}: {res.format()}"
        raw_lines = raw.splitlines()
        actual_mb = len(raw.encode("utf-8")) / (1024 * 1024)
    else:
        size = ctx.remote.file_size(log_path, owner=target.owner, session_name=session_name)
        res = ctx.remote.tail_bytes(log_path, byte_limit, owner=target.owner, session_name=session_name, timeout=45)
        if not res.ok and not res.stdout:
            return None, f"❌ Could not read {log_path}: {res.format()}"
        raw = res.stdout
        raw_lines = raw.splitlines()
        # Drop the first partial line when tailing a slice smaller than the file
        if (size is None or size > byte_limit) and len(raw_lines) > 1:
            raw_lines = raw_lines[1:]
        actual_bytes = min(size, byte_limit) if size is not None else len(raw.encode("utf-8"))
        actual_mb = max(0.1, actual_bytes / (1024 * 1024)) if actual_bytes else 0.0

    parsed: list[TimestampedLine] = []
    last_ts: Optional[datetime] = None
    first_ts: Optional[datetime] = None
    for idx, line in enumerate(raw_lines, start=1):
        ts = parse_log_timestamp(line, default_tz=host_tz)
        if ts is not None:
            last_ts = ts
            if first_ts is None:
                first_ts = ts
        parsed.append(TimestampedLine(line_no=idx, text=line, ts=last_ts))

    return (
        LogWindow(
            key=log_key,
            path=log_path,
            scanned_mb=actual_mb,
            lines=parsed,
            first_ts=first_ts,
            last_ts=last_ts,
            host_tz=host_tz,
        ),
        None,
    )


def filter_lines_since(window: LogWindow, since_minutes: int) -> list[TimestampedLine]:
    """Filter window lines to those at or after `now - since_minutes` (relative to last_ts or now)."""
    if since_minutes <= 0:
        return window.lines
    anchor = window.last_ts or datetime.now(tz=window.host_tz)
    cutoff = anchor - timedelta(minutes=since_minutes)
    return [item for item in window.lines if item.ts is not None and item.ts >= cutoff]


# ============================================================
# Exception fingerprinting & classification (section 10.3)
# ============================================================

_EXC_HEADER_RE = re.compile(
    r"(?:^|[:\s\]>])([A-Za-z_][A-Za-z0-9_$.]*(?:Exception|Error|Throwable))(?::\s*(.*))?$"
)
_STACK_FRAME_RE = re.compile(r"^\s*at\s+([A-Za-z0-9_$.]+)\(([^)]*)\)")
_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*([A-Za-z_][A-Za-z0-9_$.]*)(?::\s*(.*))?$")
_SUPPRESSED_RE = re.compile(r"^\s*Suppressed:\s*([A-Za-z_][A-Za-z0-9_$.]*)")
_MORE_RE = re.compile(r"^\s*\.\.\.\s+\d+\s+more\s*$")

_DEFAULT_FRAMEWORK_PREFIXES = (
    "java.",
    "javax.",
    "jakarta.",
    "jdk.",
    "sun.",
    "com.sun.",
    "org.apache.",
    "org.springframework.",
    "org.hibernate.",
    "weblogic.",
    "com.ibm.",
    "org.jboss.",
    "io.undertow.",
    "org.eclipse.",
)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{8,}\b")
_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_DIGITS_RE = re.compile(r"\b\d+\b")


def normalize_exception_message(msg: str) -> str:
    """Normalize variable IDs/numbers/UUIDs/IPs/quoted values in an exception message."""
    out = _UUID_RE.sub("<uuid>", msg or "")
    out = _IP_RE.sub("<ip>", out)
    out = _HEX_RE.sub("<hex>", out)
    out = _QUOTED_RE.sub("<str>", out)
    out = _DIGITS_RE.sub("<num>", out)
    out = " ".join(out.split())
    return out[:120]


def pick_first_app_frame(frames: list[str], app_packages: tuple[str, ...] = ()) -> str:
    """Pick the first application stack frame using APPSERVER_APP_PACKAGES or non-framework fallback."""
    if app_packages:
        for frame in frames:
            if any(frame.startswith(pkg) for pkg in app_packages):
                return frame
    for frame in frames:
        if not any(frame.startswith(pref) for pref in _DEFAULT_FRAMEWORK_PREFIXES):
            return frame
    return frames[0] if frames else ""


def classify_exception(top_cls: str, root_cls: str, sample_text: str, first_app_frame: str, debug_enabled: bool) -> tuple[str, str]:
    """Return (classification, recommended_next_step)."""
    combined = f"{top_cls}\n{root_cls}\n{sample_text}"
    short_root = root_cls.rsplit(".", 1)[-1]
    short_top = top_cls.rsplit(".", 1)[-1]

    if any(k in combined for k in ("NoSuchMethodError", "NoClassDefFoundError", "LinkageError", "IncompatibleClassChangeError")) or (
        "ClassCastException" in combined and re.search(r"cannot be cast to (?:class )?([A-Za-z0-9_$.]+).*same|loader", combined)
    ):
        return (
            "Classpath / dependency conflict",
            "Check the app's bundled jars vs the server's shared libraries; run appserver_list_deployments.",
        )

    if "OutOfMemoryError" in combined:
        low = combined.lower()
        if "java heap space" in low or "gc overhead limit exceeded" in low:
            return ("OutOfMemoryError (Heap)", "Run jvm_heap_summary and jvm_class_histogram (or gated jvm_heap_dump).")
        if "metaspace" in low or "compressed class space" in low:
            return ("OutOfMemoryError (Metaspace)", "Check for class loader leaks after redeploys; inspect jvm_flags and jvm_native_memory.")
        if "direct buffer memory" in low:
            return ("OutOfMemoryError (Direct Buffer)", "Check -XX:MaxDirectMemorySize and NIO buffer usage; run jvm_native_memory.")
        if re.search(r"unable to create (?:new )?native thread", low):
            return ("OutOfMemoryError (Native Threads)", "Check ulimit -u, OS thread limits, and jvm_thread_dump thread count.")
        if "requested array size exceeds vm limit" in low:
            return ("OutOfMemoryError (Array Size)", "Inspect allocation sites in application code; check input payload sizes.")
        return ("OutOfMemoryError", "Run jvm_heap_summary and jvm_gc_stats immediately.")

    if re.search(
        r"Connection is not available, request timed out after|"
        r"Cannot get a connection, pool error Timeout waiting for idle object|"
        r"No resources currently available in pool|J2CA0045E|IJ000453",
        combined,
    ):
        return (
            "Datasource pool exhaustion",
            "Check pool size, slow DB queries, and connection leaks; next: jvm_thread_dump and appserver_datasources.",
        )

    if any(k in (short_root, short_top) for k in ("SocketTimeoutException", "ConnectException", "UnknownHostException")) or any(
        k in combined for k in ("SocketTimeoutException", "ConnectException", "UnknownHostException")
    ):
        return (
            "Downstream network / dependency issue",
            "Check target endpoint reachability, timeouts, and downstream service health.",
        )

    if any(k in (short_root, short_top) for k in ("NullPointerException", "IllegalStateException", "IllegalArgumentException")):
        hint = "Inspect the failing input and recent changes."
        if debug_enabled and first_app_frame:
            cls_part = first_app_frame.rsplit(".", 1)[0]
            hint = f"Set a snapshot breakpoint near {cls_part} via jdwp_set_breakpoint (debug is enabled)."
        return ("Application bug", hint)

    return ("Runtime exception", "Inspect the stack trace and correlate with appserver_list_deployments / appserver_health_signals.")


@dataclass
class ExceptionGroup:
    fingerprint: str
    top_class: str
    root_class: str
    normalized_message: str
    first_app_frame: str
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    sample_lines: list[str] = field(default_factory=list)
    classification: str = ""
    next_step: str = ""


def extract_exception_groups(
    lines: list[TimestampedLine],
    app_packages: tuple[str, ...] = (),
    debug_enabled: bool = False,
    top: int = 10,
) -> list[ExceptionGroup]:
    """Group stack-trace exception blocks by normalized fingerprint."""
    blocks: list[tuple[Optional[datetime], list[str], str, str, str, str]] = []
    i = 0
    n = len(lines)

    while i < n:
        cur = lines[i]
        m = _EXC_HEADER_RE.search(cur.text)
        if not m:
            i += 1
            continue
        top_cls = m.group(1)
        top_msg = (m.group(2) or "").strip()

        # Verify this is either followed by stack frames / Caused by OR is a known critical Error
        block_lines = [cur.text]
        frames: list[str] = []
        root_cls = top_cls
        root_msg = top_msg

        j = i + 1
        while j < n:
            nxt = lines[j].text
            fm = _STACK_FRAME_RE.match(nxt)
            if fm:
                frames.append(fm.group(1))
                block_lines.append(nxt)
                j += 1
                continue
            cm = _CAUSED_BY_RE.match(nxt)
            if cm:
                root_cls = cm.group(1)
                root_msg = (cm.group(2) or "").strip()
                block_lines.append(nxt)
                j += 1
                continue
            if _SUPPRESSED_RE.match(nxt) or _MORE_RE.match(nxt):
                block_lines.append(nxt)
                j += 1
                continue
            # Also handle WebLogic/WebSphere wrapped continuation lines right after header
            if len(block_lines) == 1 and _EXC_HEADER_RE.match(nxt.strip()):
                inner = _EXC_HEADER_RE.match(nxt.strip())
                if inner:
                    root_cls = inner.group(1)
                    root_msg = (inner.group(2) or "").strip()
                    block_lines.append(nxt)
                    j += 1
                    continue
            break

        # Require at least one stack frame or Caused by, or OutOfMemoryError/Error header
        if frames or root_cls != top_cls or top_cls.endswith("Error"):
            blocks.append((cur.ts, block_lines, top_cls, root_cls, root_msg or top_msg, frames[0] if frames else ""))
            # Re-scan all frames inside block_lines for first_app_frame
            i = j
        else:
            i += 1

    groups: dict[str, ExceptionGroup] = {}
    for ts, blines, top_cls, root_cls, raw_msg, _ in blocks:
        all_frames = [fm.group(1) for line in blines if (fm := _STACK_FRAME_RE.match(line))]
        app_frame = pick_first_app_frame(all_frames, app_packages)
        norm_msg = normalize_exception_message(raw_msg)
        fp = f"{root_cls}|{top_cls}|{norm_msg}|{app_frame}"
        grp = groups.get(fp)
        if grp is None:
            sample = [redact_text(x) for x in blines[:30]]
            cls_label, nxt = classify_exception(top_cls, root_cls, "\n".join(sample), app_frame, debug_enabled)
            grp = ExceptionGroup(
                fingerprint=fp,
                top_class=top_cls,
                root_class=root_cls,
                normalized_message=norm_msg,
                first_app_frame=app_frame,
                sample_lines=sample,
                classification=cls_label,
                next_step=nxt,
            )
            groups[fp] = grp
        grp.count += 1
        if ts is not None:
            if grp.first_seen is None or ts < grp.first_seen:
                grp.first_seen = ts
            if grp.last_seen is None or ts > grp.last_seen:
                grp.last_seen = ts

    ranked = sorted(groups.values(), key=lambda g: (-g.count, g.root_class))
    return ranked[: max(1, int(top))]


# ============================================================
# Health signal catalogue (section 10.4)
# ============================================================

@dataclass(frozen=True)
class SignalDef:
    id: str
    pattern: re.Pattern[str]
    families: tuple[str, ...]  # empty = all families
    severity: str  # critical | error | warning | info
    explanation: str
    next_tool: str


SIGNAL_CATALOGUE: tuple[SignalDef, ...] = (
    SignalDef(
        id="stuck_weblogic",
        pattern=re.compile(r"BEA-000337|\[STUCK\]"),
        families=("weblogic",),
        severity="critical",
        explanation="WebLogic ExecuteThread stuck longer than StuckThreadMaxTime",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="stuck_twas",
        pattern=re.compile(r"\bWSVR0605W\b"),
        families=("websphere",),
        severity="warning",
        explanation="WebSphere thread monitor detected a hung thread",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="stuck_twas_recovered",
        pattern=re.compile(r"\bWSVR0606W\b"),
        families=("websphere",),
        severity="info",
        explanation="WebSphere previously hung thread completed",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="stuck_tomcat",
        pattern=re.compile(r"StuckThreadDetectionValve|may be stuck"),
        families=("tomcat",),
        severity="warning",
        explanation="Tomcat StuckThreadDetectionValve reported a slow/stuck request thread",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="stuck_liberty",
        pattern=re.compile(r"\bTRAS0112W\b|appears to be hung|hung thread", re.IGNORECASE),
        families=("liberty",),
        severity="warning",
        explanation="Liberty reported a hung request thread",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="oom",
        pattern=re.compile(r"java\.lang\.OutOfMemoryError"),
        families=(),
        severity="critical",
        explanation="OutOfMemoryError recorded in logs",
        next_tool="jvm_heap_summary",
    ),
    SignalDef(
        id="openj9_dump",
        pattern=re.compile(r"\bJVMDUMP039I\b|\bJVMDUMP010I\b"),
        families=("websphere", "liberty"),
        severity="warning",
        explanation="OpenJ9 / IBM J9 diagnostic dump (javacore/heapdump) triggered",
        next_tool="jvm_heap_summary",
    ),
    SignalDef(
        id="hprof_written",
        pattern=re.compile(r"java_pid\d+\.hprof"),
        families=(),
        severity="critical",
        explanation="HotSpot wrote an automatic OOM heap dump (.hprof)",
        next_tool="jvm_heap_summary",
    ),
    SignalDef(
        id="pool_exhaustion",
        pattern=re.compile(
            r"Connection is not available, request timed out after|"
            r"Cannot get a connection, pool error Timeout waiting for idle object|"
            r"No resources currently available in pool|\bJ2CA0045E\b|\bIJ000453\b"
        ),
        families=(),
        severity="critical",
        explanation="Datasource connection pool exhausted",
        next_tool="appserver_datasources",
    ),
    SignalDef(
        id="too_many_open_files",
        pattern=re.compile(r"Too many open files"),
        families=(),
        severity="critical",
        explanation="OS file descriptor limit (ulimit -n) reached",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="deadlock",
        pattern=re.compile(r"Found one Java-level deadlock"),
        families=(),
        severity="critical",
        explanation="Java-level deadlock reported",
        next_tool="jvm_thread_dump",
    ),
    SignalDef(
        id="startup_failure",
        pattern=re.compile(
            r"\bWFLYSRV0026\b|\.failed\b|SEVERE .*Context \[[^\]]+\] startup failed|\bCWWKZ0002E\b|Failed to deploy"
        ),
        families=(),
        severity="error",
        explanation="Application or server startup reported deployment/initialization errors",
        next_tool="appserver_exception_summary",
    ),
    SignalDef(
        id="twas_cpu_starvation",
        pattern=re.compile(r"\bHMGR0152W\b"),
        families=("websphere",),
        severity="warning",
        explanation="WebSphere high-availability manager detected CPU starvation",
        next_tool="jvm_hot_threads",
    ),
)


@dataclass
class SignalHit:
    id: str
    severity: str
    explanation: str
    next_tool: str
    count: int = 0
    last_seen: Optional[datetime] = None


def scan_signals(
    lines: list[TimestampedLine],
    family: str,
    startup_markers: list[str],
) -> tuple[list[SignalHit], int]:
    """Scan timestamped lines against SIGNAL_CATALOGUE and startup markers."""
    hits: dict[str, SignalHit] = {}
    restart_patterns = [re.compile(p) for p in startup_markers]
    restarts = 0

    for item in lines:
        txt = item.text
        for rp in restart_patterns:
            if rp.search(txt):
                restarts += 1
                break
        for sig in SIGNAL_CATALOGUE:
            if sig.families and family not in sig.families:
                continue
            if sig.pattern.search(txt):
                cur = hits.get(sig.id)
                if cur is None:
                    cur = SignalHit(
                        id=sig.id,
                        severity=sig.severity,
                        explanation=sig.explanation,
                        next_tool=sig.next_tool,
                    )
                    hits[sig.id] = cur
                cur.count += 1
                if item.ts is not None and (cur.last_seen is None or item.ts > cur.last_seen):
                    cur.last_seen = item.ts

    order = {"critical": 0, "error": 1, "warning": 2, "info": 3}
    ranked = sorted(hits.values(), key=lambda h: (order.get(h.severity, 9), -h.count, h.id))
    return ranked, restarts
