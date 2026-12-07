"""
Parse a pasted Java stack trace into an exception chain and rank breakpoint candidates.

Handles `Caused by:` chains (the deepest cause is the root cause), `Suppressed:`
blocks, `... N more` lines, module and class-loader prefixes on frames
(`java.base/`, `app//`), and frames without line numbers.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from appserver_mcp.logs import _DEFAULT_FRAMEWORK_PREFIXES
from appserver_mcp.safety import redact_text

_FRAME_RE = re.compile(
    r"^\s*at\s+(?:[^\s/(]*/)*(?P<cls>[A-Za-z_$][\w$.]*)\.(?P<method>[\w$<>]+)\((?P<loc>[^)]*)\)"
)
_CAUSED_BY_RE = re.compile(r"^\s*Caused by:\s*(?P<cls>[A-Za-z_$][\w$.]*)(?::\s*(?P<msg>.*))?$")
_SUPPRESSED_RE = re.compile(r"^\s*Suppressed:\s*(?P<cls>[A-Za-z_$][\w$.]*)(?::\s*(?P<msg>.*))?$")
_MORE_RE = re.compile(r"^\s*\.\.\.\s+(?P<n>\d+)\s+(?:more|common frames omitted)\s*$")
_HEADER_RE = re.compile(
    r"(?:^|[\s:\]>\"])(?P<cls>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+(?:Exception|Error|Throwable|Fault))"
    r"(?::\s*(?P<msg>.*))?$"
)

# Generated or synthetic classes where a line breakpoint is useless.
_GENERATED_MARKERS = ("$$", "$Proxy", "CGLIB", "ByteBuddy", "GeneratedMethodAccessor", "Accessor$", "$HibernateProxy")

MAX_MESSAGE_CHARS = 300


@dataclass
class Frame:
    cls: str
    method: str
    location: str  # raw text inside the parentheses, e.g. "Foo.java:42"
    line: Optional[int]

    @property
    def text(self) -> str:
        return f"{self.cls}.{self.method}({self.location})"

    @property
    def breakpoint(self) -> str:
        return f"{self.cls}:{self.line}" if self.line else ""


@dataclass
class ExceptionLink:
    exc_class: str
    message: str
    kind: str  # "thrown", "caused_by", "suppressed"
    frames: list[Frame] = field(default_factory=list)
    omitted: int = 0

    @property
    def short(self) -> str:
        msg = f": {self.message}" if self.message else ""
        return f"{self.exc_class}{msg}"


@dataclass
class Candidate:
    location: str  # Class:line
    frame: Frame
    link_index: int
    frame_index: int
    reason: str


@dataclass
class StackAnalysis:
    chain: list[ExceptionLink]
    app_packages: tuple[str, ...]

    @property
    def thrown(self) -> Optional[ExceptionLink]:
        return self.chain[0] if self.chain else None

    @property
    def root(self) -> Optional[ExceptionLink]:
        causes = [link for link in self.chain if link.kind != "suppressed"]
        return causes[-1] if causes else None

    def is_app_frame(self, frame: Frame) -> bool:
        return is_app_class(frame.cls, self.app_packages)

    def candidates(self, limit: int = 3) -> list[Candidate]:
        """Rank snapshot-breakpoint locations: root-cause app frames first, then outer links."""
        order: list[int] = []
        main_links = [i for i, link in enumerate(self.chain) if link.kind != "suppressed"]
        order.extend(reversed(main_links))
        out: list[Candidate] = []
        seen: set[str] = set()
        for li in order:
            link = self.chain[li]
            for fi, frame in enumerate(link.frames):
                if not frame.line or not self.is_app_frame(frame) or _is_generated(frame.cls):
                    continue
                loc = frame.breakpoint
                if loc in seen:
                    continue
                seen.add(loc)
                where = "root cause" if link is self.root else ("thrown exception" if li == 0 else "cause")
                reason = f"{where} ({link.exc_class.rsplit('.', 1)[-1]}), frame #{fi}"
                if fi == 0:
                    reason += ", the line that threw"
                out.append(Candidate(loc, frame, li, fi, reason))
                if len(out) >= limit:
                    return out
        return out

    def package_filter(self) -> str:
        """Package prefixes for jdwp_catch_exception: APPSERVER_APP_PACKAGES, else derived from app frames."""
        if self.app_packages:
            return ",".join(self.app_packages)
        prefixes: list[str] = []
        for link in self.chain:
            for frame in link.frames:
                if not self.is_app_frame(frame):
                    continue
                parts = frame.cls.split(".")
                if len(parts) < 3:
                    continue
                prefix = ".".join(parts[:2])
                if prefix not in prefixes:
                    prefixes.append(prefix)
        return ",".join(prefixes[:3])

    def search_text(self) -> str:
        parts: list[str] = []
        for link in self.chain:
            parts.append(link.short)
            parts.extend(f.text for f in link.frames)
        return "\n".join(parts)


def is_app_class(cls: str, app_packages: tuple[str, ...] = ()) -> bool:
    if app_packages:
        return any(cls.startswith(p) for p in app_packages)
    return not any(cls.startswith(p) for p in _DEFAULT_FRAMEWORK_PREFIXES)


def _is_generated(cls: str) -> bool:
    return any(marker in cls for marker in _GENERATED_MARKERS)


def _parse_frame(line: str) -> Optional[Frame]:
    m = _FRAME_RE.match(line)
    if not m:
        return None
    loc = m.group("loc").strip()
    line_no: Optional[int] = None
    if ":" in loc:
        tail = loc.rsplit(":", 1)[1].strip()
        if tail.isdigit() and int(tail) > 0:
            line_no = int(tail)
    return Frame(cls=m.group("cls"), method=m.group("method"), location=loc, line=line_no)


def _clean_msg(msg: Optional[str]) -> str:
    text = redact_text((msg or "").strip())
    return text[:MAX_MESSAGE_CHARS] + ("…" if len(text) > MAX_MESSAGE_CHARS else "")


def parse_stack_trace(text: str, app_packages: tuple[str, ...] = ()) -> StackAnalysis:
    """Parse the first exception chain found in `text` (log noise before it is ignored)."""
    chain: list[ExceptionLink] = []
    current: Optional[ExceptionLink] = None

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        frame = _parse_frame(line)
        if frame is not None:
            if current is not None:
                current.frames.append(frame)
            continue
        m = _CAUSED_BY_RE.match(line)
        if m and current is not None:
            current = ExceptionLink(m.group("cls"), _clean_msg(m.group("msg")), "caused_by")
            chain.append(current)
            continue
        m = _SUPPRESSED_RE.match(line)
        if m and current is not None:
            current = ExceptionLink(m.group("cls"), _clean_msg(m.group("msg")), "suppressed")
            chain.append(current)
            continue
        m = _MORE_RE.match(line)
        if m and current is not None:
            current.omitted += int(m.group("n"))
            continue
        if current is None:
            m = _HEADER_RE.search(line)
            if m:
                current = ExceptionLink(m.group("cls"), _clean_msg(m.group("msg")), "thrown")
                chain.append(current)
            continue
        # A message continuation line (multi-line exception message) before the first frame.
        if not current.frames and len(current.message) < MAX_MESSAGE_CHARS:
            current.message = _clean_msg(f"{current.message} {line.strip()}")

    # A bare list of frames with no header: keep them as an unnamed link.
    if not chain:
        frames = [f for f in (_parse_frame(x) for x in (text or "").splitlines()) if f]
        if frames:
            chain.append(ExceptionLink("(unknown exception)", "", "thrown", frames))

    return StackAnalysis(chain=chain, app_packages=tuple(app_packages))


def format_chain(analysis: StackAnalysis) -> list[str]:
    """Readable exception chain lines for tool output and reports."""
    lines: list[str] = []
    for i, link in enumerate(analysis.chain):
        label = {"thrown": "Thrown", "caused_by": "Caused by", "suppressed": "Suppressed"}[link.kind]
        root = " ← root cause" if link is analysis.root and len(analysis.chain) > 1 else ""
        app = next((f for f in link.frames if analysis.is_app_frame(f) and not _is_generated(f.cls) and f.line), None)
        lines.append(f"  {i + 1}. {label}: {link.short}{root}")
        if app is not None:
            lines.append(f"       first app frame: {app.text}")
    return lines
