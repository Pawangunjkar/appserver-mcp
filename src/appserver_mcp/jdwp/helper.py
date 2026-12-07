"""
Python client and session manager for the AppServerDebug JDI helper.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import atexit
import hashlib
import json
import os
import queue
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from appserver_mcp.context import find_local_jdk
from appserver_mcp.safety import redact_pairs, redact_text
from appserver_mcp.ssh_manager import SSHTunnel

if TYPE_CHECKING:
    from appserver_mcp.context import AppContext


MAX_DEBUG_SESSIONS = 3
MAX_ACTIVE_BREAKPOINTS = 20
MAX_SNAPSHOT_BYTES = 64 * 1024
HIT_QUEUE_MAXSIZE = 500
JAVA_SOURCE_PATH = Path(__file__).resolve().parent / "AppServerDebug.java"


def redact_snapshot(event: dict[str, Any]) -> dict[str, Any]:
    """Apply Python-side secret redaction across snapshot locals, this_fields, frames, and exception."""
    cleaned = dict(event)
    if "thread" in cleaned:
        cleaned["thread"] = redact_text(str(cleaned["thread"]))
    if "frames" in cleaned and isinstance(cleaned["frames"], list):
        cleaned["frames"] = [redact_text(str(f)) for f in cleaned["frames"]]
    for list_key in ("locals", "this_fields"):
        if list_key in cleaned and isinstance(cleaned[list_key], list):
            new_items = []
            for item in cleaned[list_key]:
                if isinstance(item, dict):
                    name = str(item.get("name", ""))
                    val = item.get("value")
                    if isinstance(val, dict) and "fields" in val:
                        val = {
                            **val,
                            "fields": [
                                {**sf, "value": redact_pairs(str(sf.get("name", "")), sf.get("value"))}
                                if isinstance(sf, dict)
                                else sf
                                for sf in val.get("fields", [])
                            ],
                        }
                        new_items.append({**item, "value": "***" if redact_pairs(name, "x") == "***" else val})
                    else:
                        new_items.append({**item, "value": redact_pairs(name, val)})
                else:
                    new_items.append(item)
            cleaned[list_key] = new_items
    if "exception" in cleaned and isinstance(cleaned["exception"], dict):
        exc = dict(cleaned["exception"])
        if "message" in exc:
            exc["message"] = redact_text(str(exc["message"]))
        cleaned["exception"] = exc
    return cleaned


def compile_jdi_helper(cache_dir: Path, configured_java_home: str = "") -> tuple[Optional[list[str]], Optional[str]]:
    """
    Locate local JDK 11+ with jdk.jdi and compile AppServerDebug.java into
    `<cache>/jdi-classes/<sha256>/` if not already compiled.

    Returns (launch_cmd_prefix, error_message).
    """
    jdk_home, _, has_jdi = find_local_jdk(configured_java_home)
    if jdk_home is None or not has_jdi:
        return None, "❌ jdwp tools need a local JDK 11+ (with jdk.jdi). Set APPSERVER_JAVA_HOME."

    if not JAVA_SOURCE_PATH.is_file():
        return None, f"❌ Missing JDI helper source at {JAVA_SOURCE_PATH}."

    source_bytes = JAVA_SOURCE_PATH.read_bytes()
    src_hash = hashlib.sha256(source_bytes).hexdigest()[:16]
    classes_dir = cache_dir / "jdi-classes" / src_hash
    marker_class = classes_dir / "com" / "pawangunjkar" / "appserver" / "jdi" / "AppServerDebug.class"

    ext = ".exe" if os.name == "nt" else ""
    java_bin = jdk_home / "bin" / f"java{ext}"
    javac_bin = jdk_home / "bin" / f"javac{ext}"

    if not marker_class.is_file():
        classes_dir.mkdir(parents=True, exist_ok=True)
        comp = subprocess.run(
            [
                str(javac_bin),
                "--release",
                "11",
                "--add-modules",
                "jdk.jdi",
                "-d",
                str(classes_dir),
                str(JAVA_SOURCE_PATH),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if comp.returncode != 0:
            return None, f"❌ Failed to compile AppServerDebug.java: {(comp.stdout + comp.stderr).strip()[-500:]}"

    return [
        str(java_bin),
        "--add-modules",
        "jdk.jdi",
        "-cp",
        str(classes_dir),
        "com.pawangunjkar.appserver.jdi.AppServerDebug",
    ], None


def source_snippet(
    source_roots: tuple[str, ...],
    class_name: str,
    source_file: str,
    line: int,
    radius: int = 3,
) -> str:
    """Find source file in `APPSERVER_SOURCE_ROOTS` and return ±3 lines around `line`."""
    if not source_roots or not source_file or line <= 0:
        return ""
    pkg_rel = ""
    if class_name and "." in class_name:
        pkg = class_name.rsplit(".", 1)[0].replace(".", "/")
        pkg_rel = f"{pkg}/{source_file}"

    for root_str in source_roots:
        root = Path(root_str).expanduser()
        if not root.is_dir():
            continue
        candidates: list[Path] = []
        if pkg_rel:
            candidates.append(root / pkg_rel)
        candidates.append(root / source_file)
        if not candidates[0].is_file():
            candidates.extend(root.rglob(source_file))
        for path in candidates:
            if not path.is_file():
                continue
            try:
                rows = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            start = max(1, line - radius)
            end = min(len(rows), line + radius)
            out = [f"  // {path}"]
            for idx in range(start, end + 1):
                mark = ">>" if idx == line else "  "
                out.append(f"  {mark} {idx:4d}: {rows[idx - 1]}")
            return "\n".join(out)
    return ""


def format_snapshot(ev: dict[str, Any], source_roots: tuple[str, ...] = ()) -> str:
    """Render a hit or step snapshot event into readable text, capped at 64 KB."""
    ev = redact_snapshot(ev)
    loc = ev.get("location") or {}
    cls = str(loc.get("class", ""))
    method = str(loc.get("method", ""))
    src = str(loc.get("source", ""))
    line = int(loc.get("line", -1) or -1)
    bp_id = ev.get("bp_id", "")
    thread = ev.get("thread", "?")

    header = f"🎯 {ev.get('event', 'hit').upper()}" + (f" [{bp_id}]" if bp_id else "")
    lines = [
        header,
        f"  • Thread: {thread}",
        f"  • Location: {cls}.{method}({src or '?'}:{line})",
    ]

    if ev.get("exception"):
        exc = ev["exception"]
        lines.append(
            f"  • Exception: {exc.get('type', '?')}: {exc.get('message', '')} "
            f"(caught at: {exc.get('catch_location', '?')})"
        )

    snip = source_snippet(source_roots, cls, src, line)
    if snip:
        lines.append("  • Source:\n" + snip)

    frames = list(ev.get("frames") or [])
    locals_list = list(ev.get("locals") or [])
    this_fields = list(ev.get("this_fields") or [])

    def _render_body(f_list: list[str], l_list: list[Any], tf_list: list[Any]) -> str:
        body = list(lines)
        if ev.get("locals_note"):
            body.append(f"  • Locals: {ev['locals_note']}")
        elif l_list:
            body.append("  • Locals (frame 0):")
            for item in l_list:
                body.append(f"      {item.get('name', '?')} = {json.dumps(item.get('value'), ensure_ascii=False)}")
        if tf_list:
            body.append("  • this fields:")
            for item in tf_list:
                body.append(f"      {item.get('name', '?')} = {json.dumps(item.get('value'), ensure_ascii=False)}")
        if f_list:
            body.append("  • Stack:")
            for fr in f_list:
                body.append(f"      at {fr}")
        return "\n".join(body)

    rendered = _render_body(frames, locals_list, this_fields)
    if len(rendered.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
        # Trim stack and fields first so payload stays under 64 KB
        trimmed = _render_body(frames[:5], locals_list[:10], this_fields[:5])
        if len(trimmed.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
            trimmed = trimmed.encode("utf-8")[: MAX_SNAPSHOT_BYTES - 128].decode("utf-8", errors="replace")
        return trimmed + "\n  ... [SNAPSHOT TRUNCATED to 64 KB limit]"
    return rendered


class DebugSession:
    """Manages one attached AppServerDebug JDI process (and optional SSHTunnel)."""

    def __init__(
        self,
        *,
        debug_session_id: str,
        ssh_session_name: str,
        target_alias: str,
        ctx: "AppContext",
        remote_jdwp_port: int = 0,
        direct_host: str = "",
        direct_port: int = 0,
    ):
        self.id = debug_session_id
        self.ssh_session_name = ssh_session_name
        self.target_alias = target_alias
        self.ctx = ctx
        self.remote_jdwp_port = remote_jdwp_port
        self.direct_host = direct_host
        self.direct_port = direct_port

        self.tunnel: Optional[SSHTunnel] = None
        self.proc: Optional[subprocess.Popen[str]] = None
        self.vm_name = ""
        self.vm_version = ""
        self.initial_threads = 0

        self._lock = threading.Lock()
        self._pending: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._hits: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=HIT_QUEUE_MAXSIZE)
        self.dropped_hits = 0
        self.async_notices: list[str] = []
        self._reader_thread: Optional[threading.Thread] = None
        self._stderr_tail: list[str] = []
        self.alive = False

    def start(self) -> tuple[bool, str]:
        """Compile helper if needed, open tunnel (unless direct_port set), and attach."""
        launch_cmd, cerr = compile_jdi_helper(self.ctx.settings.cache_dir, self.ctx.settings.java_home)
        if cerr or launch_cmd is None:
            return False, cerr or "❌ Cannot locate JDK."

        if self.direct_port > 0:
            connect_host = self.direct_host or "127.0.0.1"
            connect_port = self.direct_port
        else:
            sess, serr = self.ctx.ssh.get_session(self.ssh_session_name)
            if serr or sess is None:
                return False, serr or f"❌ No active SSH session '{self.ssh_session_name}'."
            transport = sess.client.get_transport()
            if transport is None or not transport.is_active():
                return False, f"❌ SSH transport for '{self.ssh_session_name}' is not active."
            self.tunnel = SSHTunnel(transport, self.remote_jdwp_port)
            connect_host = "127.0.0.1"
            connect_port = self.tunnel.start()

        cmd = [
            *launch_cmd,
            "--host",
            connect_host,
            "--port",
            str(connect_port),
            "--suspend-timeout",
            str(self.ctx.settings.suspend_timeout_seconds),
        ]

        init_q: queue.Queue[dict[str, Any]] = queue.Queue()
        with self._lock:
            self._pending["init"] = init_q

        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            encoding="utf-8",
            errors="replace",
        )
        self.alive = True
        self._reader_thread = threading.Thread(target=self._read_stdout, name=f"jdi-out-{self.id}", daemon=True)
        self._reader_thread.start()
        threading.Thread(target=self._read_stderr, name=f"jdi-err-{self.id}", daemon=True).start()

        events, werr = self._collect_until_ready("init", init_q, timeout=20.0)
        if werr:
            tunnel_err = self.tunnel.last_error if self.tunnel else ""
            self.close()
            return False, tunnel_err or werr

        attach_ev = next((e for e in events if e.get("event") == "attach"), None)
        err_ev = next((e for e in events if e.get("event") == "error"), None)
        if err_ev or attach_ev is None:
            tunnel_err = self.tunnel.last_error if self.tunnel else ""
            detail = (err_ev or {}).get("detail") or "Attach failed"
            self.close()
            return False, tunnel_err or f"❌ JDWP attach failed: {detail}"

        self.vm_name = str(attach_ev.get("vmName", ""))
        self.vm_version = str(attach_ev.get("vmVersion", ""))
        self.initial_threads = int(attach_ev.get("threads", 0) or 0)
        return True, "ok"

    def _read_stderr(self) -> None:
        if self.proc is None or self.proc.stderr is None:
            return
        try:
            for line in self.proc.stderr:
                s = line.strip()
                if s:
                    self._stderr_tail.append(s)
                    if len(self._stderr_tail) > 20:
                        self._stderr_tail.pop(0)
        except Exception:
            pass

    def _read_stdout(self) -> None:
        if self.proc is None or self.proc.stdout is None:
            return
        try:
            for raw in self.proc.stdout:
                text = raw.strip()
                if not text.startswith("{"):
                    continue
                try:
                    ev = json.loads(text)
                except json.JSONDecodeError:
                    continue
                req_id = str(ev.get("id", "async"))
                if req_id == "async":
                    self._handle_async_event(ev)
                else:
                    with self._lock:
                        q = self._pending.get(req_id)
                    if q is not None:
                        q.put(ev)
        except Exception:
            pass
        finally:
            self.alive = False
            # Unblock any waiting command queues
            with self._lock:
                for q in self._pending.values():
                    q.put({"event": "error", "detail": "JDI helper process closed output"})
                    q.put({"event": "ready"})

    def _handle_async_event(self, ev: dict[str, Any]) -> None:
        etype = ev.get("event", "")
        if etype == "hit":
            clean = redact_snapshot(ev)
            if self._hits.full():
                try:
                    self._hits.get_nowait()
                    self.dropped_hits += 1
                except queue.Empty:
                    pass
            try:
                self._hits.put_nowait(clean)
            except queue.Full:
                self.dropped_hits += 1
        elif etype == "watchdog_resume":
            msg = f"⚠️ Watchdog auto-resumed thread '{ev.get('thread', '?')}' after {ev.get('timeout_seconds', '?')}s."
            self.async_notices.append(msg)
            host, ssh_user = self.ctx.session_meta(self.ssh_session_name)
            self.ctx.audit.record(
                session=self.ssh_session_name,
                host=host,
                ssh_user=ssh_user,
                target=self.target_alias,
                tool="jdwp_watchdog_resume",
                summary=msg,
                result="ok",
            )
        elif etype == "suspend_skipped":
            self.async_notices.append(
                f"ℹ️ Breakpoint {ev.get('bp_id', '?')} hit on thread '{ev.get('thread', '?')}' was captured as a "
                f"snapshot and resumed, because thread '{ev.get('held_thread', '?')}' is already suspended. "
                "Resume it (jdwp_resume) to hold the next hit."
            )
        elif etype in ("expired", "breakpoint_armed", "catch_armed", "vm_gone"):
            self.async_notices.append(f"ℹ️ {etype}: {json.dumps(ev)}")
            if etype == "vm_gone":
                self.alive = False

    def _collect_until_ready(
        self, req_id: str, q: queue.Queue[dict[str, Any]], timeout: float
    ) -> tuple[list[dict[str, Any]], Optional[str]]:
        events: list[dict[str, Any]] = []
        deadline = time.monotonic() + timeout
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return events, f"❌ Timed out waiting for JDI helper ({timeout:.0f}s)."
                try:
                    ev = q.get(timeout=min(rem, 0.5))
                except queue.Empty:
                    if not self.alive and self.proc and self.proc.poll() is not None:
                        return events, "❌ JDI helper exited unexpectedly."
                    continue
                if ev.get("event") == "ready":
                    break
                events.append(ev)
        finally:
            with self._lock:
                self._pending.pop(req_id, None)
        return events, None

    def send_command(
        self, verb: str, params: Optional[dict[str, Any]] = None, timeout: float = 20.0
    ) -> tuple[list[dict[str, Any]], Optional[str]]:
        if not self.alive or self.proc is None or self.proc.stdin is None:
            return [], "❌ Debug session is closed."
        req_id = "r" + secrets.token_hex(4)
        q: queue.Queue[dict[str, Any]] = queue.Queue()
        with self._lock:
            self._pending[req_id] = q

        encoded_parts = [req_id, verb]
        for k, v in (params or {}).items():
            encoded_parts.append(f"{k}={urllib.parse.quote(str(v), safe='')}")
        line = " ".join(encoded_parts) + "\n"

        try:
            self.proc.stdin.write(line)
            self.proc.stdin.flush()
        except OSError as exc:
            with self._lock:
                self._pending.pop(req_id, None)
            return [], f"❌ Failed to write command to JDI helper: {exc}"

        return self._collect_until_ready(req_id, q, timeout=timeout)

    def wait_for_hits(self, timeout_seconds: int = 30, max_hits: int = 5) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        cap = max(1, min(int(max_hits), 50))
        wait_s = max(0, min(int(timeout_seconds), 120))

        # Drain any already buffered hits first
        while len(collected) < cap:
            try:
                collected.append(self._hits.get_nowait())
            except queue.Empty:
                break
        if collected or wait_s == 0:
            return collected

        # Wait up to timeout_seconds for the first hit
        deadline = time.monotonic() + wait_s
        while len(collected) < cap:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                collected.append(self._hits.get(timeout=min(rem, 0.5)))
                # Drain any immediately available additional hits up to cap
                while len(collected) < cap:
                    try:
                        collected.append(self._hits.get_nowait())
                    except queue.Empty:
                        break
                break
            except queue.Empty:
                if not self.alive:
                    break
        return collected

    def close(self) -> None:
        """Send exit, wait up to 5s, kill if still running, and close tunnel."""
        proc = self.proc
        if proc is not None and proc.poll() is None:
            try:
                if proc.stdin is not None:
                    proc.stdin.write("exit0 exit\n")
                    proc.stdin.flush()
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except Exception:
                    pass
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
        self.proc = None
        self.alive = False
        if self.tunnel is not None:
            self.tunnel.close()
            self.tunnel = None


def close_all_debug_sessions(ctx: Optional["AppContext"] = None) -> None:
    if ctx is not None:
        for sid in list(ctx.debug_sessions.keys()):
            dbg = ctx.debug_sessions.pop(sid, None)
            if dbg is not None:
                dbg.close()


_REGISTERED_CONTEXTS: list["AppContext"] = []


def register_context_for_atexit(ctx: "AppContext") -> None:
    if ctx not in _REGISTERED_CONTEXTS:
        _REGISTERED_CONTEXTS.append(ctx)


def _atexit_cleanup() -> None:
    for ctx in _REGISTERED_CONTEXTS:
        close_all_debug_sessions(ctx)


atexit.register(_atexit_cleanup)
