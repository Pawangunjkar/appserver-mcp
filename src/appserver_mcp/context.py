"""
Settings and shared application context for App Server MCP Server.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from appserver_mcp.audit import AuditLog
from appserver_mcp.credential_store import CredentialStore, resolve_cache_dir
from appserver_mcp.plans import PlanStore
from appserver_mcp.remote import RemoteRunner
from appserver_mcp.ssh_manager import SSHManager


def _parse_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    print(f"Warning: invalid boolean for {name}={raw!r}; using default {default}", file=sys.stderr)
    return default


def _parse_int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        print(f"Warning: invalid integer for {name}={raw!r}; using default {default}", file=sys.stderr)
        return default
    if val < low or val > high:
        clamped = max(low, min(val, high))
        print(
            f"Warning: {name}={val} out of range [{low}, {high}]; clamped to {clamped}",
            file=sys.stderr,
        )
        return clamped
    return val


def _parse_csv(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None:
        return default
    parts = tuple(p.strip() for p in raw.split(",") if p.strip())
    return parts


@dataclass(frozen=True)
class Settings:
    """Immutable server settings loaded from environment variables."""

    cache_dir: Path
    read_only: bool = False
    protected_sessions: tuple[str, ...] = ("prod*", "live*")
    enable_debug: bool = False
    allow_suspend: bool = False
    suspend_timeout_seconds: int = 60
    use_sudo: bool = False
    app_packages: tuple[str, ...] = ()
    audit_log_path: Path = Path.home() / ".appserver-mcp" / "audit.jsonl"
    java_home: str = ""
    source_roots: tuple[str, ...] = ()
    mcp_transport: str = "stdio"
    http_host: str = "127.0.0.1"
    http_port: int = 8080
    http_token_set: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        cache_dir = resolve_cache_dir()
        audit_raw = os.environ.get("APPSERVER_AUDIT_LOG", "").strip()
        audit_path = Path(audit_raw).expanduser() if audit_raw else (cache_dir / "audit.jsonl")

        transport = os.environ.get("MCP_TRANSPORT", "").strip().lower() or "stdio"
        if transport not in ("stdio", "http", "streamable-http", "sse"):
            print(f"Warning: invalid MCP_TRANSPORT={transport!r}; using 'stdio'", file=sys.stderr)
            transport = "stdio"

        http_host = os.environ.get("HOST", "").strip() or "127.0.0.1"
        http_port = _parse_int("PORT", 8080, 1, 65535)

        return cls(
            cache_dir=cache_dir,
            read_only=_parse_bool("APPSERVER_READ_ONLY", False),
            protected_sessions=_parse_csv("APPSERVER_PROTECTED_SESSIONS", ("prod*", "live*")),
            enable_debug=_parse_bool("APPSERVER_ENABLE_DEBUG", False),
            allow_suspend=_parse_bool("APPSERVER_ALLOW_SUSPEND", False),
            suspend_timeout_seconds=_parse_int("APPSERVER_SUSPEND_TIMEOUT_SECONDS", 60, 1, 600),
            use_sudo=_parse_bool("APPSERVER_USE_SUDO", False),
            app_packages=_parse_csv("APPSERVER_APP_PACKAGES", ()),
            audit_log_path=audit_path,
            java_home=os.environ.get("APPSERVER_JAVA_HOME", "").strip() or os.environ.get("JAVA_HOME", "").strip(),
            source_roots=_parse_csv("APPSERVER_SOURCE_ROOTS", ()),
            mcp_transport=transport,
            http_host=http_host,
            http_port=http_port,
            http_token_set=bool(os.environ.get("APPSERVER_HTTP_TOKEN", "").strip()),
        )

    def format_summary(self) -> str:
        """Render non-secret effective settings for appserver_check_environment."""
        lines = [
            f"  • Cache dir: {self.cache_dir}",
            f"  • Audit log: {self.audit_log_path}",
            f"  • Read-only mode (APPSERVER_READ_ONLY): {self.read_only}",
            f"  • Protected sessions (APPSERVER_PROTECTED_SESSIONS): {', '.join(self.protected_sessions) or '(none)'}",
            f"  • Use sudo (APPSERVER_USE_SUDO): {self.use_sudo}",
            f"  • App packages (APPSERVER_APP_PACKAGES): {', '.join(self.app_packages) or '(auto-detect)'}",
            f"  • JDWP debug enabled (APPSERVER_ENABLE_DEBUG): {self.enable_debug}",
            f"  • JDWP suspend allowed (APPSERVER_ALLOW_SUSPEND): {self.allow_suspend}",
            f"  • JDWP suspend watchdog: {self.suspend_timeout_seconds}s",
            f"  • Source roots (APPSERVER_SOURCE_ROOTS): {', '.join(self.source_roots) or '(none)'}",
            f"  • Transport: {self.mcp_transport} ({self.http_host}:{self.http_port}, HTTP token set: {self.http_token_set})",
        ]
        return "\n".join(lines)


@dataclass
class AppContext:
    """Shared state passed to every tool module."""

    settings: Settings
    credential_store: CredentialStore
    ssh: SSHManager
    remote: RemoteRunner
    plans: PlanStore
    audit: AuditLog
    targets: Any = None
    debug_sessions: dict[str, Any] = field(default_factory=dict)
    # Snapshots delivered by jdwp_wait_for_hits, kept for appserver_incident_report.
    recent_snapshots: deque = field(default_factory=lambda: deque(maxlen=50))

    @classmethod
    def from_env(cls) -> "AppContext":
        settings = Settings.from_env()
        creds = CredentialStore(cache_dir=str(settings.cache_dir))
        ssh = SSHManager(credential_store=creds)
        remote = RemoteRunner(ssh=ssh, settings=settings)
        plans = PlanStore()
        audit = AuditLog(settings.audit_log_path)
        return cls(
            settings=settings,
            credential_store=creds,
            ssh=ssh,
            remote=remote,
            plans=plans,
            audit=audit,
        )

    def session_meta(self, session_name: str) -> tuple[str, str]:
        """Return (host, ssh_user) for an active session, or ('', '') if unavailable."""
        sess = self.ssh._sessions.get(session_name)
        if sess is not None:
            return sess.host, sess.username
        creds = self.credential_store.get_credentials(session_name)
        if creds is not None:
            return creds.host, creds.username
        return "", ""


def find_local_jdk(configured_home: str = "") -> tuple[Optional[Path], str, bool]:
    """
    Locate a local JDK for the JDI helper.

    Search order: APPSERVER_JAVA_HOME / JAVA_HOME -> java on PATH (resolving Oracle shim via -XshowSettings).
    Returns (java_home, version_string, has_jdk_jdi).
    """
    candidates: list[Path] = []
    if configured_home:
        candidates.append(Path(configured_home).expanduser())
    env_java = os.environ.get("JAVA_HOME", "").strip()
    if env_java:
        candidates.append(Path(env_java).expanduser())
    which_java = shutil.which("java")
    if which_java:
        try:
            prop_res = subprocess.run(
                [which_java, "-XshowSettings:properties", "-version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            for line in (prop_res.stderr + "\n" + prop_res.stdout).splitlines():
                if "java.home =" in line:
                    jhome = line.split("=", 1)[1].strip()
                    if jhome:
                        candidates.append(Path(jhome))
                    break
        except (OSError, subprocess.TimeoutExpired):
            pass
        candidates.append(Path(which_java).resolve().parent.parent)

    exe_name = "java.exe" if os.name == "nt" else "java"
    seen: set[Path] = set()
    fallback: Optional[tuple[Path, str, bool]] = None
    for home in candidates:
        if home in seen:
            continue
        seen.add(home)
        java_bin = home / "bin" / exe_name
        if not java_bin.is_file():
            continue
        ver_str = ""
        has_jdi = False
        try:
            ver_res = subprocess.run(
                [str(java_bin), "-version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            combined = (ver_res.stderr or "") + "\n" + (ver_res.stdout or "")
            ver_str = combined.strip().splitlines()[0] if combined.strip() else "unknown"
        except (OSError, subprocess.TimeoutExpired):
            ver_str = "unknown"
        try:
            mod_res = subprocess.run(
                [str(java_bin), "--list-modules"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            has_jdi = "jdk.jdi" in (mod_res.stdout or "")
        except (OSError, subprocess.TimeoutExpired):
            has_jdi = False
        if has_jdi:
            return home, ver_str, True
        if fallback is None:
            fallback = (home, ver_str, False)
    return fallback if fallback is not None else (None, "", False)
