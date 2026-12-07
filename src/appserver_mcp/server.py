"""
App Server MCP Server — Main Entry Point.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

MCP server for investigating and operating Java application servers (Tomcat,
WebLogic, WebSphere, Liberty, JBoss/WildFly, Spring Boot) on remote Linux
hosts over SSH.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

import anyio
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from appserver_mcp.context import AppContext
from appserver_mcp.discovery import TargetRegistry
from appserver_mcp.jvm_tools import register_jvm_tools
from appserver_mcp.ops_tools import register_ops_tools
from appserver_mcp.safety import _HOST_RE, _NAME_RE, _USER_RE, _clamp, _guarded, _p, _q, _valid
from appserver_mcp.server_tools import register_server_tools


# ============================================================
# Initialize MCP Server & Shared Context
# ============================================================

mcp = FastMCP(
    "appserver",
    instructions=(
        "App Server MCP — investigate and operate Java app servers (Tomcat, WebLogic, WebSphere, "
        "Liberty, JBoss/WildFly, Spring Boot) on remote Linux hosts over SSH. "
        "Start with appserver_connect, then appserver_discover to list JVMs and their target ids. "
        "Pass target (alias or PID) to every other tool; it may be omitted when the host runs one JVM. "
        "Changes (JVM options, restarts, heap dumps, JFR, JDWP) use a two-step plan: call once to get "
        "a preview and plan_id, show it to the user, then call again with plan_id and confirm=true "
        "only after the user approves. jdwp_* tools need APPSERVER_ENABLE_DEBUG=true."
    ),
)

ctx = AppContext.from_env()
ctx.targets = TargetRegistry(ctx)

register_server_tools(mcp, ctx)
register_jvm_tools(mcp, ctx)
register_ops_tools(mcp, ctx)

# Auto-connect if SSH_HOST env var is set (matches linux-ssh-mcp behaviour)
_env_creds = ctx.credential_store.get_from_env()
if _env_creds:
    print(f"Auto-connecting to {_env_creds.host} from environment variables...", file=sys.stderr)
    ctx.ssh.connect(
        session_name="default",
        host=_env_creds.host,
        port=_env_creds.port,
        username=_env_creds.username,
        password=_env_creds.password,
        key_path=_env_creds.key_path,
    )


def find_local_jdk(configured_home: str = "") -> tuple[Optional[Path], str, bool]:
    """
    Locate a local JDK for the JDI helper.

    Search order: APPSERVER_JAVA_HOME / JAVA_HOME -> java on PATH.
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
        resolved = Path(which_java).resolve()
        candidates.append(resolved.parent.parent)

    exe_name = "java.exe" if os.name == "nt" else "java"
    seen: set[Path] = set()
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
        return home, ver_str, has_jdi
    return None, "", False


def _discover_summary_for_connect(session_name: str) -> str:
    """Return a short JVM summary after connect if discovery is registered."""
    if ctx.targets is None:
        return ""
    try:
        targets = ctx.targets.discover(session_name=session_name, refresh=True)
    except Exception as exc:
        return f"\n\n⚠️ Discovery check failed: {exc}"
    if not targets:
        return "\n\nℹ️ No running JVMs found on this host."
    lines = ["", f"☕ Discovered {len(targets)} JVM(s):"]
    for t in targets:
        lines.append(f"  • {t.alias} ({t.family}, PID {t.pid}, owner {t.owner})")
    return "\n".join(lines)


def _close_debug_sessions_for(session_name: str) -> int:
    """Detach and close any open debug sessions tied to `session_name`."""
    to_close = [
        sid
        for sid, dbg in list(ctx.debug_sessions.items())
        if getattr(dbg, "ssh_session_name", None) == session_name
    ]
    for sid in to_close:
        dbg = ctx.debug_sessions.pop(sid, None)
        if dbg is not None and hasattr(dbg, "close"):
            try:
                dbg.close()
            except Exception as exc:
                print(f"Warning: error closing debug session {sid}: {exc}", file=sys.stderr)
    return len(to_close)


# ============================================================
# CATEGORY 1: Sessions & Environment (4 tools)
# ============================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
@_guarded
async def appserver_connect(
    host: str = "",
    username: str = "root",
    password: str = "",
    key_path: str = "",
    port: int = 22,
    session_name: str = "default",
) -> str:
    """
    Connect to a remote Linux host via SSH and discover running Java app servers.

    If host is empty, uses saved credentials for session_name (or SSH_HOST env vars).
    Also runs JVM discovery and prints a short list of discovered targets.

    Args:
        host: Remote Linux hostname or IP (optional if saved credentials exist)
        username: SSH username (default: 'root')
        password: SSH password (leave empty if using key_path)
        key_path: Path to SSH private key file (alternative to password)
        port: SSH port number (default: 22)
        session_name: Session name such as 'default', 'uat', or 'prod' (default: 'default')
    """
    clean_session = _valid(session_name, _NAME_RE, "session_name")
    clean_host = _valid(host, _HOST_RE, "host") if host.strip() else None
    clean_user = _valid(username, _USER_RE, "username") if username.strip() else "root"
    clean_port = _clamp(port, 1, 65535)

    def _work() -> str:
        msg = ctx.ssh.connect(
            session_name=clean_session,
            host=clean_host,
            port=clean_port,
            username=clean_user,
            password=password or None,
            key_path=key_path or None,
        )
        if msg.startswith("✅"):
            msg += _discover_summary_for_connect(clean_session)
        return msg

    return await anyio.to_thread.run_sync(_work)


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
@_guarded
def appserver_disconnect(session_name: str = "default") -> str:
    """
    Disconnect a named SSH session, detaching any open JDWP sessions and closing tunnels.

    Args:
        session_name: Name of the SSH session to disconnect (default: 'default')
    """
    clean_session = _valid(session_name, _NAME_RE, "session_name")
    closed_dbg = _close_debug_sessions_for(clean_session)
    if ctx.targets is not None and hasattr(ctx.targets, "clear_session"):
        ctx.targets.clear_session(clean_session)
    msg = ctx.ssh.disconnect(clean_session)
    if closed_dbg:
        msg += f" (detached {closed_dbg} JDWP session(s))"
    return msg


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
def appserver_list_sessions() -> str:
    """
    List active SSH sessions with host, user, uptime, cached target count, and open debug sessions.
    """
    sessions = ctx.ssh.list_sessions()
    if not sessions:
        return (
            "📡 No active sessions.\n\n"
            "Use appserver_connect to create a session:\n"
            "  appserver_connect(host='your-host', username='appuser', key_path='/path/to/key')"
        )

    lines = ["📡 Active SSH Sessions:"]
    for s in sessions:
        name = s["session_name"]
        status = "🟢" if s["connected"] else "🔴"
        cached_count = (
            ctx.targets.cached_count(name)
            if ctx.targets is not None and hasattr(ctx.targets, "cached_count")
            else 0
        )
        dbg_count = sum(
            1 for dbg in ctx.debug_sessions.values() if getattr(dbg, "ssh_session_name", None) == name
        )
        lines.append(
            f"  {status} {name}: {s['username']}@{s['host']}:{s['port']} "
            f"(uptime: {s['uptime']}, commands: {s['commands_executed']}, "
            f"targets: {cached_count}, debug_sessions: {dbg_count})"
        )
    return "\n".join(lines)


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
)
@_guarded
async def appserver_check_environment(session_name: str = "default") -> str:
    """
    Inspect local MCP settings and local JDK (for JDWP), plus remote OS/tools and per-JVM attach readiness.

    Works even when no SSH session is connected (returns the local section and notes that no session is active).

    Args:
        session_name: SSH session to check remotely if connected (default: 'default')
    """
    clean_session = _valid(session_name, _NAME_RE, "session_name")

    def _work() -> str:
        lines: list[str] = ["🔍 Environment Check"]

        # Local section
        jdk_home, jdk_ver, has_jdi = find_local_jdk(ctx.settings.java_home)
        lines.append("\n[Local Settings]")
        lines.append(ctx.settings.format_summary())
        lines.append("\n[Local JDK (for JDWP helper)]")
        if jdk_home:
            jdi_status = "✅ jdk.jdi present" if has_jdi else "⚠️ jdk.jdi missing (need JDK 11+)"
            lines.append(f"  • JDK path: {jdk_home}")
            lines.append(f"  • Version: {jdk_ver}")
            lines.append(f"  • JDI module: {jdi_status}")
        else:
            lines.append("  • ⚠️ No local JDK found. Set APPSERVER_JAVA_HOME (JDK 11+ with jdk.jdi) to use jdwp_* tools.")

        # Remote section (only if connected)
        lines.append(f"\n[Remote Host (session: {clean_session})]")
        if not ctx.ssh.is_connected(clean_session):
            lines.append("  ℹ️ No active SSH session. Connect with appserver_connect to check remote host and JVMs.")
            return "\n".join(lines)

        probe_cmd = (
            "echo OS=$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '\"' || uname -s); "
            "echo KERNEL=$(uname -r); "
            "echo USER=$(id -un); "
            "for tool in ps ss netstat runuser systemctl jcmd; do "
            "  command -v $tool >/dev/null 2>&1 && echo HAS_$tool=yes || echo HAS_$tool=no; "
            "done; "
            "sudo -n true >/dev/null 2>&1 && echo SUDO_NOPASS=yes || echo SUDO_NOPASS=no"
        )
        res = ctx.remote.run(probe_cmd, session_name=clean_session, timeout=15)
        if not res.ok:
            lines.append(f"  ❌ Remote probe failed: {res.format()}")
            return "\n".join(lines)

        kv: dict[str, str] = {}
        for row in res.stdout.splitlines():
            if "=" in row:
                k, v = row.split("=", 1)
                kv[k.strip()] = v.strip()

        lines.append(f"  • OS: {kv.get('OS', 'unknown')} (kernel {kv.get('KERNEL', 'unknown')})")
        lines.append(f"  • Connected user: {kv.get('USER', 'unknown')}")
        lines.append(
            "  • Tools: "
            f"ps={kv.get('HAS_ps', '?')}, ss={kv.get('HAS_ss', '?')}, "
            f"netstat={kv.get('HAS_netstat', '?')}, runuser={kv.get('HAS_runuser', '?')}, "
            f"systemctl={kv.get('HAS_systemctl', '?')}, sudo -n={kv.get('SUDO_NOPASS', '?')}"
        )

        # Per-JVM attach readiness (when discovery module is wired)
        if ctx.targets is not None:
            try:
                targets = ctx.targets.discover(session_name=clean_session, refresh=False)
            except Exception as exc:
                lines.append(f"  ⚠️ JVM check skipped: {exc}")
                return "\n".join(lines)
            if targets:
                lines.append("\n[Remote JVMs & Diagnostic Tool Readiness]")
                for t in targets:
                    if t.java_home:
                        jhome = t.java_home.rstrip("/")
                        tool_chk = (
                            f"jh={_p(jhome)}; "
                            "for x in jcmd jstat jfr; do "
                            "if [ -x \"$jh/bin/$x\" ] || [ -x \"$jh/../bin/$x\" ]; then echo $x=yes; else echo $x=no; fi; "
                            "done"
                        )
                        tres = ctx.remote.run_as(t.owner, tool_chk, session_name=clean_session, timeout=10)
                        tkv = {}
                        for row in tres.stdout.splitlines():
                            if "=" in row:
                                k, v = row.split("=", 1)
                                tkv[k.strip()] = v.strip()

                        attach_note = "jcmd missing"
                        if tkv.get("jcmd") == "yes":
                            jcmd_path = (
                                f"jh={_p(jhome)}; "
                                "if [ -x \"$jh/bin/jcmd\" ]; then jc=\"$jh/bin/jcmd\"; "
                                "else jc=\"$jh/../bin/jcmd\"; fi; "
                                f"\"$jc\" {int(t.pid)} VM.version"
                            )
                            ares = ctx.remote.run_as(t.owner, jcmd_path, session_name=clean_session, timeout=10)
                            attach_note = "attach OK" if ares.ok else f"attach failed ({ares.stderr.strip() or ares.exit_code})"
                        lines.append(
                            f"  • {t.alias} (PID {t.pid}, owner {t.owner}): "
                            f"jcmd={tkv.get('jcmd', '?')}, jstat={tkv.get('jstat', '?')}, jfr={tkv.get('jfr', '?')} — {attach_note}"
                        )
                    else:
                        lines.append(f"  • {t.alias} (PID {t.pid}, owner {t.owner}): java_home unknown")
        return "\n".join(lines)

    return await anyio.to_thread.run_sync(_work)


# ============================================================
# HTTP Health Route & Entry Point
# ============================================================

@mcp.custom_route("/health", methods=["GET"])
async def health_check(_request):
    from starlette.responses import JSONResponse

    return JSONResponse({"status": "healthy", "server": "appserver-mcp"})


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if h in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _build_bearer_app(asgi_app, expected_token: str):
    """Wrap an ASGI app with Bearer token verification (bypassing /health)."""
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse

    class _BearerMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if request.url.path == "/health":
                return await call_next(request)
            auth = request.headers.get("authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                return JSONResponse({"error": "Unauthorized: missing Bearer token"}, status_code=401)
            supplied = auth[len(prefix):].strip()
            if not hmac.compare_digest(supplied, expected_token):
                return JSONResponse({"error": "Forbidden: invalid Bearer token"}, status_code=403)
            return await call_next(request)

    asgi_app.add_middleware(_BearerMiddleware)
    return asgi_app


def main() -> None:
    """Console entry point for PyPI / uvx installs and HTTP mode."""
    transport = os.environ.get("MCP_TRANSPORT", "").strip().lower()
    if not transport:
        if "--http" in sys.argv:
            transport = "streamable-http"
        elif os.environ.get("K_SERVICE"):
            transport = "streamable-http"
        else:
            transport = "stdio"

    if transport in ("http", "streamable-http", "sse"):
        port = int(os.environ.get("PORT", "8080"))
        host = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
        token = os.environ.get("APPSERVER_HTTP_TOKEN", "").strip()
        if not _is_loopback_host(host) and not token:
            print(
                f"❌ Refusing to bind HTTP server on non-loopback host {host!r} without APPSERVER_HTTP_TOKEN. "
                "Set APPSERVER_HTTP_TOKEN to a strong secret, or bind HOST=127.0.0.1.",
                file=sys.stderr,
            )
            sys.exit(1)

        mcp.settings.host = host
        mcp.settings.port = port
        mcp.settings.stateless_http = True
        mcp.settings.json_response = True
        try:
            from mcp.server.transport_security import TransportSecuritySettings

            mcp.settings.transport_security = TransportSecuritySettings(
                enable_dns_rebinding_protection=False,
            )
        except ImportError:
            pass

        if not _is_loopback_host(host):
            import uvicorn

            app = _build_bearer_app(mcp.streamable_http_app(), token)
            uvicorn.run(app, host=host, port=port, log_level="warning")
        else:
            resolved = "sse" if transport == "sse" else "streamable-http"
            mcp.run(transport=resolved)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
