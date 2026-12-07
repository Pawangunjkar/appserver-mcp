"""
Multi-Session SSH Manager for App Server MCP Server.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Adapted from linux-ssh-mcp.

Manages multiple concurrent SSH connections using paramiko, with host-key
verification, auto-reconnect, enforced command timeouts, bounded output capture,
and stdin support.
"""

from __future__ import annotations

import atexit
import os
import select
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import paramiko

from appserver_mcp.credential_store import CredentialStore


MAX_OUTPUT_SIZE = 50 * 1024
MAX_LARGE_OUTPUT_SIZE = 32 * 1024 * 1024
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 300
_READ_CHUNK = 32 * 1024

HOST_KEY_POLICIES = ("accept-new", "strict", "insecure")


@dataclass
class CommandResult:
    """Outcome of one remote command."""

    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    error: str = ""
    timed_out: bool = False
    stdout_bytes: int = 0
    stderr_bytes: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timeout_seconds: int = 0

    @property
    def ok(self) -> bool:
        return not self.error and not self.timed_out and self.exit_code == 0

    def format(self) -> str:
        """Render as the text the MCP tools return."""
        if self.error:
            return self.error

        out = self.stdout
        err = self.stderr
        if self.stdout_truncated:
            out += (
                f"\n\n... [OUTPUT TRUNCATED — {self.stdout_bytes} bytes total, "
                f"showing the first {len(self.stdout.encode('utf-8'))} bytes]"
            )
        if self.stderr_truncated:
            err += f"\n\n... [STDERR TRUNCATED — {self.stderr_bytes} bytes total]"

        parts = []
        if self.timed_out:
            parts.append(
                f"❌ Command timed out after {self.timeout_seconds}s and was stopped. Partial output (if any) follows."
            )
        if out.strip():
            parts.append(out.strip())
        if err.strip():
            parts.append(f"[STDERR]\n{err.strip()}")
        if self.exit_code not in (0, None):
            parts.append(f"[EXIT CODE: {self.exit_code}]")
        return "\n\n".join(parts) if parts else "(no output)"


class _Capture:
    """Keep the first `limit` bytes of a stream while counting everything received."""

    def __init__(self, limit: int):
        self.limit = limit
        self.chunks: list[bytes] = []
        self.kept = 0
        self.total = 0

    def add(self, data: bytes) -> None:
        self.total += len(data)
        room = self.limit - self.kept
        if room > 0:
            piece = data[:room]
            self.chunks.append(piece)
            self.kept += len(piece)

    def text(self) -> str:
        return b"".join(self.chunks).decode("utf-8", errors="replace")

    @property
    def truncated(self) -> bool:
        return self.total > self.kept


@dataclass
class SSHSession:
    """Represents a single SSH session."""

    name: str
    host: str
    port: int
    username: str
    client: paramiko.SSHClient
    connected_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    command_count: int = 0

    @property
    def uptime_seconds(self) -> float:
        return time.time() - self.connected_at

    @property
    def uptime_str(self) -> str:
        secs = int(self.uptime_seconds)
        if secs < 60:
            return f"{secs}s"
        if secs < 3600:
            return f"{secs // 60}m {secs % 60}s"
        h = secs // 3600
        m = (secs % 3600) // 60
        return f"{h}h {m}m"

    def is_alive(self) -> bool:
        """Check if the SSH connection is still alive."""
        try:
            if self.client and self.client.get_transport():
                transport = self.client.get_transport()
                if transport and transport.is_active():
                    transport.send_ignore()
                    return True
            return False
        except Exception:
            return False

    def info(self) -> dict:
        """Return session info as a dictionary."""
        return {
            "session_name": self.name,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "connected": self.is_alive(),
            "uptime": self.uptime_str,
            "commands_executed": self.command_count,
        }


class SSHManager:
    """Manages multiple concurrent SSH sessions."""

    def __init__(self, credential_store: Optional[CredentialStore] = None):
        self._sessions: dict[str, SSHSession] = {}
        self._credentials = credential_store or CredentialStore()

    @property
    def credential_store(self) -> CredentialStore:
        return self._credentials

    @property
    def known_hosts_path(self) -> Path:
        """known_hosts file this server maintains (inside the cache directory)."""
        override = os.environ.get("SSH_KNOWN_HOSTS")
        if override:
            return Path(override).expanduser()
        return self._credentials.cache_dir / "known_hosts"

    @staticmethod
    def host_key_policy() -> str:
        value = os.environ.get("SSH_HOST_KEY_POLICY", "accept-new").strip().lower()
        aliases = {"tofu": "accept-new", "reject": "strict", "auto": "insecure", "auto-add": "insecure"}
        value = aliases.get(value, value)
        return value if value in HOST_KEY_POLICIES else "accept-new"

    def _new_client(self) -> paramiko.SSHClient:
        """Create an SSHClient that verifies host keys according to SSH_HOST_KEY_POLICY."""
        client = paramiko.SSHClient()
        policy = self.host_key_policy()

        if policy == "insecure":
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            return client

        try:
            client.load_system_host_keys()
        except Exception:
            pass

        known = self.known_hosts_path
        try:
            known.parent.mkdir(parents=True, exist_ok=True)
            if not known.exists():
                known.touch()
                if sys.platform != "win32":
                    os.chmod(known, 0o600)
            client.load_host_keys(str(known))
        except OSError as exc:
            print(f"Warning: could not use known_hosts file {known}: {exc}", file=sys.stderr)

        if policy == "strict":
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return client

    def connect(
        self,
        session_name: str = "default",
        host: Optional[str] = None,
        port: int = 22,
        username: str = "root",
        password: Optional[str] = None,
        key_path: Optional[str] = None,
        save_credentials: bool = True,
    ) -> str:
        """Connect to a remote host and create a named session."""
        if session_name in self._sessions and self._sessions[session_name].is_alive():
            self.disconnect(session_name)

        if not host:
            creds = self._credentials.get_credentials(session_name)
            if creds:
                host = creds.host
                port = creds.port
                username = creds.username
                password = password or creds.password
                key_path = key_path or creds.key_path
            else:
                return (
                    f"❌ No credentials found for session '{session_name}'.\n\n"
                    f"Please provide connection details:\n"
                    f"  • host: Your Linux server IP or hostname\n"
                    f"  • username: SSH username (default: root)\n"
                    f"  • password: SSH password\n"
                    f"  • key_path: Path to SSH private key (alternative to password)\n"
                    f"  • port: SSH port (default: 22)\n"
                    f"  • session_name: Name for this session (default: 'default')\n\n"
                    f"Example: appserver_connect(host='192.168.1.100', username='appuser', key_path='/path/to/key')"
                )

        client = self._new_client()

        try:
            connect_kwargs = {
                "hostname": host,
                "port": port,
                "username": username,
                "timeout": 10,
                "banner_timeout": 15,
                "auth_timeout": 15,
                "allow_agent": False,
                "look_for_keys": False,
            }

            if key_path:
                connect_kwargs["key_filename"] = os.path.expanduser(key_path)
                auth_method = "key"
            elif password:
                connect_kwargs["password"] = password
                auth_method = "password"
            else:
                connect_kwargs["allow_agent"] = True
                connect_kwargs["look_for_keys"] = True
                auth_method = "ssh-agent / default keys"

            client.connect(**connect_kwargs)
            transport = client.get_transport()
            if transport is not None:
                transport.set_keepalive(30)

            session = SSHSession(
                name=session_name,
                host=host,
                port=port,
                username=username,
                client=client,
            )
            self._sessions[session_name] = session

            if save_credentials:
                self._credentials.save_credentials(
                    session_name=session_name,
                    host=host,
                    username=username,
                    password=password,
                    key_path=key_path,
                    port=port,
                )

            print(f"Connected to {host}:{port} as {username} (session: {session_name})", file=sys.stderr)
            lines = [
                "✅ Connected successfully!",
                f"  • Session: {session_name}",
                f"  • Host: {host}:{port}",
                f"  • User: {username}",
                f"  • Auth: {auth_method}",
                f"  • Host key policy: {self.host_key_policy()}",
            ]
            if save_credentials:
                lines.append("  • Credentials cached for future use")
            return "\n".join(lines)

        except paramiko.BadHostKeyException as e:
            client.close()
            return (
                f"❌ HOST KEY MISMATCH for {host}:{port}. The server presented a different key than the one "
                f"recorded earlier ({e.key.get_name()}). This can mean a man-in-the-middle attack, or that the "
                f"server was rebuilt.\nIf the change is expected, remove the old entry for {host} from "
                f"{self.known_hosts_path} (or ~/.ssh/known_hosts) and connect again."
            )
        except paramiko.AuthenticationException:
            client.close()
            return f"❌ Authentication failed for {username}@{host}:{port}. Check your username/password/key."
        except paramiko.SSHException as e:
            client.close()
            if "not found in known_hosts" in str(e):
                return (
                    f"❌ {host}:{port} is not in known_hosts and SSH_HOST_KEY_POLICY=strict.\n"
                    f"Add its key first, e.g. `ssh-keyscan -p {port} {host} >> {self.known_hosts_path}` "
                    f"(verify the fingerprint out of band), or use SSH_HOST_KEY_POLICY=accept-new."
                )
            return f"❌ SSH error connecting to {host}:{port}: {str(e)}"
        except TimeoutError:
            client.close()
            return f"❌ Connection timed out to {host}:{port}. Check if the host is reachable."
        except Exception as e:
            client.close()
            return f"❌ Failed to connect to {host}:{port}: {str(e)}"

    def disconnect(self, session_name: str = "default") -> str:
        """Disconnect a specific session."""
        if session_name not in self._sessions:
            return f"⚠️ No active session named '{session_name}'."

        session = self._sessions.pop(session_name)
        try:
            session.client.close()
        except Exception:
            pass

        return f"✅ Disconnected session '{session_name}' from {session.host}"

    def disconnect_all(self) -> str:
        """Disconnect all sessions."""
        if not self._sessions:
            return "⚠️ No active sessions to disconnect."

        names = list(self._sessions.keys())
        for name in names:
            self.disconnect(name)

        return f"✅ Disconnected {len(names)} session(s): {', '.join(names)}"

    def get_session(self, session_name: str = "default") -> tuple[Optional[SSHSession], Optional[str]]:
        """Get a session by name, auto-reconnecting if needed."""
        return self._get_session(session_name)

    def _get_session(self, session_name: str = "default") -> tuple[Optional[SSHSession], Optional[str]]:
        """Get a session by name, auto-reconnecting if needed."""
        if session_name not in self._sessions:
            creds = self._credentials.get_credentials(session_name)
            if creds:
                result = self.connect(
                    session_name=session_name,
                    host=creds.host,
                    port=creds.port,
                    username=creds.username,
                    password=creds.password,
                    key_path=creds.key_path,
                    save_credentials=False,
                )
                if session_name in self._sessions:
                    return self._sessions[session_name], None
                return None, result

            return None, (
                f"❌ No active session '{session_name}'.\n\n"
                f"Please connect first using appserver_connect with your server details:\n"
                f"  appserver_connect(host='your-host', username='your-user', password='your-pass', session_name='{session_name}')\n\n"
                f"Active sessions: {', '.join(self._sessions.keys()) if self._sessions else 'none'}"
            )

        session = self._sessions[session_name]

        if not session.is_alive():
            print(f"Session '{session_name}' dropped, attempting reconnect...", file=sys.stderr)
            creds = self._credentials.get_credentials(session_name)
            if creds:
                result = self.connect(
                    session_name=session_name,
                    host=creds.host,
                    port=creds.port,
                    username=creds.username,
                    password=creds.password,
                    key_path=creds.key_path,
                    save_credentials=False,
                )
                if session_name in self._sessions:
                    return self._sessions[session_name], None
                return None, f"❌ Session '{session_name}' dropped and reconnect failed.\n{result}"
            self._sessions.pop(session_name, None)
            return None, f"❌ Session '{session_name}' dropped and no cached credentials for reconnect."

        return session, None

    def run(
        self,
        command: str,
        session_name: str = "default",
        timeout: int = DEFAULT_TIMEOUT,
        max_output: int = MAX_OUTPUT_SIZE,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        """
        Run a command and return a structured result.

        stdout and stderr are drained while the command runs, and the timeout is enforced.
        Up to `max_output` bytes (capped at MAX_LARGE_OUTPUT_SIZE) are kept per stream.
        """
        session, error = self._get_session(session_name)
        if error:
            return CommandResult(error=error)

        timeout = min(max(int(timeout), 1), MAX_TIMEOUT)
        max_output = min(max(int(max_output), 1024), MAX_LARGE_OUTPUT_SIZE)
        channel = None
        try:
            transport = session.client.get_transport()
            if transport is None:
                return CommandResult(error=f"❌ Session '{session_name}' has no active transport.")
            channel = transport.open_session(timeout=10)
            channel.exec_command(command)
            if stdin_data is not None:
                channel.sendall(stdin_data.encode("utf-8"))
                channel.shutdown_write()

            out, err = _Capture(max_output), _Capture(max_output)
            deadline = time.monotonic() + timeout
            timed_out = False
            while True:
                progressed = False
                while channel.recv_ready():
                    out.add(channel.recv(_READ_CHUNK))
                    progressed = True
                while channel.recv_stderr_ready():
                    err.add(channel.recv_stderr(_READ_CHUNK))
                    progressed = True
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    break
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
                if not progressed:
                    time.sleep(0.02)

            exit_code = None if timed_out else channel.recv_exit_status()
            session.last_used = time.time()
            session.command_count += 1
            return CommandResult(
                stdout=out.text(),
                stderr=err.text(),
                exit_code=exit_code,
                timed_out=timed_out,
                stdout_bytes=out.total,
                stderr_bytes=err.total,
                stdout_truncated=out.truncated,
                stderr_truncated=err.truncated,
                timeout_seconds=timeout,
            )

        except paramiko.SSHException as e:
            return CommandResult(error=f"❌ SSH error executing command: {str(e)}")
        except Exception as e:
            return CommandResult(error=f"❌ Error executing command: {str(e)}")
        finally:
            if channel is not None:
                try:
                    channel.close()
                except Exception:
                    pass

    def execute(
        self,
        command: str,
        session_name: str = "default",
        timeout: int = DEFAULT_TIMEOUT,
        max_output: int = MAX_OUTPUT_SIZE,
        stdin_data: Optional[str] = None,
    ) -> str:
        """Execute a command on a session and return formatted output."""
        return self.run(
            command,
            session_name=session_name,
            timeout=timeout,
            max_output=max_output,
            stdin_data=stdin_data,
        ).format()

    def write_file(
        self,
        path: str,
        content: str,
        session_name: str = "default",
        append: bool = False,
    ) -> tuple[bool, str]:
        """Write text to a remote file over SFTP."""
        session, error = self._get_session(session_name)
        if error:
            return False, error
        try:
            sftp = session.client.open_sftp()
            try:
                with sftp.open(path, "a" if append else "w") as handle:
                    handle.write(content.encode("utf-8"))
            finally:
                sftp.close()
            session.last_used = time.time()
            session.command_count += 1
            return True, ""
        except FileNotFoundError:
            return False, f"❌ Cannot write {path}: the parent directory does not exist."
        except PermissionError:
            return False, f"❌ Permission denied writing {path}."
        except Exception as e:
            return False, f"❌ SFTP error writing {path}: {str(e)}"

    def list_sessions(self) -> list[dict]:
        """List all active sessions with their info."""
        return [session.info() for session in self._sessions.values()]

    def get_active_session_names(self) -> list[str]:
        """Get names of all active sessions."""
        return list(self._sessions.keys())

    def is_connected(self, session_name: str = "default") -> bool:
        """Check if a session is connected."""
        if session_name not in self._sessions:
            return False
        return self._sessions[session_name].is_alive()


_ACTIVE_TUNNELS: list["SSHTunnel"] = []
_TUNNELS_LOCK = threading.Lock()


class TunnelPermissionError(RuntimeError):
    """Raised when the SSH server refuses port forwarding (AllowTcpForwarding no)."""


class SSHTunnel:
    """
    Local TCP port forwarder to 127.0.0.1:<remote_port> over an existing paramiko Transport.
    """

    def __init__(self, transport: paramiko.Transport, remote_port: int, remote_host: str = "127.0.0.1"):
        self._transport = transport
        self.remote_host = remote_host
        self.remote_port = int(remote_port)
        self._server_sock: Optional[socket.socket] = None
        self.local_port: int = 0
        self._stop_event = threading.Event()
        self._accept_thread: Optional[threading.Thread] = None
        self._pumps: list[tuple[socket.socket, paramiko.Channel]] = []
        self._pumps_lock = threading.Lock()
        self.last_error: str = ""

    def start(self) -> int:
        """Bind 127.0.0.1:0, start accepting connections, and return the local port."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(8)
        sock.settimeout(0.5)
        self._server_sock = sock
        self.local_port = sock.getsockname()[1]

        self._accept_thread = threading.Thread(target=self._accept_loop, name=f"ssh-tunnel-{self.local_port}", daemon=True)
        self._accept_thread.start()
        with _TUNNELS_LOCK:
            _ACTIVE_TUNNELS.append(self)
        return self.local_port

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._server_sock is not None:
            try:
                client_sock, peer = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            try:
                chan = self._transport.open_channel(
                    "direct-tcpip",
                    (self.remote_host, self.remote_port),
                    peer,
                )
            except paramiko.ChannelException as exc:
                msg = str(exc)
                if "administratively prohibited" in msg.lower():
                    self.last_error = (
                        "❌ The SSH server forbids port forwarding (AllowTcpForwarding no). "
                        "Ask the server admin to allow it for this user."
                    )
                else:
                    self.last_error = f"❌ SSH tunnel channel failed: {msg}"
                try:
                    client_sock.close()
                except OSError:
                    pass
                continue
            except Exception as exc:
                self.last_error = f"❌ SSH tunnel error: {exc}"
                try:
                    client_sock.close()
                except OSError:
                    pass
                continue

            t = threading.Thread(target=self._pump, args=(client_sock, chan), daemon=True)
            t.start()

    def _pump(self, client_sock: socket.socket, chan: paramiko.Channel) -> None:
        with self._pumps_lock:
            self._pumps.append((client_sock, chan))
        try:
            while not self._stop_event.is_set():
                r, _, _ = select.select([client_sock, chan], [], [], 0.5)
                if client_sock in r:
                    data = client_sock.recv(16384)
                    if not data:
                        break
                    chan.sendall(data)
                if chan in r:
                    data = chan.recv(16384)
                    if not data:
                        break
                    client_sock.sendall(data)
        except Exception:
            pass
        finally:
            try:
                chan.close()
            except Exception:
                pass
            try:
                client_sock.close()
            except Exception:
                pass
            with self._pumps_lock:
                self._pumps = [(s, c) for (s, c) in self._pumps if s is not client_sock]

    def close(self) -> None:
        """Stop the listener and close all active forwarded channels (idempotent)."""
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        with self._pumps_lock:
            pairs = list(self._pumps)
            self._pumps.clear()
        for sock, chan in pairs:
            try:
                chan.close()
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        with _TUNNELS_LOCK:
            if self in _ACTIVE_TUNNELS:
                _ACTIVE_TUNNELS.remove(self)


def _close_all_tunnels() -> None:
    with _TUNNELS_LOCK:
        tunnels = list(_ACTIVE_TUNNELS)
    for t in tunnels:
        t.close()


atexit.register(_close_all_tunnels)
