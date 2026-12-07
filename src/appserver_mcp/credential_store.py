"""
Credential Store for App Server MCP Server.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
Adapted from linux-ssh-mcp.

Manages SSH credentials with a layered lookup strategy:
1. Environment variables (SSH_HOST, SSH_USERNAME, SSH_PASSWORD, etc.)
2. In-memory cache (current server session)
3. Local file cache (~/.appserver-mcp/credentials.json; falls back to SSH_MCP_CACHE_DIR)
4. If none found -> returns None
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional


@dataclass
class SSHCredentials:
    """SSH connection credentials."""

    host: str
    port: int = 22
    username: str = "root"
    password: Optional[str] = None
    key_path: Optional[str] = None

    def to_dict(self) -> dict:
        """Convert to dictionary (excludes None values)."""
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, data: dict) -> "SSHCredentials":
        """Create from dictionary."""
        return cls(
            host=data["host"],
            port=int(data.get("port", 22)),
            username=data.get("username", "root"),
            password=data.get("password"),
            key_path=data.get("key_path"),
        )

    def masked_dict(self) -> dict:
        """Return dict with the password fully hidden (for display). No characters are revealed."""
        d = self.to_dict()
        if d.get("password"):
            d["password"] = "(saved)"
        return d


def resolve_cache_dir(cache_dir: Optional[str] = None) -> Path:
    """Resolve the cache directory from argument, APPSERVER_CACHE_DIR, SSH_MCP_CACHE_DIR, or ~/.appserver-mcp."""
    if cache_dir:
        return Path(cache_dir).expanduser()
    env_app = os.environ.get("APPSERVER_CACHE_DIR", "").strip()
    if env_app:
        return Path(env_app).expanduser()
    env_ssh = os.environ.get("SSH_MCP_CACHE_DIR", "").strip()
    if env_ssh:
        return Path(env_ssh).expanduser()
    return Path.home() / ".appserver-mcp"


class CredentialStore:
    """
    Multi-layer credential store for SSH connections.

    Supports multiple named sessions, each with its own credentials.
    Credentials are cached in memory and optionally persisted to a JSON file.
    """

    def __init__(self, cache_dir: Optional[str] = None):
        """Initialize the credential store."""
        self._memory_cache: dict[str, SSHCredentials] = {}
        self._cache_dir = resolve_cache_dir(cache_dir)
        self._cache_file = self._cache_dir / "credentials.json"
        self._ensure_cache_dir()
        self._load_file_cache()

    @property
    def cache_dir(self) -> Path:
        """Directory holding the credential cache, known_hosts, targets, dumps, and audit log."""
        return self._cache_dir

    def _ensure_cache_dir(self) -> None:
        """Create cache directory if it doesn't exist."""
        try:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            if sys.platform != "win32":
                os.chmod(self._cache_dir, 0o700)
        except OSError as e:
            print(f"Warning: Could not create cache directory: {e}", file=sys.stderr)

    def _load_file_cache(self) -> None:
        """Load credentials from the JSON cache file."""
        if self._cache_file.exists():
            try:
                with open(self._cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                for name, cred_data in data.items():
                    if name not in self._memory_cache:
                        self._memory_cache[name] = SSHCredentials.from_dict(cred_data)
                print(
                    f"Loaded {len(data)} cached credential(s) from {self._cache_file}",
                    file=sys.stderr,
                )
            except (json.JSONDecodeError, KeyError, OSError) as e:
                print(f"Warning: Could not load credential cache: {e}", file=sys.stderr)

    def _save_file_cache(self) -> None:
        """Save all credentials to the JSON cache file."""
        try:
            data = {name: cred.to_dict() for name, cred in self._memory_cache.items()}
            with open(self._cache_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            if sys.platform != "win32":
                os.chmod(self._cache_file, 0o600)
        except OSError as e:
            print(f"Warning: Could not save credential cache: {e}", file=sys.stderr)

    def get_from_env(self) -> Optional[SSHCredentials]:
        """Try to get credentials from SSH_HOST, SSH_PORT, SSH_USERNAME, SSH_PASSWORD, SSH_KEY_PATH."""
        host = os.environ.get("SSH_HOST")
        if not host:
            return None
        try:
            port = int(os.environ.get("SSH_PORT", "22"))
        except ValueError:
            port = 22
        return SSHCredentials(
            host=host,
            port=port,
            username=os.environ.get("SSH_USERNAME", "root") or "root",
            password=os.environ.get("SSH_PASSWORD") or None,
            key_path=os.environ.get("SSH_KEY_PATH") or None,
        )

    def get_credentials(self, session_name: str = "default") -> Optional[SSHCredentials]:
        """
        Get credentials for a session using layered lookup.

        Order: env vars (for 'default') -> memory cache -> file cache -> None
        """
        if session_name == "default":
            env_creds = self.get_from_env()
            if env_creds:
                return env_creds
        if session_name in self._memory_cache:
            return self._memory_cache[session_name]
        return None

    def save_credentials(
        self,
        session_name: str,
        host: str,
        username: str = "root",
        password: Optional[str] = None,
        key_path: Optional[str] = None,
        port: int = 22,
    ) -> SSHCredentials:
        """Save credentials to memory and file cache."""
        creds = SSHCredentials(
            host=host,
            port=port,
            username=username,
            password=password,
            key_path=key_path,
        )
        self._memory_cache[session_name] = creds
        self._save_file_cache()
        return creds

    def delete_credentials(self, session_name: str) -> bool:
        """Delete credentials for a session from all caches."""
        if session_name in self._memory_cache:
            del self._memory_cache[session_name]
            self._save_file_cache()
            return True
        return False

    def list_sessions(self) -> dict[str, dict]:
        """List all cached session credentials (with passwords masked)."""
        result = {}
        env_creds = self.get_from_env()
        if env_creds and "default" not in self._memory_cache:
            result["default (env)"] = env_creds.masked_dict()
        for name, cred in self._memory_cache.items():
            result[name] = cred.masked_dict()
        return result

    def clear_all(self) -> None:
        """Clear all cached credentials."""
        self._memory_cache.clear()
        if self._cache_file.exists():
            try:
                self._cache_file.unlink()
            except OSError:
                pass
