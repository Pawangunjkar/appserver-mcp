"""
Remote command and owner-aware file helpers over SSH.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Optional

from appserver_mcp.safety import _USER_RE, _p, _q, _valid, validate_path
from appserver_mcp.ssh_manager import MAX_OUTPUT_SIZE, CommandResult, SSHManager

if TYPE_CHECKING:
    from appserver_mcp.context import Settings


_PERM_ERROR_MARKERS = (
    "permission denied",
    "operation not permitted",
    "well-known file is not secure",
    "unable to open socket file",
    "cannot open shared object",
)

_SUDO_PW_MARKERS = (
    "a password is required",
    "password is required",
    "a terminal is required",
    "no tty present",
)


class RemoteRunner:
    """Executes remote commands and file operations, handling owner elevation."""

    def __init__(self, ssh: SSHManager, settings: "Settings"):
        self.ssh = ssh
        self.settings = settings
        self._ssh_user_override: Optional[str] = None

    def get_ssh_user(self, session_name: str = "default") -> str:
        """Return the SSH username for `session_name`, or empty string if unknown."""
        if self._ssh_user_override is not None:
            return self._ssh_user_override
        sess = self.ssh._sessions.get(session_name)
        if sess is not None:
            return sess.username
        creds = self.ssh.credential_store.get_credentials(session_name)
        if creds is not None:
            return creds.username
        return ""

    def _run(
        self,
        command: str,
        session_name: str = "default",
        timeout: int = 30,
        max_output: int = MAX_OUTPUT_SIZE,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        """Single seam for SSH execution; tests patch or replace this method."""
        return self.ssh.run(
            command,
            session_name=session_name,
            timeout=timeout,
            max_output=max_output,
            stdin_data=stdin_data,
        )

    def run(
        self,
        command: str,
        session_name: str = "default",
        timeout: int = 30,
        max_output: int = MAX_OUTPUT_SIZE,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        """Run a command as the SSH user."""
        return self._run(
            command,
            session_name=session_name,
            timeout=timeout,
            max_output=max_output,
            stdin_data=stdin_data,
        )

    def run_as(
        self,
        owner: str,
        command: str,
        session_name: str = "default",
        timeout: int = 30,
        max_output: int = MAX_OUTPUT_SIZE,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        """
        Run `command` as `owner` according to section 6.5:
        - ssh_user == owner -> direct
        - ssh_user == root -> runuser -u <owner> -- sh -c <cmd> (fallback su)
        - APPSERVER_USE_SUDO=true -> sudo -n -u <owner> sh -c <cmd>
        - otherwise -> direct, with clear guidance if permission fails
        """
        ssh_user = self.get_ssh_user(session_name)
        target_owner = (owner or "").strip()

        if not target_owner or (ssh_user and ssh_user == target_owner):
            return self._run(
                command,
                session_name=session_name,
                timeout=timeout,
                max_output=max_output,
                stdin_data=stdin_data,
            )

        valid_owner = _valid(target_owner, _USER_RE, "owner username")
        quoted_cmd = _q(command)
        quoted_owner = _q(valid_owner)

        if ssh_user == "root":
            wrapped = (
                f"if command -v runuser >/dev/null 2>&1; then "
                f"runuser -u {quoted_owner} -- sh -c {quoted_cmd}; "
                f"else su -s /bin/sh -c {quoted_cmd} {quoted_owner}; fi"
            )
            return self._run(
                wrapped,
                session_name=session_name,
                timeout=timeout,
                max_output=max_output,
                stdin_data=stdin_data,
            )

        if self.settings.use_sudo:
            wrapped = f"sudo -n -u {quoted_owner} sh -c {quoted_cmd}"
            res = self._run(
                wrapped,
                session_name=session_name,
                timeout=timeout,
                max_output=max_output,
                stdin_data=stdin_data,
            )
            if not res.ok and any(m in (res.stderr or "").lower() for m in _SUDO_PW_MARKERS):
                return CommandResult(
                    error=(
                        f"❌ sudo needs a password for {valid_owner}. Add a NOPASSWD rule for this SSH user "
                        f"(for example for jcmd only), or connect as {valid_owner}."
                    )
                )
            return res

        # Direct fallback when APPSERVER_USE_SUDO=false
        res = self._run(
            command,
            session_name=session_name,
            timeout=timeout,
            max_output=max_output,
            stdin_data=stdin_data,
        )
        if not res.ok and not res.error:
            combined = f"{res.stdout}\n{res.stderr}".lower()
            if any(m in combined for m in _PERM_ERROR_MARKERS):
                hint = (
                    f"\n\nℹ️ This command must run as the JVM owner '{valid_owner}' "
                    f"(currently connected as '{ssh_user or 'unknown'}'). "
                    f"Set APPSERVER_USE_SUDO=true with a passwordless sudo rule, or connect as {valid_owner}."
                )
                res.stderr = (res.stderr.rstrip() + hint).strip()
        return res

    def read_file(
        self,
        path: str,
        owner: str = "",
        session_name: str = "default",
        max_output: int = 512 * 1024,
        timeout: int = 30,
    ) -> CommandResult:
        """Read a file on the remote host as `owner` (or SSH user)."""
        clean = validate_path(path, "file path")
        return self.run_as(
            owner,
            f"cat {_p(clean)}",
            session_name=session_name,
            timeout=timeout,
            max_output=max_output,
        )

    def file_size(self, path: str, owner: str = "", session_name: str = "default") -> Optional[int]:
        """Return remote file size in bytes, or None if missing/unreadable."""
        clean = validate_path(path, "file path")
        res = self.run_as(
            owner,
            f"stat -c %s {_p(clean)} 2>/dev/null || wc -c < {_p(clean)}",
            session_name=session_name,
            timeout=15,
        )
        if not res.ok:
            return None
        val = res.stdout.strip().splitlines()[-1].strip() if res.stdout.strip() else ""
        return int(val) if val.isdigit() else None

    def file_sha256(self, path: str, owner: str = "", session_name: str = "default") -> str:
        """Return hex SHA-256 of remote file, 'MISSING' if absent, or 'ERROR:<msg>' on failure."""
        clean = validate_path(path, "file path")
        qp = _p(clean)
        cmd = (
            f"if [ ! -e {qp} ]; then echo __MISSING__; "
            f"elif command -v sha256sum >/dev/null 2>&1; then sha256sum {qp}; "
            f"elif command -v shasum >/dev/null 2>&1; then shasum -a 256 {qp}; "
            f"else openssl dgst -sha256 -r {qp}; fi"
        )
        res = self.run_as(owner, cmd, session_name=session_name, timeout=20)
        if res.error:
            return f"ERROR:{res.error}"
        if not res.ok:
            return f"ERROR:{res.stderr.strip() or res.exit_code}"
        out = res.stdout.strip()
        if out == "__MISSING__":
            return "MISSING"
        digest = out.split()[0] if out else ""
        return digest or "ERROR:empty-hash"

    def tail_bytes(
        self,
        path: str,
        num_bytes: int,
        owner: str = "",
        session_name: str = "default",
        timeout: int = 30,
    ) -> CommandResult:
        """Read the last `num_bytes` bytes of a remote file as `owner`."""
        clean = validate_path(path, "file path")
        n = max(1, int(num_bytes))
        return self.run_as(
            owner,
            f"tail -c {n} {_p(clean)}",
            session_name=session_name,
            timeout=timeout,
            max_output=max(MAX_OUTPUT_SIZE, n + 4096),
        )

    def write_file_preserving_owner(
        self,
        path: str,
        content: str,
        owner: str,
        session_name: str = "default",
        mode_ref: Optional[str] = None,
        new_mode: str = "640",
        validate_sh: bool = False,
    ) -> tuple[bool, str, str]:
        """
        Back up `path` (if it exists), write `content` via stdin as `owner`
        (preserving inode/owner/mode), optionally run `sh -n`, and restore on failure.

        Returns (ok, backup_path, error_message).
        """
        clean = validate_path(path, "file path")
        qp = _p(clean)
        ts = time.strftime("%Y%m%d%H%M%S", time.gmtime())
        backup_path = f"{clean}.appserver-mcp.{ts}.bak"
        qbak = _p(backup_path)

        exists_res = self.run_as(owner, f"test -e {qp}", session_name=session_name, timeout=15)
        if exists_res.error:
            return False, "", exists_res.error
        existed = exists_res.ok

        if existed:
            bak_res = self.run_as(owner, f"cp -p {qp} {qbak}", session_name=session_name, timeout=15)
            if not bak_res.ok:
                return False, "", f"❌ Failed to back up {clean}: {bak_res.format()}"
        else:
            backup_path = ""
            # Ensure parent directory exists
            parent_cmd = f"mkdir -p {_p(clean.rsplit('/', 1)[0])}" if "/" in clean else "true"
            mk_res = self.run_as(owner, parent_cmd, session_name=session_name, timeout=15)
            if not mk_res.ok:
                return False, "", f"❌ Failed to prepare parent directory for {clean}: {mk_res.format()}"

        write_res = self.run_as(
            owner,
            f"cat > {qp}",
            session_name=session_name,
            timeout=30,
            stdin_data=content,
        )
        if not write_res.ok:
            if existed and backup_path:
                self.run_as(owner, f"cp -p {qbak} {qp}", session_name=session_name, timeout=15)
            return False, backup_path, f"❌ Failed to write {clean}: {write_res.format()}"

        if not existed:
            if mode_ref:
                clean_ref = validate_path(mode_ref, "mode reference path")
                chmod_cmd = f"if [ -e {_p(clean_ref)} ]; then chmod --reference={_p(clean_ref)} {qp} 2>/dev/null || chmod {new_mode} {qp}; else chmod {new_mode} {qp}; fi"
            else:
                chmod_cmd = f"chmod {new_mode} {qp}"
            self.run_as(owner, chmod_cmd, session_name=session_name, timeout=15)

        if validate_sh:
            chk_res = self.run_as(owner, f"sh -n {qp}", session_name=session_name, timeout=15)
            if not chk_res.ok:
                if existed and backup_path:
                    self.run_as(owner, f"cp -p {qbak} {qp}", session_name=session_name, timeout=15)
                elif not existed:
                    self.run_as(owner, f"rm -f {qp}", session_name=session_name, timeout=15)
                return (
                    False,
                    backup_path,
                    f"❌ Shell syntax validation (sh -n) failed on {clean}; restored previous state.\n{chk_res.format()}",
                )

        return True, backup_path, ""
