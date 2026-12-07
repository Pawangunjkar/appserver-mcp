"""
Fake remote command runner for offline unit tests.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional, Union
from unittest import mock

from appserver_mcp.ssh_manager import CommandResult, SSHSession


RuleAction = Union[CommandResult, Callable[[str, Optional[str]], CommandResult]]


@dataclass
class RecordedCommand:
    command: str
    stdin_data: Optional[str] = None
    session_name: str = "default"


class FakeRunner:
    """
    Replaces RemoteRunner._run and records every command sent.

    Unmatched commands fail the test with AssertionError showing the command text.
    """

    def __init__(self, ssh_user: str = "appuser"):
        self.ssh_user = ssh_user
        self.rules: list[tuple[re.Pattern[str], RuleAction]] = []
        self.recorded: list[RecordedCommand] = []
        self._patches: list[mock._patch] = []

    def add_rule(self, pattern: str | re.Pattern[str], action: RuleAction) -> "FakeRunner":
        compiled = re.compile(pattern, re.DOTALL) if isinstance(pattern, str) else pattern
        self.rules.append((compiled, action))
        return self

    @property
    def commands(self) -> list[str]:
        return [r.command for r in self.recorded]

    def __call__(
        self,
        command: str,
        session_name: str = "default",
        timeout: int = 30,
        max_output: int = 51200,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        self.recorded.append(RecordedCommand(command=command, stdin_data=stdin_data, session_name=session_name))
        for pat, action in self.rules:
            if pat.search(command):
                if callable(action):
                    return action(command, stdin_data)
                return action
        raise AssertionError(f"FakeRunner: unmatched remote command: {command!r}")

    def attach(self, ctx, session_name: str = "default", host: str = "10.0.0.10", port: int = 22) -> None:
        """Install this FakeRunner onto `ctx` and register a live mock SSH session."""
        client = mock.MagicMock()
        transport = mock.MagicMock()
        transport.is_active.return_value = True
        client.get_transport.return_value = transport
        ctx.ssh._sessions[session_name] = SSHSession(
            name=session_name,
            host=host,
            port=port,
            username=self.ssh_user,
            client=client,
        )
        ctx.remote._ssh_user_override = self.ssh_user
        p = mock.patch.object(ctx.remote, "_run", side_effect=self)
        p.start()
        self._patches.append(p)

    def detach(self, ctx=None, session_name: str = "default") -> None:
        for p in self._patches:
            p.stop()
        self._patches.clear()
        if ctx is not None:
            ctx.remote._ssh_user_override = None
            ctx.ssh._sessions.pop(session_name, None)
