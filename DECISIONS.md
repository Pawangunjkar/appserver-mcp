# Architecture & Implementation Decisions

- **SDK choice (`mcp` v1 `FastMCP`)**: Use the official MCP Python SDK v1 (`from mcp.server.fastmcp import FastMCP`) instead of `mcp` 2.x or standalone `fastmcp`, so `appserver-mcp` matches and bundles cleanly with `linux-ssh-mcp` and the other DevOps MCPs on v1.
- **Native package pins for Windows App Control**: Locked `uv.lock` with pinned versions known to pass Windows App Control (`mcp==1.28.1`, `pydantic==2.13.4`, `pydantic-core==2.46.4`, `paramiko==5.0.0`, `cryptography==49.0.0`, `bcrypt==5.0.0`, `pynacl==1.6.2`, `cffi==2.1.0`) while keeping broad dependency bounds in `pyproject.toml`.
- **`ToolAnnotations` compatibility**: Verified `mcp==1.28.1` `FastMCP.tool(annotations=ToolAnnotations(...))` works as expected; all tools include MCP `ToolAnnotations`.
- **Single-seam `RemoteRunner._run`**: Isolated all SSH command execution behind `RemoteRunner._run` so `FakeRunner` can intercept and assert exact commands without mocking `paramiko` internals.
