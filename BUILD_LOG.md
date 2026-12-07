# Build Log

Phase reports are appended below as each phase passes its gate.

## Phase 1 — Core and house format — 2026-12-07 16:53 UTC
- Built: `pyproject.toml`, `uv.lock`, `LICENSE`, `.gitignore`, `src/appserver_mcp/{__init__,__main__,credential_store,ssh_manager,safety,plans,audit,context,remote,server}.py`, `scripts/smoke_stdio.py`, `tests/{fake_remote,test_safety,test_plans_core}.py`
- Tools now registered: 4 (`appserver_connect`, `appserver_disconnect`, `appserver_list_sessions`, `appserver_check_environment`)
- Gate: `uv run python -m unittest discover -s tests -v` → pass (17/17); `import appserver_mcp.server` → ok; `uv run python scripts/smoke_stdio.py --phase 1` → pass (4 tools)
- Decisions added: SDK choice (`mcp` v1), Windows App Control pins, `ToolAnnotations` verified, `RemoteRunner._run` test seam
- Known gaps: none
- Commit: pending
