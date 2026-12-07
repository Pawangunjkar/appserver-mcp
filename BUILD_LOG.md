# Build Log

Phase reports are appended below as each phase passes its gate.

## Phase 1 — Core and house format — 2026-12-07 16:53 UTC
- Built: `pyproject.toml`, `uv.lock`, `LICENSE`, `.gitignore`, `src/appserver_mcp/{__init__,__main__,credential_store,ssh_manager,safety,plans,audit,context,remote,server}.py`, `scripts/smoke_stdio.py`, `tests/{fake_remote,test_safety,test_plans_core}.py`
- Tools now registered: 4 (`appserver_connect`, `appserver_disconnect`, `appserver_list_sessions`, `appserver_check_environment`)
- Gate: `uv run python -m unittest discover -s tests -v` → pass (17/17); `import appserver_mcp.server` → ok; `uv run python scripts/smoke_stdio.py --phase 1` → pass (4 tools)
- Decisions added: SDK choice (`mcp` v1), Windows App Control pins, `ToolAnnotations` verified, `RemoteRunner._run` test seam
- Known gaps: none
- Commit: pending

## Phase 2 — Discovery, families (read side), logs, config — 2026-12-07 16:58 UTC
- Built: `src/appserver_mcp/discovery.py`, `src/appserver_mcp/families/{__init__,tomcat,weblogic,websphere,liberty,jboss,generic}.py`, `src/appserver_mcp/logs.py`, `src/appserver_mcp/server_tools.py`, `tests/fixtures/{discovery,configs,logs}/*`, `tests/{test_discovery,test_families,test_logs}.py`; wired `TargetRegistry` and `register_server_tools` in `server.py`
- Tools now registered: 16 (+12: `appserver_discover`, `appserver_describe`, `appserver_register_target`, `appserver_list_logs`, `appserver_tail_log`, `appserver_search_log`, `appserver_exception_summary`, `appserver_health_signals`, `appserver_jvm_options`, `appserver_list_deployments`, `appserver_datasources`, `appserver_read_config`)
- Gate: `uv run python -m unittest discover -s tests -v` → pass (31/31); `import appserver_mcp.server` → ok; `uv run python scripts/smoke_stdio.py --phase 2` → pass (16 tools)
- Decisions added: XML DTD rejection without `defusedxml`; abbreviated log timezones use host `date +%z`; Liberty hung-thread text match noted as unverified ID
- Known gaps: none
- Commit: pending
