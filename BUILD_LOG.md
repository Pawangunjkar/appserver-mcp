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

## Phase 3 — JVM diagnostics — 2026-12-07 17:02 UTC
- Built: `src/appserver_mcp/threaddump.py`, `src/appserver_mcp/jvm_tools.py`, `tests/fixtures/threaddumps/{hotspot_deadlock,openj9_javacore}.txt`, `tests/test_threaddump.py`, `tests/it/{__init__.py,SampleApp.java,test_it_local_jvm.py}`; wired `register_jvm_tools` and `-XshowSettings:properties` JDK lookup in `server.py`
- Tools now registered: 27 (+11: `jvm_thread_dump`, `jvm_hot_threads`, `jvm_heap_summary`, `jvm_gc_stats`, `jvm_class_histogram`, `jvm_system_properties`, `jvm_flags`, `jvm_native_memory`, `jvm_heap_dump`, `jvm_jfr_start`, `jvm_jfr_stop`)
- Gate: `uv run python -m unittest discover -s tests -v` → pass (37/37, including local JDK 25 jcmd integration test); `import appserver_mcp.server` → ok; `uv run python scripts/smoke_stdio.py --phase 3` → pass (27 tools)
- Decisions added: Local JDK resolution via `java -XshowSettings:properties`
- Known gaps: none
- Commit: pending

## Phase 4 — Operations — 2026-12-07 17:04 UTC
- Built: `plan_set_jvm_options` and `plan_restart` across all 6 adapters (`families/{__init__,tomcat,weblogic,websphere,liberty,jboss,generic}.py`), `src/appserver_mcp/ops_tools.py`, `tests/test_plans_and_ops.py`; wired `register_ops_tools` in `server.py`
- Tools now registered: 32 (+5: `appserver_set_jvm_option`, `appserver_restart`, `appserver_wait_healthy`, `appserver_list_plans`, `appserver_audit_log`)
- Gate: `uv run python -m unittest discover -s tests -v` → pass (43/43); `import appserver_mcp.server` → ok; `uv run python scripts/smoke_stdio.py --phase 4` → pass (32 tools)
- Decisions added: none
- Known gaps: none
- Commit: pending

## Phase 5 — JDWP — 2026-12-07 17:10 UTC
- Built: `SSHTunnel` in `src/appserver_mcp/ssh_manager.py`, `src/appserver_mcp/jdwp/{scripts.py,AppServerDebug.java,helper.py,tools.py}`, `src/appserver_mcp/prompts.py`, `tests/{test_jdwp_scripts.py,test_server_registration.py}`, extended `tests/it/test_it_local_jvm.py`; wired `register_jdwp_tools` and `register_prompts` in `server.py`
- Tools now registered: 47 (+15: `jdwp_status`, `jdwp_enable`, `jdwp_disable`, `jdwp_attach`, `jdwp_detach`, `jdwp_set_breakpoint`, `jdwp_catch_exception`, `jdwp_wait_for_hits`, `jdwp_list_breakpoints`, `jdwp_clear_breakpoint`, `jdwp_find_classes`, `jdwp_threads`, `jdwp_step`, `jdwp_inspect`, `jdwp_resume`) + 3 prompts (`triage_slow_or_hung_server`, `triage_exception`, `safe_remote_debug`)
- Gate: `uv run python -m unittest discover -s tests -v` → pass (49/49, including real JDI helper + SampleApp snapshot/pending/exception/expiry/suspend+watchdog + local SSHTunnel test); `import appserver_mcp.server` → ok; `uv run python scripts/smoke_stdio.py --phase 5` → pass (47 tools, 3 prompts)
- Decisions added: `find_local_jdk` prefers JDK 11+ with `jdk.jdi`; WebSphere JDWP token tracking in `jdwp_tokens.json`; `SSHTunnel` local test
- Known gaps: none
- Commit: pending

## Phase 6 — Docs, packaging, final review — 2026-12-07 17:12 UTC
- Built: `README.md`, `CHANGELOG.md`, `.env.example`, `tests/it/test_it_remote_ssh.py`, `dist/appserver_mcp-1.0.0-py3-none-any.whl`, `dist/appserver_mcp-1.0.0.tar.gz`; fixed unquoted `echo` in `families/weblogic.py` found during self-review grep pass
- Tools now registered: 47 + 3 prompts
- Gate:
  - `uv run python -m unittest discover -s tests -v` → pass (50 total: 47 unit + 2 local JDK 25 integration passed, 1 remote SSH test skipped)
  - `uv run python -c "import appserver_mcp.server as s; print('ok')"` → ok
  - `uv run python scripts/smoke_stdio.py --phase 6` → pass (47 tools, 3 prompts)
  - `uv build` + wheel inspection → `appserver_mcp/jdwp/AppServerDebug.java` and all modules present
  - Fresh temp venv wheel install + `python.exe scripts/smoke_stdio.py --phase 6` → pass (47 tools, 3 prompts)
  - Self-review grep checks (`print(` without stderr, `invokeMethod`, `SUSPEND_ALL`, `0.0.0.0`, `TODO`/`FIXME`, `JAVA_TOOL_OPTIONS`) → clean
- Decisions added: Windows App Control blocks venv `.exe` stubs (`appserver-mcp.exe`), so local stdio configs on this host use `.venv/Scripts/python.exe -m appserver_mcp`
- Known gaps:
  - Liberty hung-thread signal (`stuck_liberty`) uses text match (`appears to be hung` / `hung thread`) alongside unverified `TRAS0112W`.
  - On this Windows 11 host, executing generated `.exe` wrappers (`appserver-mcp.exe`) is blocked by Windows App Control (`WinError 4551`); launching via `<venv>\Scripts\python.exe -m appserver_mcp` works cleanly.
  - Real remote SSH integration test (`tests/it/test_it_remote_ssh.py`) was skipped because `APPSERVER_IT_SSH_HOST` is unset.
- Commit: pending
