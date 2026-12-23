# Changelog

## [Unreleased]

### Security
- HTTP mode on localhost rejects requests for foreign host names, so a web page cannot reach the server through DNS
  rebinding.
- Locked libraries with published security fixes were updated (checked with `deps-mcp`).

### Added
- **`jdwp_plan_from_stacktrace`:** turns a pasted stack trace into a debug plan. It follows `Caused by:` to the root cause, ranks breakpoint locations in application code (root-cause frames first; framework, proxy and no-line frames skipped), names the exception to catch with a package filter, and points at the matching playbook. With `debug_session` it checks which classes are already loaded.
- **`appserver_incident_report`:** a redacted Markdown report with the target, exception chain, snapshots captured by `jdwp_wait_for_hits`, audited actions, the root cause and fix, and a cleanup check. `save=true` writes it under `<cache dir>/reports/`.
- **5 prompts:** `debug_from_stacktrace` (the full plan → evidence → capture → cleanup → report workflow) and 4 playbooks ported from PulseJDWP skills: `debug_null_pointer`, `debug_deadlock`, `debug_kafka_deserialization`, `debug_spring_transaction`.

### Fixed
- **JDWP suspend mode could leave a thread suspended forever.** When a second thread hit a suspend-mode breakpoint while another was already held, the first thread lost its watchdog and stayed suspended until detach. Only one thread is now held at a time; later hits from other threads are captured as snapshots and resumed immediately, with a notice in `jdwp_wait_for_hits`.
- **`appserver_restart` apply call could escalate to a force kill.** `force` and `wait_seconds` are now stored in the approved plan. An apply call whose `force` differs from the preview is refused, and the preview states whether a force kill will happen.
- **`appserver_set_jvm_option` apply needed `add`/`remove` repeated.** The apply call now needs only `plan_id` and `confirm=true`. Options passed on the apply call must match the approved plan.
- **Restart could start a second server instance when the SSH user is not the JVM owner.** The process-alive check used `kill -0`, which fails with EPERM for a non-owner and was read as "process exited". It now uses `ps -p` (zombies count as exited; an unreadable result counts as alive). The force-kill ownership check now uses the full user name from `/proc` and also checks the process belongs to this target's home/base directory.
- Passing a `plan_id` from a different tool to `appserver_set_jvm_option`, `jdwp_enable` or `jdwp_disable` now returns a clear error instead of a `KeyError`.

## [1.0.0] - 2026-12-07

### Added
- **Sessions & Environment (4 tools):** `appserver_connect`, `appserver_disconnect`, `appserver_list_sessions`, `appserver_check_environment` with multi-session SSH management, credential caching, host-key verification (`accept-new`/`strict`/`insecure`), and local JDK + remote attach readiness checks.
- **Discovery (3 tools):** `appserver_discover`, `appserver_describe`, `appserver_register_target` with one-shot Linux JVM discovery across Tomcat, WebLogic, WebSphere (tWAS & OpenJ9), Liberty, JBoss EAP / WildFly, and Spring Boot / generic JVMs, including JDWP bind-interface safety checks and container memory headroom alerts.
- **Logs (5 tools):** `appserver_list_logs`, `appserver_tail_log`, `appserver_search_log`, `appserver_exception_summary`, `appserver_health_signals` with bounded tail-byte windowing, 6 log timestamp parsers, exception fingerprinting and classification, secret redaction, and stuck-thread/OOM/pool-exhaustion signal detection.
- **Config & Deployments (4 tools):** `appserver_jvm_options`, `appserver_list_deployments`, `appserver_datasources`, `appserver_read_config` with namespace-agnostic XML parsing (DTDs forbidden) and mandatory password/token/Luhn redaction.
- **JVM Diagnostics (11 tools):** `jvm_thread_dump` (HotSpot + OpenJ9 javacore analyzers, `PrivateTmp` `nsenter` support, `kill -3` fallback), `jvm_hot_threads`, `jvm_heap_summary`, `jvm_gc_stats`, `jvm_class_histogram`, `jvm_system_properties`, `jvm_flags`, `jvm_native_memory`, plus gated `jvm_heap_dump` and `jvm_jfr_start` / `jvm_jfr_stop`.
- **Operations (5 tools):** `appserver_set_jvm_option`, `appserver_restart`, `appserver_wait_healthy`, `appserver_list_plans`, `appserver_audit_log` backed by two-step preview-confirm plans with SHA-256 preconditions, backups, syntax checks, and JSONL auditing.
- **JDWP Remote Debugging (15 tools, opt-in):** `jdwp_status`, `jdwp_enable`, `jdwp_disable`, `jdwp_attach`, `jdwp_detach`, `jdwp_set_breakpoint`, `jdwp_catch_exception`, `jdwp_wait_for_hits`, `jdwp_list_breakpoints`, `jdwp_clear_breakpoint`, `jdwp_find_classes`, `jdwp_threads`, `jdwp_step`, `jdwp_inspect`, `jdwp_resume` via loopback-only JDWP over an SSH `direct-tcpip` tunnel and snapshot-first JDI helper (`AppServerDebug.java`).
- **MCP Prompts (3):** `triage_slow_or_hung_server`, `triage_exception`, `safe_remote_debug`.
