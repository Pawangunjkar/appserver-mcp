# Changelog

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
