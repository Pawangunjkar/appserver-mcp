"""
Debugging playbooks (ported from the PulseJDWP skills) exposed as MCP prompts.

Each playbook names the exceptions or log text that trigger it, the evidence to
gather first, what to capture with snapshot breakpoints, and the rules for the
conclusion. jdwp_plan_from_stacktrace points at the matching playbook.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Playbook:
    prompt: str
    title: str
    triggers: tuple[str, ...]
    evidence: tuple[str, ...]
    capture: tuple[str, ...]
    conclude: tuple[str, ...]

    def matches(self, text: str) -> bool:
        return any(t in text for t in self.triggers)


PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook(
        prompt="debug_null_pointer",
        title="Null pointer tracer",
        triggers=("NullPointerException",),
        evidence=(
            "appserver_exception_summary(target={target}, session_name={session}) to see how often it happens and since when",
            "jdwp_plan_from_stacktrace(stack_trace=<the trace>) to find the root-cause application frame",
        ),
        capture=(
            "A snapshot breakpoint on the root-cause application frame (the line that threw), hits=3",
            "Read the locals and `this` fields at that line; on Java 14+ the exception message already names the null expression",
            "If the null came from a caller, set the next snapshot one frame up and repeat",
        ),
        conclude=(
            "Name the variable or field that was null, with class, method and line",
            "Say where the null came from (parameter, field never set, map/DB lookup that returned nothing)",
            "Never invent a field or value that was not in a captured snapshot",
        ),
    ),
    Playbook(
        prompt="debug_deadlock",
        title="JVM deadlock and thread-contention analyzer",
        triggers=("deadlock", "BLOCKED", "waiting to lock", "Found one Java-level deadlock", "STUCK"),
        evidence=(
            "jvm_thread_dump(target={target}, session_name={session}) twice, about 10 seconds apart, to see which threads stay blocked",
            "jvm_hot_threads(target={target}, session_name={session}) to separate a deadlock (0% CPU) from a busy loop",
            "appserver_health_signals(target={target}, session_name={session}) for stuck-thread warnings and pool exhaustion",
        ),
        capture=(
            "Usually no breakpoint is needed: the thread dump shows the owner and waiter of each monitor",
            "Only if the lock order depends on data, set a snapshot breakpoint just before the first lock is taken to capture the inputs",
            "Never use suspend mode here: holding a thread can make the contention worse",
        ),
        conclude=(
            "Name the threads and the two (or more) frames that form the cycle, and the monitors they hold and wait for",
            "Recommend a lock-order change or a timeout instead of a restart when the cycle is in application code",
            "A restart only clears the symptom; if one is needed, use appserver_restart with the plan and user approval",
        ),
    ),
    Playbook(
        prompt="debug_kafka_deserialization",
        title="Kafka consumer deserialization inspector",
        triggers=(
            "SerializationException",
            "RecordDeserializationException",
            "DeserializationException",
            "ListenerExecutionFailedException",
        ),
        evidence=(
            "appserver_exception_summary(target={target}, session_name={session}) to see how many records fail",
            "appserver_search_log(target={target}, pattern='topic|partition|offset', session_name={session}) for the failing topic, partition and offset",
        ),
        capture=(
            "A snapshot breakpoint on the listener method (the first application frame), hits=3",
            "Capture topic, partition, offset, key and the payload type; payload values are redacted by the server",
            "jdwp_catch_exception for the deserialization exception class with the app package filter, to catch the next failure",
        ),
        conclude=(
            "Say whether it is a schema mismatch, a null or empty payload, or one bad record (poison pill)",
            "Give the topic, partition and offset so the record can be found",
            "Recommend an ErrorHandlingDeserializer and a dead-letter topic if one bad record blocks the partition",
        ),
    ),
    Playbook(
        prompt="debug_spring_transaction",
        title="Spring transaction debugger",
        triggers=(
            "TransactionSystemException",
            "UnexpectedRollbackException",
            "TransactionRequiredException",
            "RollbackException",
            "CglibAopProxy",
            "TransactionInterceptor",
        ),
        evidence=(
            "appserver_exception_summary(target={target}, session_name={session}) for the rollback and the exception before it",
            "appserver_datasources(target={target}, session_name={session}) to rule out pool exhaustion",
        ),
        capture=(
            "Find the @Transactional boundary: the first application frame after TransactionInterceptor or CglibAopProxy",
            "A snapshot breakpoint there, plus jdwp_catch_exception for the original exception class with the app package filter, "
            "so the exception that marked the transaction rollback-only is captured even if the code swallowed it",
            "Never suspend request threads: they hold database connections",
        ),
        conclude=(
            "Say whether the failure happened before or after commit",
            "Name the method that marked the transaction rollback-only and the exception it caught",
            "Point out nested @Transactional calls (self-invocation bypasses the proxy) when they explain the behaviour",
        ),
    ),
)


def match_playbooks(text: str) -> list[Playbook]:
    return [p for p in PLAYBOOKS if p.matches(text or "")]


def render_playbook(pb: Playbook, target: str, session_name: str, stack_trace: str = "") -> str:
    tgt = repr(target) if target else "<target>"
    sess = repr(session_name)
    lines = [f"Playbook: {pb.title} — target {tgt}, session {sess}.", ""]
    if stack_trace.strip():
        lines += ["Stack trace from the user:", "```", stack_trace.strip()[:8000], "```", ""]
    lines.append("1. Gather evidence first (read-only):")
    lines += [f"   - {e.format(target=tgt, session=sess)}" for e in pb.evidence]
    lines.append("2. Capture live data (needs APPSERVER_ENABLE_DEBUG=true and a non-protected session):")
    lines.append(
        f"   - If jdwp_status(target={tgt}, session_name={sess}) shows JDWP off, call jdwp_enable to get a preview, "
        "show it to the user, and apply with plan_id + confirm=true only after approval. The restart also needs approval."
    )
    lines.append(f"   - jdwp_attach(target={tgt}, session_name={sess}), then:")
    lines += [f"   - {c}" for c in pb.capture]
    lines.append("   - jdwp_wait_for_hits(debug_session=...) to collect the snapshots.")
    lines.append("3. Conclude:")
    lines += [f"   - {c}" for c in pb.conclude]
    lines.append(
        "4. Clean up and report: jdwp_clear_breakpoint, jdwp_detach, offer jdwp_disable, then "
        f"appserver_incident_report(target={tgt}, session_name={sess}, stack_trace=..., root_cause=..., fix=...)."
    )
    return "\n".join(lines)
