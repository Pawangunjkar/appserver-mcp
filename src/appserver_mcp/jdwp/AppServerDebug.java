package com.pawangunjkar.appserver.jdi;

import com.sun.jdi.AbsentInformationException;
import com.sun.jdi.ArrayReference;
import com.sun.jdi.BooleanValue;
import com.sun.jdi.Bootstrap;
import com.sun.jdi.ByteValue;
import com.sun.jdi.CharValue;
import com.sun.jdi.ClassType;
import com.sun.jdi.DoubleValue;
import com.sun.jdi.Field;
import com.sun.jdi.FloatValue;
import com.sun.jdi.IntegerValue;
import com.sun.jdi.InterfaceType;
import com.sun.jdi.LocalVariable;
import com.sun.jdi.Location;
import com.sun.jdi.LongValue;
import com.sun.jdi.ObjectReference;
import com.sun.jdi.ReferenceType;
import com.sun.jdi.ShortValue;
import com.sun.jdi.StackFrame;
import com.sun.jdi.StringReference;
import com.sun.jdi.ThreadGroupReference;
import com.sun.jdi.ThreadReference;
import com.sun.jdi.Value;
import com.sun.jdi.VirtualMachine;
import com.sun.jdi.VoidValue;
import com.sun.jdi.connect.AttachingConnector;
import com.sun.jdi.connect.Connector;
import com.sun.jdi.event.BreakpointEvent;
import com.sun.jdi.event.ClassPrepareEvent;
import com.sun.jdi.event.Event;
import com.sun.jdi.event.EventSet;
import com.sun.jdi.event.ExceptionEvent;
import com.sun.jdi.event.StepEvent;
import com.sun.jdi.event.VMDeathEvent;
import com.sun.jdi.event.VMDisconnectEvent;
import com.sun.jdi.request.BreakpointRequest;
import com.sun.jdi.request.ClassPrepareRequest;
import com.sun.jdi.request.EventRequest;
import com.sun.jdi.request.EventRequestManager;
import com.sun.jdi.request.ExceptionRequest;
import com.sun.jdi.request.StepRequest;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Long-lived JDI helper for appserver-mcp.
 *
 * Protocol on stdin:
 *   <req-id> <verb> key=urlEncodedVal ...
 * Output on stdout:
 *   One JSON object per line; every command concludes with {"id":"<req-id>","event":"ready"}.
 *   Async breakpoint/exception hits emit {"id":"async","event":"hit",...}.
 *
 * Never invokes methods in the target JVM (no invokeMethod).
 */
public class AppServerDebug {
    private static final Pattern SECRET_NAME_RE = Pattern.compile(
        "(?:passwords?|passwds?|pwds?|secrets?|tokens?|credentials?|api[-_]?keys?|private[-_]?keys?|authorization|cookies?|jsessionid|session[-_]?id|cvv)|(?<![A-Za-z0-9])pan(?![A-Za-z0-9])",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern COND_RE = Pattern.compile("^([A-Za-z0-9_$.]+)\\s*(==|!=)\\s*(.+)$");
    private static final int MAX_FIELDS_PER_OBJECT = 20;

    private static VirtualMachine vm;
    private static final Object LOCK = new Object();
    private static volatile boolean running = true;
    private static int suspendTimeoutSeconds = 60;

    private static ThreadReference suspendedThread = null;
    private static Timer watchdogTimer = new Timer("jdwp-watchdog", true);
    private static TimerTask watchdogTask = null;

    private static final AtomicInteger BP_SEQ = new AtomicInteger(0);
    private static final Map<String, TrackedSpec> SPECS_BY_ID = new LinkedHashMap<>();
    private static final Map<EventRequest, TrackedSpec> SPECS_BY_REQUEST = new IdentityHashMap<>();

    // Step coordination between command thread and event pump
    private static CountDownLatch stepLatch = null;
    private static StepEvent pendingStepEvent = null;

    private static class TrackedSpec {
        final String id;
        final String kind; // "break" or "catch"
        final String className;
        final int line;
        final String mode; // "snapshot" or "suspend"
        final String condition;
        final int maxHits;
        int hits = 0;
        final long expiresAtMs;
        final int stackDepth;
        final int objDepth;
        final List<String> packageFilters;
        final boolean caught;
        final boolean uncaught;
        int armedCount = 0;
        boolean pending = false;
        final List<EventRequest> requests = new ArrayList<>();
        ClassPrepareRequest prepareRequest = null;

        TrackedSpec(
            String id, String kind, String className, int line, String mode,
            String condition, int maxHits, long expiresAtMs, int stackDepth, int objDepth,
            List<String> packageFilters, boolean caught, boolean uncaught
        ) {
            this.id = id;
            this.kind = kind;
            this.className = className;
            this.line = line;
            this.mode = mode;
            this.condition = condition;
            this.maxHits = maxHits;
            this.expiresAtMs = expiresAtMs;
            this.stackDepth = stackDepth;
            this.objDepth = objDepth;
            this.packageFilters = packageFilters;
            this.caught = caught;
            this.uncaught = uncaught;
        }
    }

    public static void main(String[] args) throws Exception {
        String host = arg(args, "--host", "127.0.0.1");
        String port = arg(args, "--port", "5005");
        suspendTimeoutSeconds = parseInt(arg(args, "--suspend-timeout", "60"), 60, 1, 600);

        try {
            vm = attach(host, port);
            StringBuilder init = new StringBuilder();
            init.append("{\"id\":\"init\",\"event\":\"attach\"")
                .append(",\"vmName\":\"").append(esc(vm.name())).append("\"")
                .append(",\"vmVersion\":\"").append(esc(vm.version())).append("\"")
                .append(",\"threads\":").append(vm.allThreads().size())
                .append("}");
            emit(init.toString());
            emit("{\"id\":\"init\",\"event\":\"ready\"}");
        } catch (Exception ex) {
            emit("{\"id\":\"init\",\"event\":\"error\",\"detail\":\"" + esc(ex.toString()) + "\"}");
            emit("{\"id\":\"init\",\"event\":\"ready\"}");
            return;
        }

        Thread pump = new Thread(AppServerDebug::runEventPump, "jdwp-event-pump");
        pump.setDaemon(true);
        pump.start();

        Thread expiry = new Thread(AppServerDebug::runExpiryLoop, "jdwp-expiry");
        expiry.setDaemon(true);
        expiry.start();

        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        try {
            while (running && (line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                String[] parts = trimmed.split("\\s+");
                String reqId = parts[0];
                String verb = parts.length > 1 ? parts[1] : "";
                Map<String, String> params = new LinkedHashMap<>();
                for (int i = 2; i < parts.length; i++) {
                    int eq = parts[i].indexOf('=');
                    if (eq > 0) {
                        String k = parts[i].substring(0, eq);
                        String v = URLDecoder.decode(parts[i].substring(eq + 1), StandardCharsets.UTF_8);
                        params.put(k, v);
                    }
                }
                try {
                    dispatch(reqId, verb, params);
                } catch (Exception ex) {
                    emit("{\"id\":\"" + esc(reqId) + "\",\"event\":\"error\",\"detail\":\"" + esc(ex.toString()) + "\"}");
                }
                emit("{\"id\":\"" + esc(reqId) + "\",\"event\":\"ready\"}");
                if ("exit".equals(verb)) {
                    break;
                }
            }
        } finally {
            shutdown();
        }
    }

    private static void dispatch(String id, String verb, Map<String, String> p) throws Exception {
        switch (verb) {
            case "break":
                doBreak(id, p);
                break;
            case "catch":
                doCatch(id, p);
                break;
            case "clear":
                doClear(id, p.getOrDefault("bp_id", "all"));
                break;
            case "list":
                doList(id);
                break;
            case "classes":
                doClasses(id, p.getOrDefault("pattern", ""), parseInt(p.get("limit"), 100, 1, 500));
                break;
            case "threads":
                doThreads(id);
                break;
            case "step":
                doStep(id, p.getOrDefault("kind", "over"));
                break;
            case "inspect":
                doInspect(id, p.getOrDefault("path", ""), parseInt(p.get("frame"), 0, 0, 50));
                break;
            case "resume":
                doResume(id);
                break;
            case "exit":
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"detach\",\"output\":\"detached\"}");
                running = false;
                break;
            default:
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Unknown verb: " + esc(verb) + "\"}");
        }
    }

    private static void doBreak(String id, Map<String, String> p) throws Exception {
        String className = p.getOrDefault("class", "");
        int line = parseInt(p.get("line"), -1, 1, Integer.MAX_VALUE);
        String mode = p.getOrDefault("mode", "snapshot");
        String cond = p.getOrDefault("cond", "");
        int hits = parseInt(p.get("hits"), 1, 1, 50);
        int expiresSec = parseInt(p.get("expires"), 600, 10, 3600);
        int depth = parseInt(p.get("depth"), 10, 1, 30);
        int objDepth = parseInt(p.get("objdepth"), 1, 0, 3);

        if (className.isEmpty() || line < 1) {
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"class and positive line required\"}");
            return;
        }
        if (!cond.isEmpty() && !COND_RE.matcher(cond).matches()) {
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Invalid condition syntax; expected name==literal, name!=literal, name==null, or name!=null\"}");
            return;
        }

        String bpId = "bp-" + BP_SEQ.incrementAndGet();
        long expiresAt = System.currentTimeMillis() + (expiresSec * 1000L);
        TrackedSpec spec = new TrackedSpec(
            bpId, "break", className, line, mode, cond, hits, expiresAt, depth, objDepth,
            Collections.emptyList(), false, false
        );

        synchronized (LOCK) {
            List<ReferenceType> types = vm.classesByName(className);
            int armed = 0;
            String errDetail = null;
            if (!types.isEmpty()) {
                for (ReferenceType type : types) {
                    try {
                        for (Location loc : lineLocations(type, line)) {
                            BreakpointRequest req = vm.eventRequestManager().createBreakpointRequest(loc);
                            req.setSuspendPolicy("suspend".equals(mode) ? EventRequest.SUSPEND_EVENT_THREAD : EventRequest.SUSPEND_EVENT_THREAD);
                            req.enable();
                            spec.requests.add(req);
                            SPECS_BY_REQUEST.put(req, spec);
                            armed++;
                        }
                    } catch (AbsentInformationException aie) {
                        errDetail = "Class compiled without line number debug info (-g)";
                    }
                }
                if (armed == 0) {
                    if (errDetail == null) {
                        errDetail = "No executable location at " + className + ":" + line;
                    }
                    emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"" + esc(errDetail) + "\"}");
                    return;
                }
                spec.armedCount = armed;
                spec.pending = false;
            } else {
                // Pending breakpoint: arm on ClassPrepareEvent with SUSPEND_EVENT_THREAD (never SUSPEND_ALL)
                ClassPrepareRequest prep = vm.eventRequestManager().createClassPrepareRequest();
                prep.addClassFilter(className);
                prep.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
                prep.enable();
                spec.prepareRequest = prep;
                spec.pending = true;
                SPECS_BY_REQUEST.put(prep, spec);
            }
            SPECS_BY_ID.put(bpId, spec);
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"breakpoint\",\"bp_id\":\"" + esc(bpId)
                + "\",\"class\":\"" + esc(className) + "\",\"line\":" + line
                + ",\"mode\":\"" + esc(mode) + "\",\"armed\":" + spec.armedCount
                + ",\"pending\":" + spec.pending + "}");
        }
    }

    private static void doCatch(String id, Map<String, String> p) {
        String excClass = p.getOrDefault("class", "");
        String filterStr = p.getOrDefault("filter", "");
        boolean caught = !"false".equalsIgnoreCase(p.getOrDefault("caught", "true"));
        boolean uncaught = !"false".equalsIgnoreCase(p.getOrDefault("uncaught", "true"));
        int hits = parseInt(p.get("hits"), 1, 1, 50);
        int expiresSec = parseInt(p.get("expires"), 600, 10, 3600);

        List<String> filters = new ArrayList<>();
        for (String s : filterStr.split(",")) {
            String t = s.trim();
            if (!t.isEmpty()) {
                filters.add(t);
            }
        }
        if (excClass.isEmpty() || filters.isEmpty()) {
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"exception_class and package_filter are required\"}");
            return;
        }

        String bpId = "bp-" + BP_SEQ.incrementAndGet();
        long expiresAt = System.currentTimeMillis() + (expiresSec * 1000L);
        TrackedSpec spec = new TrackedSpec(
            bpId, "catch", excClass, 0, "snapshot", "", hits, expiresAt, 10, 1,
            filters, caught, uncaught
        );

        synchronized (LOCK) {
            List<ReferenceType> types = vm.classesByName(excClass);
            if (!types.isEmpty()) {
                for (ReferenceType type : types) {
                    ExceptionRequest req = vm.eventRequestManager().createExceptionRequest(type, caught, uncaught);
                    req.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
                    for (String f : filters) {
                        req.addClassFilter(f.endsWith("*") ? f : (f + ".*"));
                    }
                    req.enable();
                    spec.requests.add(req);
                    SPECS_BY_REQUEST.put(req, spec);
                    spec.armedCount++;
                }
                spec.pending = false;
            } else {
                // Never pass null to createExceptionRequest (prototype bug); wait for class load
                ClassPrepareRequest prep = vm.eventRequestManager().createClassPrepareRequest();
                prep.addClassFilter(excClass);
                prep.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
                prep.enable();
                spec.prepareRequest = prep;
                spec.pending = true;
                SPECS_BY_REQUEST.put(prep, spec);
            }
            SPECS_BY_ID.put(bpId, spec);
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"catch\",\"bp_id\":\"" + esc(bpId)
                + "\",\"class\":\"" + esc(excClass) + "\",\"armed\":" + spec.armedCount
                + ",\"pending\":" + spec.pending + "}");
        }
    }

    private static void doClear(String id, String bpId) {
        synchronized (LOCK) {
            if ("all".equals(bpId) || bpId.isEmpty()) {
                int count = SPECS_BY_ID.size();
                for (TrackedSpec spec : new ArrayList<>(SPECS_BY_ID.values())) {
                    deleteSpecLocked(spec);
                }
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"cleared\",\"count\":" + count + "}");
                return;
            }
            TrackedSpec spec = SPECS_BY_ID.get(bpId);
            if (spec == null) {
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Unknown breakpoint_id: " + esc(bpId) + "\"}");
                return;
            }
            deleteSpecLocked(spec);
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"cleared\",\"bp_id\":\"" + esc(bpId) + "\",\"count\":1}");
        }
    }

    private static void doList(String id) {
        long now = System.currentTimeMillis();
        StringBuilder arr = new StringBuilder("[");
        synchronized (LOCK) {
            boolean first = true;
            for (TrackedSpec spec : SPECS_BY_ID.values()) {
                if (!first) arr.append(',');
                first = false;
                long remSec = Math.max(0L, (spec.expiresAtMs - now) / 1000L);
                arr.append("{")
                    .append("\"bp_id\":\"").append(esc(spec.id)).append("\"")
                    .append(",\"kind\":\"").append(esc(spec.kind)).append("\"")
                    .append(",\"class\":\"").append(esc(spec.className)).append("\"")
                    .append(",\"line\":").append(spec.line)
                    .append(",\"mode\":\"").append(esc(spec.mode)).append("\"")
                    .append(",\"condition\":\"").append(esc(spec.condition)).append("\"")
                    .append(",\"hits\":").append(spec.hits)
                    .append(",\"max_hits\":").append(spec.maxHits)
                    .append(",\"expires_in\":").append(remSec)
                    .append(",\"armed\":").append(spec.armedCount)
                    .append(",\"pending\":").append(spec.pending)
                    .append("}");
            }
        }
        arr.append("]");
        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"list\",\"breakpoints\":" + arr + "}");
    }

    private static void doClasses(String id, String pattern, int limit) {
        String needle = pattern.toLowerCase();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (ReferenceType rt : vm.allClasses()) {
            String name = rt.name();
            if (needle.isEmpty() || name.toLowerCase().contains(needle)) {
                counts.put(name, counts.getOrDefault(name, 0) + 1);
            }
        }
        StringBuilder arr = new StringBuilder("[");
        int n = 0;
        for (Map.Entry<String, Integer> e : counts.entrySet()) {
            if (n >= limit) break;
            if (n > 0) arr.append(',');
            arr.append("{\"name\":\"").append(esc(e.getKey())).append("\",\"loaders\":").append(e.getValue()).append("}");
            n++;
        }
        arr.append("]");
        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"classes\",\"total\":" + counts.size() + ",\"items\":" + arr + "}");
    }

    private static void doThreads(String id) {
        StringBuilder arr = new StringBuilder("[");
        boolean first = true;
        ThreadReference ours;
        synchronized (LOCK) {
            ours = suspendedThread;
        }
        for (ThreadReference tr : vm.allThreads()) {
            if (!first) arr.append(',');
            first = false;
            String groupName = "";
            try {
                ThreadGroupReference tg = tr.threadGroup();
                groupName = tg != null ? tg.name() : "";
            } catch (Exception ignored) {
            }
            boolean isOurs = (ours != null && ours.equals(tr));
            arr.append("{")
                .append("\"name\":\"").append(esc(tr.name())).append("\"")
                .append(",\"status\":\"").append(esc(threadStatusName(tr.status()))).append("\"")
                .append(",\"suspended\":").append(tr.isSuspended())
                .append(",\"suspended_by_us\":").append(isOurs)
                .append(",\"group\":\"").append(esc(groupName)).append("\"")
                .append("}");
        }
        arr.append("]");
        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"threads\",\"items\":" + arr + "}");
    }

    private static void doStep(String id, String kind) throws Exception {
        int depth;
        if ("into".equals(kind)) depth = StepRequest.STEP_INTO;
        else if ("out".equals(kind)) depth = StepRequest.STEP_OUT;
        else depth = StepRequest.STEP_OVER;

        ThreadReference thr;
        CountDownLatch latch;
        StepRequest req;
        synchronized (LOCK) {
            if (suspendedThread == null || !suspendedThread.isSuspended()) {
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"No thread is currently suspended by us\"}");
                return;
            }
            thr = suspendedThread;
            EventRequestManager erm = vm.eventRequestManager();
            for (StepRequest existing : new ArrayList<>(erm.stepRequests())) {
                erm.deleteEventRequest(existing);
            }
            req = erm.createStepRequest(thr, StepRequest.STEP_LINE, depth);
            req.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
            req.addCountFilter(1);
            req.enable();
            pendingStepEvent = null;
            latch = new CountDownLatch(1);
            stepLatch = latch;
            thr.resume();
        }

        boolean ok = latch.await(15, TimeUnit.SECONDS);
        StepEvent ev;
        synchronized (LOCK) {
            try {
                vm.eventRequestManager().deleteEventRequest(req);
            } catch (Exception ignored) {
            }
            stepLatch = null;
            ev = pendingStepEvent;
            pendingStepEvent = null;
        }
        if (!ok || ev == null) {
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Timed out waiting for step completion\"}");
            return;
        }
        synchronized (LOCK) {
            suspendedThread = ev.thread();
            armWatchdogLocked(suspendedThread);
        }
        String snap = buildSnapshotJson(id, "step", null, ev.thread(), ev.location(), 10, 1, null);
        emit(snap);
    }

    private static void doInspect(String id, String path, int frameIdx) {
        synchronized (LOCK) {
            if (suspendedThread == null || !suspendedThread.isSuspended()) {
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"No thread is currently suspended by us\"}");
                return;
            }
            try {
                if (frameIdx >= suspendedThread.frameCount()) {
                    emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Frame index out of range\"}");
                    return;
                }
                StackFrame frame = suspendedThread.frame(frameIdx);
                String[] parts = path.split("\\.");
                if (parts.length == 0 || parts[0].isEmpty()) {
                    emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Inspect path must not be empty\"}");
                    return;
                }
                Value curVal = null;
                int startIdx = 1;
                if ("this".equals(parts[0])) {
                    curVal = frame.thisObject();
                    if (curVal == null) {
                        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"No 'this' object in static frame\"}");
                        return;
                    }
                } else {
                    LocalVariable lv = frame.visibleVariableByName(parts[0]);
                    if (lv == null) {
                        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Local variable not visible: " + esc(parts[0]) + "\"}");
                        return;
                    }
                    curVal = frame.getValue(lv);
                }

                String leafName = parts[parts.length - 1];
                for (int i = startIdx; i < parts.length; i++) {
                    if (!(curVal instanceof ObjectReference)) {
                        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Cannot traverse field '" + esc(parts[i]) + "' on non-object\"}");
                        return;
                    }
                    ObjectReference obj = (ObjectReference) curVal;
                    Field f = obj.referenceType().fieldByName(parts[i]);
                    if (f == null) {
                        emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"No field '" + esc(parts[i]) + "' on " + obj.referenceType().name() + "\"}");
                        return;
                    }
                    curVal = obj.getValue(f);
                }

                String rendered = isSecretName(leafName) ? "\"***\"" : renderValueJson(curVal, 2);
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"inspect\",\"path\":\"" + esc(path) + "\",\"value\":" + rendered + "}");
            } catch (AbsentInformationException aie) {
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"Class compiled without -g; local variable debug info unavailable\"}");
            } catch (Exception ex) {
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"error\",\"detail\":\"" + esc(ex.toString()) + "\"}");
            }
        }
    }

    private static void doResume(String id) {
        synchronized (LOCK) {
            cancelWatchdogLocked();
            if (suspendedThread == null) {
                emit("{\"id\":\"" + esc(id) + "\",\"event\":\"resume\",\"output\":\"no thread suspended\"}");
                return;
            }
            String tname = suspendedThread.name();
            try {
                while (suspendedThread.suspendCount() > 0) {
                    suspendedThread.resume();
                }
            } catch (Exception ignored) {
            }
            suspendedThread = null;
            emit("{\"id\":\"" + esc(id) + "\",\"event\":\"resume\",\"thread\":\"" + esc(tname) + "\"}");
        }
    }

    private static void runEventPump() {
        while (running && vm != null) {
            EventSet set = null;
            try {
                set = vm.eventQueue().remove(250);
            } catch (InterruptedException ie) {
                break;
            } catch (Exception ex) {
                if (running) {
                    emit("{\"id\":\"async\",\"event\":\"vm_gone\",\"detail\":\"" + esc(ex.toString()) + "\"}");
                }
                break;
            }
            if (set == null) {
                continue;
            }

            boolean keepSuspended = false;
            boolean vmGone = false;

            for (Event ev : set) {
                if (ev instanceof VMDeathEvent || ev instanceof VMDisconnectEvent) {
                    emit("{\"id\":\"async\",\"event\":\"vm_gone\"}");
                    vmGone = true;
                    continue;
                }
                if (ev instanceof ClassPrepareEvent) {
                    handleClassPrepare((ClassPrepareEvent) ev);
                    continue;
                }
                if (ev instanceof StepEvent) {
                    StepEvent se = (StepEvent) ev;
                    synchronized (LOCK) {
                        if (stepLatch != null) {
                            pendingStepEvent = se;
                            keepSuspended = true;
                            stepLatch.countDown();
                        }
                    }
                    continue;
                }
                if (ev instanceof BreakpointEvent) {
                    boolean hold = handleBreakpoint((BreakpointEvent) ev);
                    if (hold) keepSuspended = true;
                    continue;
                }
                if (ev instanceof ExceptionEvent) {
                    handleException((ExceptionEvent) ev);
                    continue;
                }
            }

            if (vmGone) {
                running = false;
                break;
            }
            if (!keepSuspended) {
                try {
                    set.resume();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static void handleClassPrepare(ClassPrepareEvent ev) {
        ReferenceType rt = ev.referenceType();
        synchronized (LOCK) {
            TrackedSpec spec = SPECS_BY_REQUEST.get(ev.request());
            if (spec == null || !spec.pending) {
                return;
            }
            if ("break".equals(spec.kind)) {
                int armed = 0;
                try {
                    for (Location loc : lineLocations(rt, spec.line)) {
                        BreakpointRequest req = vm.eventRequestManager().createBreakpointRequest(loc);
                        req.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
                        req.enable();
                        spec.requests.add(req);
                        SPECS_BY_REQUEST.put(req, spec);
                        armed++;
                    }
                } catch (AbsentInformationException aie) {
                    emit("{\"id\":\"async\",\"event\":\"error\",\"bp_id\":\"" + esc(spec.id) + "\",\"detail\":\"Class compiled without -g\"}");
                }
                if (armed > 0) {
                    spec.armedCount += armed;
                    spec.pending = false;
                    if (spec.prepareRequest != null) {
                        SPECS_BY_REQUEST.remove(spec.prepareRequest);
                        try {
                            spec.prepareRequest.disable();
                            vm.eventRequestManager().deleteEventRequest(spec.prepareRequest);
                        } catch (Exception ignored) {
                        }
                        spec.prepareRequest = null;
                    }
                    emit("{\"id\":\"async\",\"event\":\"breakpoint_armed\",\"bp_id\":\"" + esc(spec.id)
                        + "\",\"class\":\"" + esc(rt.name()) + "\",\"armed\":" + spec.armedCount + "}");
                }
            } else if ("catch".equals(spec.kind)) {
                ExceptionRequest req = vm.eventRequestManager().createExceptionRequest(rt, spec.caught, spec.uncaught);
                req.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
                for (String f : spec.packageFilters) {
                    req.addClassFilter(f.endsWith("*") ? f : (f + ".*"));
                }
                req.enable();
                spec.requests.add(req);
                SPECS_BY_REQUEST.put(req, spec);
                spec.armedCount++;
                spec.pending = false;
                emit("{\"id\":\"async\",\"event\":\"catch_armed\",\"bp_id\":\"" + esc(spec.id)
                    + "\",\"class\":\"" + esc(rt.name()) + "\",\"armed\":" + spec.armedCount + "}");
            }
        }
    }

    private static boolean handleBreakpoint(BreakpointEvent ev) {
        synchronized (LOCK) {
            TrackedSpec spec = SPECS_BY_REQUEST.get(ev.request());
            if (spec == null) {
                return false;
            }
            if (!spec.condition.isEmpty() && !evalCondition(ev.thread(), spec.condition)) {
                return false;
            }
            String snap = buildSnapshotJson("async", "hit", spec.id, ev.thread(), ev.location(), spec.stackDepth, spec.objDepth, null);
            emit(snap);
            spec.hits++;
            boolean hold = "suspend".equals(spec.mode);
            // Only one thread may be held at a time. If a different thread is already held,
            // this hit is captured as a snapshot and resumed at once; otherwise the earlier
            // thread would lose its watchdog and stay suspended until detach.
            boolean otherHeld = false;
            if (suspendedThread != null && !suspendedThread.equals(ev.thread())) {
                try {
                    otherHeld = suspendedThread.isSuspended();
                } catch (Exception ex) {
                    otherHeld = false;
                }
                if (!otherHeld) {
                    // The previously held thread is running again (e.g. a step timed out); forget it.
                    cancelWatchdogLocked();
                    suspendedThread = null;
                }
            }
            if (hold && otherHeld) {
                hold = false;
                String heldName;
                try {
                    heldName = suspendedThread.name();
                } catch (Exception ex) {
                    heldName = "?";
                }
                String thisName;
                try {
                    thisName = ev.thread().name();
                } catch (Exception ex) {
                    thisName = "?";
                }
                emit("{\"id\":\"async\",\"event\":\"suspend_skipped\",\"bp_id\":\"" + esc(spec.id)
                    + "\",\"thread\":\"" + esc(thisName) + "\",\"held_thread\":\"" + esc(heldName) + "\"}");
            }
            if (hold) {
                suspendedThread = ev.thread();
                armWatchdogLocked(suspendedThread);
            }
            if (spec.hits >= spec.maxHits) {
                deleteSpecLocked(spec);
            }
            return hold;
        }
    }

    private static void handleException(ExceptionEvent ev) {
        synchronized (LOCK) {
            TrackedSpec spec = SPECS_BY_REQUEST.get(ev.request());
            if (spec == null) {
                return;
            }
            String snap = buildSnapshotJson("async", "hit", spec.id, ev.thread(), ev.location(), spec.stackDepth, spec.objDepth, ev);
            emit(snap);
            spec.hits++;
            if (spec.hits >= spec.maxHits) {
                deleteSpecLocked(spec);
            }
        }
    }

    private static void runExpiryLoop() {
        while (running) {
            try {
                Thread.sleep(1000);
            } catch (InterruptedException ie) {
                break;
            }
            long now = System.currentTimeMillis();
            synchronized (LOCK) {
                for (TrackedSpec spec : new ArrayList<>(SPECS_BY_ID.values())) {
                    if (spec.expiresAtMs <= now) {
                        deleteSpecLocked(spec);
                        emit("{\"id\":\"async\",\"event\":\"expired\",\"bp_id\":\"" + esc(spec.id) + "\"}");
                    }
                }
            }
        }
    }

    private static void armWatchdogLocked(ThreadReference thr) {
        cancelWatchdogLocked();
        watchdogTask = new TimerTask() {
            @Override
            public void run() {
                synchronized (LOCK) {
                    if (suspendedThread != null && suspendedThread.equals(thr)) {
                        String tname = thr.name();
                        try {
                            while (thr.suspendCount() > 0) {
                                thr.resume();
                            }
                        } catch (Exception ignored) {
                        }
                        suspendedThread = null;
                        emit("{\"id\":\"async\",\"event\":\"watchdog_resume\",\"thread\":\"" + esc(tname)
                            + "\",\"timeout_seconds\":" + suspendTimeoutSeconds + "}");
                    }
                }
            }
        };
        watchdogTimer.schedule(watchdogTask, suspendTimeoutSeconds * 1000L);
    }

    private static void cancelWatchdogLocked() {
        if (watchdogTask != null) {
            watchdogTask.cancel();
            watchdogTask = null;
        }
    }

    private static void deleteSpecLocked(TrackedSpec spec) {
        SPECS_BY_ID.remove(spec.id);
        EventRequestManager erm = vm.eventRequestManager();
        for (EventRequest req : spec.requests) {
            SPECS_BY_REQUEST.remove(req);
            try {
                req.disable();
                erm.deleteEventRequest(req);
            } catch (Exception ignored) {
            }
        }
        spec.requests.clear();
        if (spec.prepareRequest != null) {
            SPECS_BY_REQUEST.remove(spec.prepareRequest);
            try {
                spec.prepareRequest.disable();
                erm.deleteEventRequest(spec.prepareRequest);
            } catch (Exception ignored) {
            }
            spec.prepareRequest = null;
        }
    }

    private static boolean evalCondition(ThreadReference thread, String cond) {
        Matcher m = COND_RE.matcher(cond.trim());
        if (!m.matches()) {
            return true;
        }
        String lhsName = m.group(1);
        String op = m.group(2);
        String rhsRaw = m.group(3).trim();

        try {
            StackFrame frame = thread.frame(0);
            Value val = null;
            if (lhsName.startsWith("this.")) {
                ObjectReference thisObj = frame.thisObject();
                if (thisObj == null) return false;
                Field f = thisObj.referenceType().fieldByName(lhsName.substring(5));
                if (f == null) return false;
                val = thisObj.getValue(f);
            } else {
                LocalVariable lv = frame.visibleVariableByName(lhsName);
                if (lv == null) return false;
                val = frame.getValue(lv);
            }

            boolean eq;
            if ("null".equals(rhsRaw)) {
                eq = (val == null);
            } else {
                if (val == null) {
                    eq = false;
                } else {
                    String expected = unquote(rhsRaw);
                    String actual = primitiveOrStringValue(val);
                    eq = expected.equals(actual);
                }
            }
            return "==".equals(op) ? eq : !eq;
        } catch (Exception ex) {
            return false;
        }
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private static String primitiveOrStringValue(Value v) {
        if (v instanceof StringReference) return ((StringReference) v).value();
        if (v instanceof IntegerValue) return Integer.toString(((IntegerValue) v).value());
        if (v instanceof LongValue) return Long.toString(((LongValue) v).value());
        if (v instanceof BooleanValue) return Boolean.toString(((BooleanValue) v).value());
        if (v instanceof DoubleValue) return Double.toString(((DoubleValue) v).value());
        if (v instanceof FloatValue) return Float.toString(((FloatValue) v).value());
        if (v instanceof ShortValue) return Short.toString(((ShortValue) v).value());
        if (v instanceof ByteValue) return Byte.toString(((ByteValue) v).value());
        if (v instanceof CharValue) return Character.toString(((CharValue) v).value());
        return v.toString();
    }

    private static String buildSnapshotJson(
        String id,
        String event,
        String bpId,
        ThreadReference thread,
        Location location,
        int stackDepth,
        int objDepth,
        ExceptionEvent excEvent
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"id\":\"").append(esc(id)).append("\",\"event\":\"").append(esc(event)).append("\"");
        if (bpId != null) {
            sb.append(",\"bp_id\":\"").append(esc(bpId)).append("\"");
        }
        sb.append(",\"ts_ms\":").append(System.currentTimeMillis());
        sb.append(",\"thread\":\"").append(esc(thread.name())).append("\"");

        String declType = location != null ? location.declaringType().name() : "";
        String method = location != null && location.method() != null ? location.method().name() : "";
        String srcName = "";
        int lineNum = location != null ? location.lineNumber() : -1;
        if (location != null) {
            try {
                srcName = location.sourceName();
            } catch (AbsentInformationException ignored) {
            }
        }
        sb.append(",\"location\":{")
            .append("\"class\":\"").append(esc(declType)).append("\"")
            .append(",\"method\":\"").append(esc(method)).append("\"")
            .append(",\"source\":\"").append(esc(srcName)).append("\"")
            .append(",\"line\":").append(lineNum)
            .append("}");

        StringBuilder framesJson = new StringBuilder("[");
        StringBuilder localsJson = new StringBuilder("[");
        StringBuilder thisFieldsJson = new StringBuilder("[");
        String localsNote = "";

        try {
            int fcount = Math.min(thread.frameCount(), stackDepth);
            for (int i = 0; i < fcount; i++) {
                if (i > 0) framesJson.append(',');
                Location fl = thread.frame(i).location();
                String fs = "";
                try {
                    fs = fl.sourceName();
                } catch (AbsentInformationException ignored) {
                }
                String frameStr = fl.declaringType().name() + "." + fl.method().name()
                    + "(" + (fs.isEmpty() ? "?" : fs) + ":" + fl.lineNumber() + ")";
                framesJson.append("\"").append(esc(frameStr)).append("\"");
            }

            if (thread.frameCount() > 0) {
                StackFrame frame0 = thread.frame(0);
                try {
                    boolean firstL = true;
                    for (LocalVariable lv : frame0.visibleVariables()) {
                        if (!firstL) localsJson.append(',');
                        firstL = false;
                        String valJson = isSecretName(lv.name()) ? "\"***\"" : renderValueJson(frame0.getValue(lv), objDepth);
                        localsJson.append("{\"name\":\"").append(esc(lv.name())).append("\",\"value\":").append(valJson).append("}");
                    }
                } catch (AbsentInformationException aie) {
                    localsNote = "compiled without -g; locals unavailable";
                }

                ObjectReference thisObj = frame0.thisObject();
                if (thisObj != null) {
                    thisFieldsJson.append(renderFieldsArrayJson(thisObj, objDepth));
                }
            }
        } catch (Exception ex) {
            localsNote = ex.toString();
        }
        framesJson.append("]");
        localsJson.append("]");
        thisFieldsJson.append("]");

        sb.append(",\"frames\":").append(framesJson);
        sb.append(",\"locals\":").append(localsJson);
        if (!localsNote.isEmpty()) {
            sb.append(",\"locals_note\":\"").append(esc(localsNote)).append("\"");
        }
        sb.append(",\"this_fields\":").append(thisFieldsJson);

        if (excEvent != null) {
            ObjectReference excObj = excEvent.exception();
            String excType = excObj != null ? excObj.referenceType().name() : "";
            String detailMsg = "";
            if (excObj != null) {
                try {
                    Field mf = excObj.referenceType().fieldByName("detailMessage");
                    if (mf != null) {
                        Value mv = excObj.getValue(mf);
                        if (mv instanceof StringReference) {
                            detailMsg = ((StringReference) mv).value();
                        }
                    }
                } catch (Exception ignored) {
                }
            }
            Location catchLoc = excEvent.catchLocation();
            String catchStr = catchLoc != null
                ? (catchLoc.declaringType().name() + "." + catchLoc.method().name() + ":" + catchLoc.lineNumber())
                : "(uncaught)";
            sb.append(",\"exception\":{")
                .append("\"type\":\"").append(esc(excType)).append("\"")
                .append(",\"message\":\"").append(esc(detailMsg)).append("\"")
                .append(",\"catch_location\":\"").append(esc(catchStr)).append("\"")
                .append("}");
        }

        sb.append("}");
        return sb.toString();
    }

    private static String renderFieldsArrayJson(ObjectReference obj, int depth) {
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (Field f : obj.referenceType().allFields()) {
            if (f.isStatic()) continue;
            if (count >= MAX_FIELDS_PER_OBJECT) break;
            if (count > 0) sb.append(',');
            Value fv = obj.getValue(f);
            String valJson = isSecretName(f.name()) ? "\"***\"" : renderValueJson(fv, Math.max(0, depth - 1));
            sb.append("{\"name\":\"").append(esc(f.name())).append("\",\"value\":").append(valJson).append("}");
            count++;
        }
        return sb.toString();
    }

    private static String renderValueJson(Value v, int objDepth) {
        if (v == null) return "null";
        if (v instanceof VoidValue) return "\"void\"";
        if (v instanceof BooleanValue || v instanceof IntegerValue || v instanceof LongValue
            || v instanceof ShortValue || v instanceof ByteValue) {
            return "\"" + esc(primitiveOrStringValue(v)) + "\"";
        }
        if (v instanceof FloatValue || v instanceof DoubleValue) {
            return "\"" + esc(primitiveOrStringValue(v)) + "\"";
        }
        if (v instanceof CharValue) {
            return "\"" + esc(primitiveOrStringValue(v)) + "\"";
        }
        if (v instanceof StringReference) {
            String s = ((StringReference) v).value();
            if (s.length() > 200) s = s.substring(0, 200) + "...";
            return "\"" + esc(s) + "\"";
        }
        if (v instanceof ArrayReference) {
            ArrayReference arr = (ArrayReference) v;
            int len = arr.length();
            int show = Math.min(len, 5);
            StringBuilder sb = new StringBuilder();
            sb.append("\"").append(esc(arr.referenceType().name())).append("[").append(len).append("] [");
            for (int i = 0; i < show; i++) {
                if (i > 0) sb.append(", ");
                Value elem = arr.getValue(i);
                sb.append(elem == null ? "null" : primitiveOrStringValue(elem));
            }
            if (len > 5) sb.append(", ...");
            sb.append("]\"");
            return sb.toString();
        }
        if (v instanceof ObjectReference) {
            ObjectReference obj = (ObjectReference) v;
            ReferenceType rt = obj.referenceType();
            String typeName = rt.name();

            // Boxed primitives
            if (typeName.startsWith("java.lang.") && (
                typeName.equals("java.lang.Integer") || typeName.equals("java.lang.Long")
                || typeName.equals("java.lang.Boolean") || typeName.equals("java.lang.Double")
                || typeName.equals("java.lang.Float") || typeName.equals("java.lang.Short")
                || typeName.equals("java.lang.Byte") || typeName.equals("java.lang.Character")
            )) {
                Field vf = rt.fieldByName("value");
                if (vf != null) {
                    return "\"" + esc(primitiveOrStringValue(obj.getValue(vf))) + "\"";
                }
            }

            // Enums
            if (rt instanceof ClassType && isSubtype(rt, "java.lang.Enum")) {
                Field nf = rt.fieldByName("name");
                if (nf != null) {
                    Value nv = obj.getValue(nf);
                    if (nv instanceof StringReference) {
                        return "\"" + esc(typeName + "." + ((StringReference) nv).value()) + "\"";
                    }
                }
            }

            // Collections / Maps: show type + size field if present, without calling methods
            if (isSubtype(rt, "java.util.Collection") || isSubtype(rt, "java.util.Map")) {
                Field sf = rt.fieldByName("size");
                if (sf != null) {
                    Value sv = obj.getValue(sf);
                    return "\"" + esc(typeName + "(size=" + primitiveOrStringValue(sv) + ")") + "\"";
                }
                return "\"" + esc(typeName + "#" + obj.uniqueID()) + "\"";
            }

            if (objDepth <= 0) {
                return "\"" + esc(typeName + "#" + obj.uniqueID()) + "\"";
            }
            return "{\"type\":\"" + esc(typeName) + "\",\"id\":" + obj.uniqueID()
                + ",\"fields\":[" + renderFieldsArrayJson(obj, objDepth) + "]}";
        }
        return "\"" + esc(v.toString()) + "\"";
    }

    private static boolean isSubtype(ReferenceType rt, String targetInterfaceOrClass) {
        if (rt == null) return false;
        if (targetInterfaceOrClass.equals(rt.name())) return true;
        if (rt instanceof ClassType) {
            ClassType ct = (ClassType) rt;
            for (InterfaceType it : ct.allInterfaces()) {
                if (targetInterfaceOrClass.equals(it.name())) return true;
            }
            return isSubtype(ct.superclass(), targetInterfaceOrClass);
        }
        return false;
    }

    private static boolean isSecretName(String name) {
        return name != null && SECRET_NAME_RE.matcher(name).find();
    }

    private static List<Location> lineLocations(ReferenceType type, int line) throws AbsentInformationException {
        List<Location> found = new ArrayList<>();
        for (com.sun.jdi.Method m : type.methods()) {
            found.addAll(m.locationsOfLine(line));
        }
        return found;
    }

    private static VirtualMachine attach(String host, String port) throws Exception {
        AttachingConnector connector = null;
        for (AttachingConnector candidate : Bootstrap.virtualMachineManager().attachingConnectors()) {
            if ("com.sun.jdi.SocketAttach".equals(candidate.name())) {
                connector = candidate;
                break;
            }
        }
        if (connector == null) {
            throw new IllegalStateException("SocketAttach connector is missing from this JDK");
        }
        Map<String, Connector.Argument> arguments = connector.defaultArguments();
        arguments.get("hostname").setValue(host);
        arguments.get("port").setValue(port);
        if (arguments.containsKey("timeout")) {
            arguments.get("timeout").setValue("10000");
        }
        return connector.attach(arguments);
    }

    private static void shutdown() {
        running = false;
        watchdogTimer.cancel();
        if (vm != null) {
            try {
                EventRequestManager erm = vm.eventRequestManager();
                erm.deleteAllBreakpoints();
                for (ExceptionRequest er : new ArrayList<>(erm.exceptionRequests())) {
                    erm.deleteEventRequest(er);
                }
                for (ClassPrepareRequest cr : new ArrayList<>(erm.classPrepareRequests())) {
                    erm.deleteEventRequest(cr);
                }
                for (StepRequest sr : new ArrayList<>(erm.stepRequests())) {
                    erm.deleteEventRequest(sr);
                }
            } catch (Exception ignored) {
            }
            try {
                vm.resume();
            } catch (Exception ignored) {
            }
            try {
                vm.dispose();
            } catch (Exception ignored) {
            }
            vm = null;
        }
    }

    private static String threadStatusName(int status) {
        switch (status) {
            case ThreadReference.THREAD_STATUS_RUNNING: return "RUNNING";
            case ThreadReference.THREAD_STATUS_SLEEPING: return "SLEEPING";
            case ThreadReference.THREAD_STATUS_MONITOR: return "MONITOR";
            case ThreadReference.THREAD_STATUS_WAIT: return "WAIT";
            case ThreadReference.THREAD_STATUS_ZOMBIE: return "ZOMBIE";
            case ThreadReference.THREAD_STATUS_NOT_STARTED: return "NOT_STARTED";
            default: return "UNKNOWN";
        }
    }

    private static String arg(String[] args, String name, String fallback) {
        for (int i = 0; i < args.length - 1; i++) {
            if (name.equals(args[i])) return args[i + 1];
        }
        return fallback;
    }

    private static int parseInt(String raw, int fallback, int min, int max) {
        if (raw == null || raw.isEmpty()) return fallback;
        try {
            int val = Integer.parseInt(raw.trim());
            return Math.max(min, Math.min(val, max));
        } catch (NumberFormatException nfe) {
            return fallback;
        }
    }

    private static String esc(String value) {
        if (value == null) return "";
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"': sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static synchronized void emit(String json) {
        System.out.println(json);
        System.out.flush();
    }
}
