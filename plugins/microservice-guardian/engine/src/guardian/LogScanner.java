package guardian;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Groups error records from local log files and builds per-trace timelines. Read-only, no network. */
final class LogScanner {
    static final int MAX_FILES = 500, MAX_GROUPS = 500, MAX_OUTPUT_GROUPS = 30, MAX_TRACES = 20_000,
            MAX_TRACE_ENTRIES = 40, MAX_TIMELINES = 15, MAX_LINES = 2_000_000, MAX_BODY = 400;
    static final long MAX_BYTES = 200L * 1024 * 1024;

    static final Pattern TS_START = Pattern.compile("\\[?(?:\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}|\\d{2}[./-]\\d{2}[./-]\\d{4}[ T]\\d{2}:\\d{2}"
            + "|\\d{2}-[A-Z][a-z]{2}-\\d{4} \\d{2}:\\d{2}|[A-Z][a-z]{2} [ \\d]\\d \\d{2}:\\d{2}:\\d{2}|\\d{2}:\\d{2}:\\d{2}|\\d{4}-\\d{2}-\\d{2}\\b)");
    static final Pattern LEVEL_START = Pattern.compile("\\[?(FATAL|ERROR|WARN|WARNING|SEVERE|INFO|DEBUG|TRACE)\\b");
    static final Pattern LEVEL = Pattern.compile("\\b(FATAL|ERROR|WARN|WARNING|SEVERE|INFO|DEBUG|TRACE|FINE)\\b");
    static final Pattern COMPOSE = Pattern.compile("([A-Za-z0-9][\\w.-]*?)(?:[-_]\\d+)?\\s+\\|\\s?");
    static final Pattern ISO = Pattern.compile("(\\d{4})-(\\d{2})-(\\d{2})[T ](\\d{2}):(\\d{2}):(\\d{2})(?:[.,](\\d{1,9}))?\\s*(Z|[+-]\\d{2}:?\\d{2})?");
    static final Pattern DMY = Pattern.compile("(\\d{2})[./-](\\d{2})[./-](\\d{4})[ T](\\d{2}):(\\d{2}):(\\d{2})(?:[.,](\\d{1,9}))?");
    static final Pattern EX = Pattern.compile("\\b((?:[a-z_$][\\w$]*\\.)+[A-Z][\\w$]*(?:Exception|Error|Throwable))\\b|\\b([A-Z][\\w$]*(?:Exception|Error))\\b");
    static final Pattern TRACEPARENT = Pattern.compile("(?i)traceparent\\s*[\"']?\\s*[:=]\\s*[\"']?[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}");
    static final Pattern TRACE_KV = Pattern.compile("(?i)\\b(?:trace[_.-]?id|x-b3-traceid|correlation[_-]?id|request[_-]?id)\\s*[\"']?\\s*[:=]\\s*[\"']?([a-z0-9][a-z0-9_-]{3,127})");
    static final Pattern TRACE_BOOT = Pattern.compile("\\[\\s*([0-9a-fA-F]{32}|[0-9a-fA-F]{16})[-,]([0-9a-fA-F]{16})\\s*\\]");
    static final Pattern TRACE_SLEUTH = Pattern.compile("\\[([A-Za-z][\\w.-]*),([0-9a-fA-F]{16,32}),([0-9a-fA-F]{16})(?:,\\w*)?\\]");
    static final Pattern NOISE = Pattern.compile("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\\b[0-9a-f]{12,}\\b|\\d+");
    static final Set<String> GENERIC_DIRS = Set.of("logs", "log", "var", "tmp", "output", "target", "build", ".");
    static final List<String> LIB_PREFIXES = List.of("java.", "javax.", "jdk.", "sun.", "com.sun.", "jakarta.", "kotlin.", "kotlinx.", "scala.",
            "org.springframework.", "org.apache.", "org.hibernate.", "org.eclipse.", "org.junit.", "io.netty.", "reactor.", "feign.",
            "io.github.resilience4j.", "com.fasterxml.", "com.zaxxer.", "org.postgresql.", "com.mysql.", "org.h2.", "io.micrometer.",
            "io.opentelemetry.", "net.bytebuddy.", "org.aspectj.", "okhttp3.", "com.netflix.", "org.slf4j.", "ch.qos.", "io.undertow.",
            "org.mockito.", "org.glassfish.", "oracle.", "com.microsoft.sqlserver.", "org.mariadb.", "io.lettuce.", "redis.clients.", "org.apache.kafka.");

    static final class Rec {
        String file, service, header;
        long line;
        boolean hasFrames;
        final List<String> body = new ArrayList<>();
        final List<Long> bodyLines = new ArrayList<>();
        Map<String, Object> json;
    }

    static final class Event {
        String file, loc, service, level, trace, ts, head, outer, root, rootMsg = "", appFrame, rawWhat;
        String span, idKind, thread;                          // idKind: trace, correlation or request
        final List<String> chain = new ArrayList<>();         // exception types, outermost first
        final List<String> chainLines = new ArrayList<>();    // the line of each chain element (message included)
        String firstFrame;
        Long ms;
        boolean isEvent, zoneless;
        List<String> stack;
        final List<String> detail = new ArrayList<>();
    }

    static final class Group {
        Event sample, first, last;
        int count;
        final Set<String> traces = new LinkedHashSet<>(), files = new LinkedHashSet<>();
    }

    static final class Brief {
        Long ms;
        long order;
        String ts, service, level, loc, what;
        boolean event;
    }

    static final class TraceInfo {
        final List<Brief> entries = new ArrayList<>();
        final Set<String> services = new LinkedHashSet<>();
        boolean hasEvent;
        int total;
    }

    private final Path root;
    private final String filter;
    private final Charset fallback;
    private final Map<String, Group> groups = new LinkedHashMap<>();
    private final Map<String, TraceInfo> traces = new LinkedHashMap<>();
    private final Map<String, String> charsets = new LinkedHashMap<>();
    private final List<String> unreadable = new ArrayList<>(), tooLarge = new ArrayList<>();
    private int scanned, records, events, omitted, noTs, zoneless, eventsNoTrace;
    private long order;
    private boolean capped, tracesCapped;
    /** Receives every analysed record (events and context lines), for root-cause analysis. */
    java.util.function.Consumer<Event> sink;

    /** Reads the logs under root and hands every analysed record to the sink, in file order. Returns scan facts. */
    static Map<String, Object> collect(Path root, Charset fallback, java.util.function.Consumer<Event> sink) throws IOException {
        LogScanner s = new LogScanner(root, null, fallback);
        s.sink = sink;
        TextFiles.Scan scan = TextFiles.scan(root, LogScanner::isLogName, false, MAX_FILES);
        for (Path p : scan.files()) s.file(p);
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("files", s.scanned);
        facts.put("records", s.records);
        facts.put("withoutTimestamp", s.noTs);
        facts.put("zonelessTimestamps", s.zoneless);
        facts.put("capped", scan.capped() || s.capped);
        facts.put("unreadable", s.unreadable);
        facts.put("tooLarge", s.tooLarge);
        facts.put("charsets", s.charsets);
        return facts;
    }

    private LogScanner(Path root, String filter, Charset fallback) {
        this.root = root;
        this.filter = filter;
        this.fallback = fallback;
    }

    static int run(Path root, String filter, Charset fallback, boolean json, PrintStream out) throws IOException {
        LogScanner s = new LogScanner(root, filter, fallback);
        TextFiles.Scan scan = TextFiles.scan(root, LogScanner::isLogName, false, MAX_FILES);
        s.capped = scan.capped();
        for (Path p : scan.files()) s.file(p);
        if (json) out.println(Json.write(s.toJson()));
        else s.print(out);
        return 0;
    }

    static boolean isLogName(String n) {
        return n.endsWith(".log") || n.matches(".*\\.log\\.\\d+") || n.endsWith(".jsonl") || n.endsWith(".ndjson")
                || n.endsWith(".log.json") || n.equals("catalina.out") || n.equals("nohup.out");
    }

    // ---------------------------------------------------------------- reading

    private void file(Path p) {
        String rel = TextFiles.rel(root, p);
        try {
            if (Files.size(p) > MAX_BYTES) { tooLarge.add(rel); return; }
            Charset cs = TextFiles.detect(p, fallback);
            if (!cs.equals(StandardCharsets.UTF_8)) charsets.put(rel, cs.name());
            String defService = serviceFromPath(rel);
            scanned++;
            boolean structured = false, prefixMode = false;
            Rec cur = null;
            long n = 0;
            try (BufferedReader r = TextFiles.open(p, cs)) {
                String line;
                while ((line = r.readLine()) != null) {
                    if (++n > MAX_LINES) { capped = true; break; }
                    if (n == 1) line = TextFiles.stripBom(line);
                    String service = defService;
                    Matcher cm = COMPOSE.matcher(line);
                    if (cm.lookingAt()) { service = cm.group(1); line = line.substring(cm.end()); }
                    String st = line.strip();
                    if (st.isEmpty()) continue;
                    if (st.charAt(0) == '{' && st.endsWith("}")) {
                        Map<String, Object> js = tryJson(st);
                        if (js != null) {
                            finish(cur);
                            cur = null;
                            structured = true;
                            Rec j = new Rec();
                            j.file = rel; j.line = n; j.header = st; j.json = js; j.service = service;
                            finish(j);
                            continue;
                        }
                    }
                    boolean cont = isContinuation(st);
                    boolean start = !cont && (TS_START.matcher(st).lookingAt() || LEVEL_START.matcher(st).lookingAt());
                    if (start) prefixMode = true;
                    else if (!cont && (!structured || !prefixMode)) {
                        // formats without a leading timestamp or level, e.g. "[main] payment ERROR ..."
                        Matcher lv = LEVEL.matcher(st);
                        start = lv.find() && lv.start() < 80 && !"INFO".equals(lv.group(1)) && !"DEBUG".equals(lv.group(1)) && !"TRACE".equals(lv.group(1));
                    }
                    if (start) structured = true;
                    else if (!cont && !structured && (cur == null || cur.hasFrames) && EX.matcher(st).lookingAt()) start = true;
                    if (start) {
                        finish(cur);
                        cur = new Rec();
                        cur.file = rel; cur.line = n; cur.header = line; cur.service = service;
                    } else if (cur != null) {
                        if (!cont && !structured && cur.hasFrames) { finish(cur); cur = null; continue; }
                        if (cont && st.startsWith("at ")) cur.hasFrames = true;
                        if (cur.body.size() < MAX_BODY) { cur.body.add(line); cur.bodyLines.add(n); }
                    }
                }
            }
            finish(cur);
        } catch (IOException e) {
            unreadable.add(rel);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> tryJson(String s) {
        try {
            Object o = Json.parse(s);
            return o instanceof Map ? (Map<String, Object>) o : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    static boolean isContinuation(String st) {
        return st.startsWith("at ") || st.startsWith("Caused by:") || st.startsWith("Suppressed:") || st.startsWith("Wrapped by:")
                || st.startsWith("... ") || st.startsWith("|");
    }

    static String serviceFromPath(String rel) {
        String[] parts = rel.split("/");
        if (parts.length >= 2) {
            String parent = parts[parts.length - 2];
            if (!GENERIC_DIRS.contains(parent.toLowerCase(Locale.ROOT))) return parent;
        }
        String f = parts[parts.length - 1];
        int d = f.indexOf('.');
        return d > 0 ? f.substring(0, d) : f;
    }

    // ---------------------------------------------------------------- analysis

    private void finish(Rec r) {
        if (r == null) return;
        records++;
        Event e = analyze(r);
        if (e.ts == null) noTs++;
        else if (e.zoneless) zoneless++;
        if (e.trace != null && (filter == null || filter.equals(e.trace))) index(e);
        if (sink != null) { sink.accept(e); return; }
        if (!e.isEvent) return;
        if (filter != null && !filter.equals(e.trace)) return;
        events++;
        if (e.trace == null) eventsNoTrace++;
        decorate(e, r);
        String key = e.service + "|" + e.level + "|" + e.outer + "|" + e.root + "|" + normalize(e.root != null ? e.rootMsg : what(e));
        Group g = groups.get(key);
        if (g == null) {
            if (groups.size() >= MAX_GROUPS) { omitted++; return; }
            g = new Group();
            g.sample = e; g.first = e; g.last = e;
            groups.put(key, g);
        }
        g.count++;
        if (e.ms != null) {
            if (g.first.ms == null || e.ms < g.first.ms) g.first = e;
            if (g.last.ms == null || e.ms > g.last.ms) g.last = e;
        }
        if (e.trace != null && g.traces.size() < 5) g.traces.add(e.trace);
        if (g.files.size() < 10) g.files.add(e.file);
    }

    private Event analyze(Rec r) {
        Event e = new Event();
        e.file = r.file;
        e.loc = r.file + ":" + r.line;
        e.service = r.service;
        String message;
        List<String> stack;
        if (r.json != null) {
            Map<String, Object> f = Json.flatten(r.json);
            e.level = normLevel(Json.str(f, "level", "log.level", "severity", "levelname", "loglevel", "@l", "lvl"));
            Object tv = Json.get(f, "@timestamp", "timestamp", "time", "ts", "@t", "date", "datetime");
            if (tv instanceof Number) {
                long v = ((Number) tv).longValue();
                e.ms = v < 100_000_000_000L ? v * 1000 : v;
                e.ts = Instant.ofEpochMilli(e.ms).toString();
            } else if (tv != null) {
                e.ts = String.valueOf(tv);
                parseTime(e, e.ts);
            }
            e.trace = Json.str(f, "traceid", "trace_id", "trace.id", "mdc.traceid", "mdc.trace_id", "context.traceid", "x-b3-traceid", "dd.trace_id");
            e.idKind = e.trace == null ? null : "trace";
            if (e.trace == null) { e.trace = Json.str(f, "correlationid", "correlation_id", "mdc.correlationid"); if (e.trace != null) e.idKind = "correlation"; }
            if (e.trace == null) { e.trace = Json.str(f, "requestid", "request_id", "mdc.requestid"); if (e.trace != null) e.idKind = "request"; }
            e.span = Json.str(f, "spanid", "span_id", "span.id", "mdc.spanid", "mdc.span_id", "x-b3-spanid");
            e.thread = Json.str(f, "thread", "thread_name", "threadname", "logger.thread_name", "process.thread.name");
            String svc = Json.str(f, "service", "service.name", "servicename", "service_name", "app", "application", "appname", "app_name",
                    "spring.application.name", "mdc.service");
            if (svc != null && !svc.isBlank()) e.service = svc;
            message = Json.str(f, "message", "msg", "@message", "@m", "log", "event");
            if (message == null) message = "";
            String st = Json.str(f, "stack_trace", "stacktrace", "stack", "exception", "error.stack_trace", "error.stack", "exception.stacktrace",
                    "exception.stack_trace", "throwable", "err.stack");
            stack = st == null ? List.of() : Arrays.asList(st.split("\\r?\\n"));
            String exClass = Json.str(f, "exception.exception_class", "exception.class", "error.type", "error.kind", "exception_class");
            if (exClass != null && stack.isEmpty()) {
                String exMsg = Json.str(f, "exception.exception_message", "exception.message", "error.message");
                stack = List.of(exClass + ": " + (exMsg == null ? "" : exMsg));
            }
            e.rawWhat = message;
        } else {
            String h = r.header;
            Matcher lm = LEVEL.matcher(h.length() > 200 ? h.substring(0, 200) : h);
            e.level = lm.find() ? normLevel(lm.group(1)) : null;
            Matcher tm = ISO.matcher(h);
            if (tm.find() && tm.start() < 40) { e.ts = tm.group(); e.ms = isoMs(tm); e.zoneless = tm.group(8) == null; }
            else {
                Matcher dm = DMY.matcher(h);
                if (dm.find() && dm.start() < 40) { e.ts = dm.group(); e.ms = dmyMs(dm); e.zoneless = true; }
            }
            e.trace = traceFrom(h);
            e.idKind = idKind(h, e.trace);
            e.span = spanFrom(h);
            e.thread = threadFrom(h);
            Matcher sm = TRACE_SLEUTH.matcher(h);
            if (sm.find()) {
                if (e.trace == null) { e.trace = sm.group(2); e.idKind = "trace"; }
                if (e.span == null) e.span = sm.group(3);
                e.service = sm.group(1);
            }
            message = h;
            stack = r.body;
            e.rawWhat = stripPrefix(h);
        }

        List<String> chain = new ArrayList<>();
        String rootLine = null;
        int frames = 0;
        String hx = exType(message);
        if (hx != null) { chain.add(hx); rootLine = message; e.chainLines.add(Redactor.shorten(message, 300)); }
        for (String raw : stack) {
            String st = raw.strip();
            if (st.startsWith("at ")) {
                if (frames == 0) e.firstFrame = Redactor.shorten(st.substring(3), 200);
                frames++;
                if (e.appFrame == null && isAppFrame(st.substring(3))) e.appFrame = Redactor.shorten(st.substring(3), 200);
                continue;
            }
            if (st.startsWith("Caused by:")) {
                String t = exType(st);
                if (t != null) { chain.add(t); rootLine = st; e.chainLines.add(Redactor.shorten(st, 300)); }
                continue;
            }
            if (frames == 0) {
                Matcher m = EX.matcher(st);
                if (m.lookingAt()) {
                    String t = simple(m);
                    if (chain.isEmpty() || !chain.get(chain.size() - 1).equals(t)) { chain.add(t); e.chainLines.add(Redactor.shorten(st, 300)); }
                    rootLine = st;
                }
            }
        }
        e.chain.addAll(chain);
        if (!chain.isEmpty()) {
            e.outer = chain.get(0);
            e.root = chain.get(chain.size() - 1);
            int k = rootLine.indexOf(e.root);
            int c = k < 0 ? -1 : rootLine.indexOf(':', k + e.root.length());
            e.rootMsg = c < 0 ? "" : Redactor.shorten(rootLine.substring(c + 1).strip(), 200);
        }
        boolean bad = "ERROR".equals(e.level) || "FATAL".equals(e.level) || "WARN".equals(e.level);
        e.isEvent = bad || frames > 0 || (e.level == null && !chain.isEmpty());
        if (e.isEvent) {
            String shown = r.json != null ? join(" ", e.ts, e.level, e.service == null ? null : "[" + e.service + "]", message) : message;
            e.head = Redactor.shorten(shown, 400);
        }
        e.stack = stack;
        return e;
    }

    /** Adds the most informative stack lines (top frames plus every Caused by) to an event. */
    private void decorate(Event e, Rec r) {
        List<String> stack = e.stack;
        e.stack = null;
        if (stack == null || stack.isEmpty()) return;
        Set<Integer> pick = new TreeSet<>();
        for (int k = 0; k < Math.min(8, stack.size()); k++) pick.add(k);
        for (int k = 0; k < stack.size(); k++) {
            if (stack.get(k).strip().startsWith("Caused by:")) {
                pick.add(k);
                if (k + 1 < stack.size()) pick.add(k + 1);
            }
        }
        int shown = 0;
        for (int k : pick) {
            if (shown++ >= 20) break;
            String where = r.json != null || k >= r.bodyLines.size() ? r.file + ":" + r.line + " stack[" + k + "]" : r.file + ":" + r.bodyLines.get(k);
            e.detail.add(where + " | " + Redactor.shorten(stack.get(k), 300));
        }
        if (stack.size() > shown) e.detail.add("… " + (stack.size() - shown) + " more stack lines omitted");
    }

    private void index(Event e) {
        TraceInfo t = traces.get(e.trace);
        if (t == null) {
            if (traces.size() >= MAX_TRACES) { tracesCapped = true; return; }
            t = new TraceInfo();
            traces.put(e.trace, t);
        }
        t.total++;
        if (e.service != null) t.services.add(e.service);
        if (e.isEvent) t.hasEvent = true;
        if (t.entries.size() >= MAX_TRACE_ENTRIES) {
            if (!e.isEvent) return;
            int drop = -1;
            for (int i = t.entries.size() - 1; i >= 0; i--) if (!t.entries.get(i).event) { drop = i; break; }
            if (drop < 0) return;
            t.entries.remove(drop);
        }
        Brief b = new Brief();
        b.ms = e.ms; b.order = order++; b.ts = e.ts; b.service = e.service; b.level = e.level; b.loc = e.loc; b.event = e.isEvent;
        b.what = e.root != null ? e.root + (e.rootMsg.isEmpty() ? "" : ": " + e.rootMsg) : Redactor.shorten(e.rawWhat, 160);
        t.entries.add(b);
    }

    private static String what(Event e) { return Redactor.shorten(e.rawWhat, 200); }

    static String traceFrom(String h) {
        Matcher m = TRACEPARENT.matcher(h);
        if (m.find()) return m.group(1);
        m = TRACE_KV.matcher(h);
        if (m.find()) return m.group(1);
        m = TRACE_BOOT.matcher(h);
        if (m.find()) return m.group(1);
        return null;
    }

    static final Pattern KV_KIND = Pattern.compile("(?i)\\b(trace[_.-]?id|x-b3-traceid|traceparent|correlation[_-]?id|request[_-]?id)\\s*[\"']?\\s*[:=]");
    static final Pattern SPAN_KV = Pattern.compile("(?i)\\b(?:span[_.-]?id|x-b3-spanid)\\s*[\"']?\\s*[:=]\\s*[\"']?([0-9a-f]{8,32})");
    static final Pattern TRACEPARENT_SPAN = Pattern.compile("(?i)traceparent\\s*[\"']?\\s*[:=]\\s*[\"']?[0-9a-f]{2}-[0-9a-f]{32}-([0-9a-f]{16})");
    static final Pattern THREAD_BOOT = Pattern.compile("---\\s+(?:\\[[^\\]]*\\]\\s+)*?\\[\\s*([^\\[\\]]+?)\\s*\\]\\s+[\\w$.]+\\s*:");
    static final Pattern THREAD_LOGBACK = Pattern.compile("^\\S*\\s*\\S*\\s*\\[([^\\[\\]]{1,80})\\]\\s+(?:FATAL|ERROR|WARN|INFO|DEBUG|TRACE)\\b");

    /** Which kind of id was found: a distributed trace id, or an application correlation / request id. */
    static String idKind(String h, String id) {
        if (id == null) return null;
        Matcher m = KV_KIND.matcher(h);
        if (m.find()) {
            String k = m.group(1).toLowerCase(Locale.ROOT);
            return k.startsWith("correlation") ? "correlation" : k.startsWith("request") ? "request" : "trace";
        }
        return "trace";
    }

    static String spanFrom(String h) {
        Matcher m = TRACEPARENT_SPAN.matcher(h);
        if (m.find()) return m.group(1);
        m = SPAN_KV.matcher(h);
        if (m.find()) return m.group(1);
        m = TRACE_BOOT.matcher(h);
        return m.find() ? m.group(2) : null;
    }

    static String threadFrom(String h) {
        Matcher m = THREAD_BOOT.matcher(h);
        if (m.find()) return m.group(1);
        m = THREAD_LOGBACK.matcher(h);
        return m.find() ? m.group(1) : null;
    }

    static String exType(String s) {
        if (s == null) return null;
        Matcher m = EX.matcher(s);
        return m.find() ? simple(m) : null;
    }

    static String simple(Matcher m) {
        String full = m.group(1) != null ? m.group(1) : m.group(2);
        return full.substring(full.lastIndexOf('.') + 1);
    }

    static boolean isAppFrame(String frame) {
        String f = frame;
        int paren = f.indexOf('(');
        int slash = f.lastIndexOf('/', paren < 0 ? f.length() : paren);
        if (slash >= 0) f = f.substring(slash + 1);
        for (String p : LIB_PREFIXES) if (f.startsWith(p)) return false;
        return !f.startsWith("$") && f.contains(".");
    }

    static String stripPrefix(String h) {
        String s = h;
        Matcher m = ISO.matcher(s);
        if (m.find() && m.start() < 5) s = s.substring(m.end());
        else {
            m = DMY.matcher(s);
            if (m.find() && m.start() < 5) s = s.substring(m.end());
        }
        Matcher l = LEVEL.matcher(s);
        if (l.find() && l.start() < 40) s = s.substring(l.end());
        return s.strip();
    }

    static String normalize(String s) {
        if (s == null) return "";
        String r = NOISE.matcher(s.toLowerCase(Locale.ROOT)).replaceAll("#");
        return r.length() > 160 ? r.substring(0, 160) : r;
    }

    static String normLevel(String s) {
        if (s == null || s.isBlank()) return null;
        String u = s.strip().toUpperCase(Locale.ROOT);
        switch (u) {
            case "WARNING": return "WARN";
            case "SEVERE": case "ERR": return "ERROR";
            case "CRITICAL": case "CRIT": case "EMERG": case "ALERT": return "FATAL";
            default: return u;
        }
    }

    private static void parseTime(Event e, String s) {
        if (s.matches("\\d{10,13}")) {
            long v = Long.parseLong(s);
            e.ms = v < 100_000_000_000L ? v * 1000 : v;
            return;
        }
        Matcher m = ISO.matcher(s);
        if (m.find()) { e.ms = isoMs(m); e.zoneless = m.group(8) == null; return; }
        m = DMY.matcher(s);
        if (m.find()) { e.ms = dmyMs(m); e.zoneless = true; }
    }

    static Long isoMs(Matcher m) {
        try {
            LocalDateTime t = LocalDateTime.of(num(m, 1), num(m, 2), num(m, 3), num(m, 4), num(m, 5), num(m, 6), nanos(m.group(7)));
            String z = m.group(8);
            ZoneOffset off = ZoneOffset.UTC;
            if (z != null && !z.equals("Z")) off = ZoneOffset.of(z.length() == 5 ? z.substring(0, 3) + ":" + z.substring(3) : z);
            return t.toInstant(off).toEpochMilli();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    static Long dmyMs(Matcher m) {
        try {
            return LocalDateTime.of(num(m, 3), num(m, 2), num(m, 1), num(m, 4), num(m, 5), num(m, 6), nanos(m.group(7)))
                    .toInstant(ZoneOffset.UTC).toEpochMilli();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static int num(Matcher m, int g) { return Integer.parseInt(m.group(g)); }

    private static int nanos(String frac) { return frac == null ? 0 : Integer.parseInt((frac + "000000000").substring(0, 9)); }

    static String join(String sep, String... parts) {
        StringBuilder b = new StringBuilder();
        for (String p : parts) {
            if (p == null || p.isEmpty()) continue;
            if (b.length() > 0) b.append(sep);
            b.append(p);
        }
        return b.toString();
    }

    // ---------------------------------------------------------------- output

    private static int rank(String level) {
        if ("FATAL".equals(level) || "ERROR".equals(level)) return 0;
        if ("WARN".equals(level)) return 1;
        return 2;
    }

    private List<Group> orderedGroups() {
        List<Group> l = new ArrayList<>(groups.values());
        l.sort((a, b) -> {
            int r = Integer.compare(rank(a.sample.level), rank(b.sample.level));
            return r != 0 ? r : Integer.compare(b.count, a.count);
        });
        return l;
    }

    private List<Map.Entry<String, TraceInfo>> timelines() {
        List<Map.Entry<String, TraceInfo>> l = new ArrayList<>();
        for (Map.Entry<String, TraceInfo> en : traces.entrySet()) {
            TraceInfo t = en.getValue();
            if (t.hasEvent && (filter != null || t.services.size() > 1 || t.total > 1)) l.add(en);
        }
        l.sort((a, b) -> {
            int r = Integer.compare(b.getValue().services.size(), a.getValue().services.size());
            return r != 0 ? r : Integer.compare(b.getValue().total, a.getValue().total);
        });
        return l;
    }

    private static List<Brief> sorted(TraceInfo t) {
        List<Brief> l = new ArrayList<>(t.entries);
        l.sort(Comparator.comparingLong((Brief b) -> b.ms == null ? Long.MAX_VALUE : b.ms).thenComparingLong(b -> b.order));
        return l;
    }

    /** Earliest ERROR/FATAL entry and, when another service errs at the same instant, that service. */
    private static String[] earliest(List<Brief> l) {
        Brief first = null;
        for (Brief b : l) if (rank(b.level) == 0 || (b.level == null && b.event)) { first = b; break; }
        if (first == null) return null;
        String tie = null;
        for (Brief b : l) {
            if (b != first && first.ms != null && first.ms.equals(b.ms) && rank(b.level) == 0 && b.service != null && !b.service.equals(first.service)) {
                tie = b.service;
                break;
            }
        }
        return new String[] {first.service, first.loc, tie, first.ms == null ? "no-timestamp" : ""};
    }

    private void print(PrintStream o) {
        o.printf("GUARDIAN LOG EVIDENCE v%s (evidence, not a root-cause verdict)%n", Guardian.VERSION);
        o.printf("scanned=%d skipped=%d records=%d events=%d groups=%d capped=%s omittedEvents=%d%s%n", scanned,
                unreadable.size() + tooLarge.size(), records, events, groups.size(), capped || tracesCapped, omitted,
                filter == null ? "" : " traceFilter=" + Redactor.clean(filter));
        if (!charsets.isEmpty()) o.println("decoded with fallback charset (not UTF-8): " + charsets);
        if (!unreadable.isEmpty()) o.println("UNREADABLE: " + unreadable);
        if (!tooLarge.isEmpty()) o.println("SKIPPED (larger than " + (MAX_BYTES >> 20) + " MiB): " + tooLarge);

        List<Group> ordered = orderedGroups();
        if (!ordered.isEmpty()) {
            o.println();
            o.println("== EVENT GROUPS (ERROR/FATAL first, then by count) ==");
        }
        int idx = 0;
        for (Group g : ordered) {
            if (idx >= MAX_OUTPUT_GROUPS) break;
            Event e = g.sample;
            String label = e.root != null ? e.root : "no exception";
            o.printf("%n[%d] %s %s count=%d service=%s%n", ++idx, e.level == null ? "?" : e.level, label, g.count, e.service);
            if (e.root != null) {
                String chain = e.outer.equals(e.root) ? e.root : e.outer + " -> root cause " + e.root;
                o.println("    exception: " + chain + (e.rootMsg.isEmpty() ? "" : ": " + e.rootMsg));
            }
            if (e.appFrame != null) o.println("    first app frame: " + e.appFrame);
            if (g.first.ts != null) o.println("    time: first=" + g.first.ts + (g.count > 1 && g.last.ts != null ? " last=" + g.last.ts : ""));
            if (!g.traces.isEmpty()) o.println("    traces: " + String.join(", ", cleanAll(g.traces)));
            if (g.files.size() > 1) o.println("    files: " + String.join(", ", g.files));
            o.println("    " + e.loc + " | " + e.head);
            for (String d : e.detail) o.println("      " + d);
        }
        if (ordered.size() > MAX_OUTPUT_GROUPS) o.println("\nAdditional groups not printed: " + (ordered.size() - MAX_OUTPUT_GROUPS) + " (use --json for all)");

        List<Map.Entry<String, TraceInfo>> tl = timelines();
        if (!tl.isEmpty()) {
            o.println();
            o.println("== TRACE TIMELINES (log timestamp order; clock skew, async work and buffering can reorder; a shared id is not proof of causation) ==");
        }
        int shown = 0;
        for (Map.Entry<String, TraceInfo> en : tl) {
            if (shown++ >= MAX_TIMELINES) { o.println("Additional timelines not printed: " + (tl.size() - MAX_TIMELINES)); break; }
            TraceInfo t = en.getValue();
            o.printf("%ntrace %s | services: %s | records: %d%s%n", Redactor.clean(en.getKey()), String.join(", ", t.services), t.total,
                    t.total > t.entries.size() ? " (" + t.entries.size() + " shown)" : "");
            List<Brief> l = sorted(t);
            for (Brief b : l) {
                o.printf("  %-26s %-18s %-5s %s | %s%n", b.ts == null ? "(no timestamp)" : b.ts, b.service, b.level == null ? "-" : b.level, b.loc, b.what);
            }
            String[] first = earliest(l);
            if (first != null) {
                o.println("  earliest ERROR in this trace: " + first[0] + " at " + first[1]
                        + (first[2] != null ? " (tied with " + first[2] + " at the same timestamp: order is ambiguous)" : "")
                        + (first[3].isEmpty() ? "" : " (no timestamp: file order only)") + " — a lead to check, not a verdict");
            }
        }

        o.println();
        o.println("== EVIDENCE GAPS ==");
        if (events == 0) o.println("- No matching events in scanned files; absence of evidence is not proof of absence.");
        if (noTs > 0) o.println("- records without a parseable timestamp: " + noTs);
        if (zoneless > 0) o.println("- timestamps without a time zone (treated as UTC; cross-service order may be off): " + zoneless);
        if (eventsNoTrace > 0) o.println("- error/warn events without a trace or correlation id: " + eventsNoTrace);
        if (tracesCapped) o.println("- trace index capped at " + MAX_TRACES + " ids");
        o.println("- masking covers common secrets and personal data only; review output before sharing it further.");
    }

    private static List<String> cleanAll(Set<String> s) {
        List<String> r = new ArrayList<>();
        for (String x : s) r.add(Redactor.clean(x));
        return r;
    }

    private Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("engine", "microservice-guardian " + Guardian.VERSION);
        m.put("kind", "log-evidence");
        Map<String, Object> sum = new LinkedHashMap<>();
        sum.put("scanned", scanned);
        sum.put("skipped", unreadable.size() + tooLarge.size());
        sum.put("records", records);
        sum.put("events", events);
        sum.put("groups", groups.size());
        sum.put("capped", capped || tracesCapped);
        sum.put("omittedEvents", omitted);
        sum.put("traceFilter", filter == null ? null : Redactor.clean(filter));
        m.put("summary", sum);
        m.put("fallbackCharsets", charsets);
        m.put("unreadable", unreadable);
        m.put("tooLarge", tooLarge);
        List<Object> gl = new ArrayList<>();
        for (Group g : orderedGroups()) {
            Event e = g.sample;
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("level", e.level);
            x.put("service", e.service);
            x.put("count", g.count);
            x.put("outerException", e.outer);
            x.put("rootCause", e.root);
            x.put("rootMessage", e.rootMsg);
            x.put("firstAppFrame", e.appFrame);
            x.put("firstTime", g.first.ts);
            x.put("lastTime", g.last.ts);
            x.put("traces", cleanAll(g.traces));
            x.put("files", new ArrayList<>(g.files));
            x.put("sample", e.loc);
            x.put("header", e.head);
            x.put("detail", e.detail);
            gl.add(x);
        }
        m.put("groups", gl);
        List<Object> tl = new ArrayList<>();
        for (Map.Entry<String, TraceInfo> en : timelines()) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("trace", Redactor.clean(en.getKey()));
            x.put("services", new ArrayList<>(en.getValue().services));
            x.put("records", en.getValue().total);
            List<Brief> l = sorted(en.getValue());
            List<Object> entries = new ArrayList<>();
            for (Brief b : l) {
                Map<String, Object> y = new LinkedHashMap<>();
                y.put("time", b.ts);
                y.put("service", b.service);
                y.put("level", b.level);
                y.put("location", b.loc);
                y.put("summary", b.what);
                entries.add(y);
            }
            x.put("entries", entries);
            String[] first = earliest(l);
            if (first != null) {
                Map<String, Object> y = new LinkedHashMap<>();
                y.put("service", first[0]);
                y.put("location", first[1]);
                y.put("tiedWith", first[2]);
                y.put("note", "earliest by log timestamp; a lead, not a verdict");
                x.put("earliestError", y);
            }
            tl.add(x);
        }
        m.put("timelines", tl);
        Map<String, Object> gaps = new LinkedHashMap<>();
        gaps.put("recordsWithoutTimestamp", noTs);
        gaps.put("zonelessTimestamps", zoneless);
        gaps.put("eventsWithoutTraceId", eventsNoTrace);
        gaps.put("noEventsFound", events == 0);
        m.put("gaps", gaps);
        return m;
    }
}
