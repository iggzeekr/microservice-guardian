package guardian;

import com.sun.source.tree.ExpressionTree;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Service dependency graph of a multi-module Spring system, from source and configuration only: synchronous HTTP edges
 * (OpenFeign and HTTP-interface clients, attributed to the services that inject them; RestClient/RestTemplate/WebClient
 * calls with literal or configured URLs), asynchronous edges (Kafka, RabbitMQ, Spring Cloud Stream) and gateway routes
 * with their path rewrites. Findings cover cycles and cascading-failure risks; every relationship that cannot be resolved
 * is listed, never guessed.
 */
final class ServiceGraph {
    enum Sev { HIGH, MEDIUM, LOW }

    record Finding(Sev sev, String kind, String code, String where, String message, String evidence, String fix) {}

    static final class Service {
        final String name;
        final Path dir;
        final SpringModel.Module module;
        final String port;
        boolean external;

        Service(String name, Path dir, SpringModel.Module module, String port) { this.name = name; this.dir = dir; this.module = module; this.port = port; }
    }

    /** One operation a caller service invokes on a target service. */
    record Link(String caller, String target, String verb, String path, String client, String clientLoc, String server, String serverLoc, String callerSite) {}

    static final class Edge {
        final String from, to, kind;      // kind: http, kafka, rabbit, gateway
        final Set<String> labels = new LinkedHashSet<>();
        final Set<String> evidence = new LinkedHashSet<>();
        final Map<String, String> resilience = new LinkedHashMap<>();
        String clientName;                // the Feign client name, for per-client configuration
        Integer readTimeoutMs;

        Edge(String from, String to, String kind) { this.from = from; this.to = to; this.kind = kind; }

        boolean sync() { return kind.equals("http") || kind.equals("gateway"); }
    }

    final Path root;
    final JavaIndex ix;
    final SpringModel sm;
    final DataIntel di;
    final Map<String, Service> services = new LinkedHashMap<>();
    final Map<Path, Service> byDir = new HashMap<>();
    final Map<String, Edge> edges = new LinkedHashMap<>();
    final List<Link> links = new ArrayList<>();
    final List<String> unresolved = new ArrayList<>();
    final Set<String> notes = new LinkedHashSet<>();
    final List<Finding> findings = new ArrayList<>();
    final Map<String, Set<String>> callerSites = new LinkedHashMap<>();   // client simple name -> services that inject it

    private ServiceGraph(Path root, JavaIndex ix, SpringModel sm, DataIntel di) { this.root = root; this.ix = ix; this.sm = sm; this.di = di; }

    static ServiceGraph build(Path root, Charset fallback) throws IOException {
        JavaIndex ix = JavaIndex.load(root, fallback);
        SpringModel sm = SpringModel.load(root, fallback);
        sm.finishModules();
        return build(root, ix, sm);
    }

    static ServiceGraph build(Path root, JavaIndex ix, SpringModel sm) {
        ServiceGraph g = new ServiceGraph(root, ix, sm, DataIntel.analyze(ix));
        g.services();
        g.feign();
        g.restCalls();
        g.messaging();
        g.gateway();
        g.analyse();
        return g;
    }

    /** Absolute normalized path, memoized: it is compared in nested loops (clients × endpoints) and is costly on Windows. */
    private static final Map<Path, Path> NORM = new HashMap<>();

    private static Path norm(Path p) { return NORM.computeIfAbsent(p, x -> x.toAbsolutePath().normalize()); }

    // ------------------------------------------------------------------ services

    private void services() {
        Set<Path> runnable = new LinkedHashSet<>();
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            if (t.ann("SpringBootApplication") != null) runnable.add(norm(t.module));
        }
        for (SpringModel.TypeInfo t : sm.types()) if ("server".equals(t.role)) runnable.add(norm(t.module.dir));
        for (Map.Entry<Path, JavaIndex.ModuleConfig> e : ix.configs.entrySet()) {
            JavaIndex.ModuleConfig c = e.getValue();
            // a configured application name, server port or gateway route marks a deployable service, not a library
            if (c.get("spring.application.name") != null || c.get("server.port") != null || c.props.keySet().stream().anyMatch(k -> ROUTE.matcher(k).matches()))
                runnable.add(norm(e.getKey()));
        }
        for (SpringModel.Module m : sm.modules()) {
            Path d = norm(m.dir);
            if (!runnable.contains(d)) continue;
            String name = m.app != null && !m.app.isBlank() && !m.app.contains("${") ? m.app : m.dir.getFileName() == null ? m.name : m.dir.getFileName().toString();
            Service s = new Service(name, d, m, m.port);
            services.put(name, s);
            byDir.put(d, s);
        }
        for (Path d : runnable) if (!byDir.containsKey(d)) {
            String name = d.getFileName() == null ? "root" : d.getFileName().toString();
            Service s = new Service(name, d, null, null);
            services.put(name, s);
            byDir.put(d, s);
        }
    }

    private final Map<Path, Service> serviceCache = new java.util.IdentityHashMap<>();

    Service serviceOf(Path module) {
        if (module == null) return null;
        if (serviceCache.containsKey(module)) return serviceCache.get(module);
        Service s = byDir.get(norm(module));
        serviceCache.put(module, s);
        return s;
    }

    // Indexes built once per graph: the per-client loops below used to rescan every type (clients × types).
    private Map<String, List<Object[]>> holders;          // held type name -> {Type, site} in type order
    private Map<String, List<Object[]>> callsByReceiver;  // receiver type -> {Type, Method, Call} in source order

    private List<Object[]> holdersOf(String typeName) {
        if (holders == null) {
            holders = new HashMap<>();
            for (JavaIndex.Type t : ix.types) {
                if (t.test) continue;
                Map<String, String> first = new LinkedHashMap<>();
                for (JavaIndex.Field f : t.fields) first.putIfAbsent(JavaIndex.stripGenerics(f.type), t.file + ":" + f.line);
                for (JavaIndex.Method m : t.methods) if (m.constructor || m.ann("Bean") != null || m.ann("Autowired") != null)
                    for (JavaIndex.Param p : m.params) first.putIfAbsent(JavaIndex.stripGenerics(p.type), t.file + ":" + m.line);
                for (Map.Entry<String, String> e : first.entrySet()) holders.computeIfAbsent(e.getKey(), k -> new ArrayList<>()).add(new Object[] {t, e.getValue()});
            }
        }
        return holders.getOrDefault(typeName, List.of());
    }

    private List<Object[]> callsOn(String receiverType) {
        if (callsByReceiver == null) {
            callsByReceiver = new HashMap<>();
            for (JavaIndex.Type t : ix.types) {
                if (t.test) continue;
                for (JavaIndex.Method m : t.methods) for (JavaIndex.Call c : m.calls) {
                    String r = JavaIndex.receiverType(m, c);
                    if (r != null) callsByReceiver.computeIfAbsent(r, k -> new ArrayList<>()).add(new Object[] {t, m, c});
                }
            }
        }
        return callsByReceiver.getOrDefault(receiverType, List.of());
    }

    private Service byHostOrPort(String host, int port) {
        if (host != null) {
            String h = host.toLowerCase(Locale.ROOT);
            boolean local = h.equals("localhost") || h.equals("127.0.0.1") || h.equals("0.0.0.0") || h.equals("::1") || h.equals("host.docker.internal");
            if (!local) {
                List<Service> named = named(h);
                if (named.size() == 1) return named.get(0);
                if (named.size() > 1) return null;
            }
        }
        if (port > 0) {
            List<Service> byPort = new ArrayList<>();
            for (Service s : services.values()) if (!s.external && String.valueOf(port).equals(s.port)) byPort.add(s);
            if (byPort.size() == 1) return byPort.get(0);
        }
        return null;
    }

    /** A host (and port, or -1) from a log or URL, as a service of the scan; null when it matches none or several. */
    Service resolve(String host, int port) { return byHostOrPort(host, port); }

    /** The synchronous edge between two services, named as in the graph or as logs name them (case and -service suffix ignored). */
    Edge edgeBetween(String from, String to) {
        for (Edge e : edges.values()) if (e.sync() && same(e.from, from) && same(e.to, to)) return e;
        return null;
    }

    private static boolean same(String a, String b) { return a.equalsIgnoreCase(b) || bare(a.toLowerCase(Locale.ROOT)).equals(bare(b.toLowerCase(Locale.ROOT))); }

    private List<Service> named(String n) {
        String x = n.toLowerCase(Locale.ROOT);
        List<Service> exact = new ArrayList<>(), loose = new ArrayList<>();
        for (Service s : services.values()) {
            if (s.external) continue;
            String a = s.name.toLowerCase(Locale.ROOT), d = s.dir.getFileName() == null ? a : s.dir.getFileName().toString().toLowerCase(Locale.ROOT);
            if (a.equals(x) || d.equals(x)) exact.add(s);
            else if (bare(a).equals(bare(x)) || bare(d).equals(bare(x))) loose.add(s);
        }
        return exact.isEmpty() ? loose : exact;
    }

    private static String bare(String s) { return s.replaceAll("[-_]?(service|svc|api|app|server|ms)$", ""); }

    private Service external(String host) {
        String name = "external:" + host;
        Service s = services.get(name);
        if (s == null) { s = new Service(name, null, null, null); s.external = true; services.put(name, s); }
        return s;
    }

    private Edge edge(String from, String to, String kind) {
        return edges.computeIfAbsent(from + "|" + to + "|" + kind, k -> new Edge(from, to, kind));
    }

    /** Resolves a URL, a host or a port to a service in the scan; an absolute URL to an unknown host becomes an external node. */
    private Service target(String url, StringBuilder via) {
        if (url == null || url.isBlank()) return null;
        try {
            URI u = URI.create(url.contains("://") ? url : "http://" + url);
            String scheme = u.getScheme() == null ? "http" : u.getScheme().toLowerCase(Locale.ROOT);
            int port = u.getPort();
            if (port < 0 && scheme.equals("http")) port = 80;
            if (port < 0 && scheme.equals("https")) port = 443;
            Service s = byHostOrPort(u.getHost(), scheme.equals("lb") ? -1 : port);
            if (s != null) { via.append(scheme.equals("lb") ? "load-balanced name " : "url ").append(u.getHost()).append(u.getPort() > 0 ? ":" + u.getPort() : ""); return s; }
            if (u.getHost() != null && !scheme.equals("lb") && !u.getHost().matches("(?i)localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0") && u.getHost().contains(".")) {
                via.append("external host ").append(u.getHost());
                return external(u.getHost());
            }
        } catch (IllegalArgumentException ignored) { /* unparseable URL: unresolved */ }
        return null;
    }

    // ------------------------------------------------------------------ OpenFeign and HTTP interfaces

    /** Services whose code holds the client: directly, or through holder types in library modules (up to 3 hops). */
    private Map<Service, String> callers(String typeName) {
        Map<Service, String> out = new LinkedHashMap<>();
        Deque<String[]> q = new ArrayDeque<>();
        Set<String> seen = new HashSet<>();
        q.add(new String[] {typeName, "0"});
        while (!q.isEmpty()) {
            String[] cur = q.poll();
            if (!seen.add(cur[0]) || Integer.parseInt(cur[1]) > 3) continue;
            for (Object[] h : holdersOf(cur[0])) {
                JavaIndex.Type t = (JavaIndex.Type) h[0];
                if (t.name.equals(cur[0])) continue;
                String site = (String) h[1];
                Service s = serviceOf(t.module);
                if (s != null) out.putIfAbsent(s, site);
                else q.add(new String[] {t.name, String.valueOf(Integer.parseInt(cur[1]) + 1)});
            }
        }
        return out;
    }

    private void feign() {
        List<SpringModel.Endpoint> serverEps = new ArrayList<>();
        for (SpringModel.TypeInfo t : sm.types()) if ("server".equals(t.role)) serverEps.addAll(sm.endpoints(t));
        for (SpringModel.TypeInfo c : sm.types()) {
            if (!"feign".equals(c.role) && !"http-interface".equals(c.role)) continue;
            Map<Service, String> callers = callers(c.name);
            Service own = serviceOf(c.module.dir);
            if (own != null) callers.putIfAbsent(own, c.file + ":" + c.line);
            if (callers.isEmpty()) {
                unresolved.add("client " + c.name + " (" + c.file + ":" + c.line + ") is not injected by any service in the scan: its callers are unknown");
                continue;
            }
            callerSites.computeIfAbsent(c.name, k -> new LinkedHashSet<>()).addAll(callers.keySet().stream().map(s -> s.name).toList());
            String name = sm.attr(c, "FeignClient", "name", "value", "contextId");
            String rawUrl = sm.attr(c, "FeignClient", "url");
            for (Map.Entry<Service, String> ce : callers.entrySet()) {
                Service caller = ce.getKey();
                StringBuilder via = new StringBuilder();
                Service target = null;
                String url = rawUrl == null ? null : ix.placeholders(rawUrl, caller.dir);
                if (url == null && rawUrl != null) url = sm.resolveIn(rawUrl, caller.module);
                if (url != null && !url.contains("${")) target = target(url, via);
                if (target == null && rawUrl == null && name != null && !name.contains("${")) {
                    List<Service> n = named(name);
                    if (n.size() == 1) { target = n.get(0); via.append("client name ").append(name).append(" (service discovery)"); }
                }
                if (target == null) {
                    unresolved.add(caller.name + " → ? via " + c.name + " (" + c.file + ":" + c.line + "): "
                            + (rawUrl != null ? "url " + Redactor.clean(rawUrl) + (url == null || url.contains("${") ? " is not resolvable from " + caller.name + "'s configuration" : (url.equals(rawUrl) ? "" : " → " + Redactor.clean(url)) + " matches no service in the scan")
                                              : "client name " + name + " matches no service in the scan"));
                    continue;
                }
                Edge e = edge(caller.name, target.name, "http");
                e.clientName = name;
                e.evidence.add(c.name + " (" + c.file + ":" + c.line + "), injected at " + ce.getValue() + ", target via " + via);
                Map<String, String> used = usedMethods(caller, c.name);
                if (used.isEmpty()) e.resilience.putIfAbsent("usage", "no call to " + c.name + " found in " + caller.name + "'s code: every declared operation is listed");
                List<SpringModel.Endpoint> inTarget = new ArrayList<>();
                for (SpringModel.Endpoint se : serverEps) if (target.dir != null && norm(se.module.dir).equals(target.dir)) inTarget.add(se);
                for (SpringModel.Endpoint ep : sm.endpoints(c)) {
                    if (!used.isEmpty() && !used.containsKey(ep.op.method)) continue;
                    SpringModel.Endpoint hit = null;
                    for (SpringModel.Endpoint se : inTarget)
                        if (!ep.unresolved && !se.unresolved && SpringModel.pathMatches(ep.path, se.path) && (ep.verb.equals(se.verb) || ep.verb.equals("ANY") || se.verb.equals("ANY"))) { hit = se; break; }
                    e.labels.add(ep.verb + " " + (ep.raw.isEmpty() ? "/" : ep.raw));
                    links.add(new Link(caller.name, target.name, ep.verb, ep.path, ep.op.display(), ep.op.where(),
                            hit == null ? null : hit.op.display(), hit == null ? null : hit.op.where(), used.getOrDefault(ep.op.method, ce.getValue())));
                }
                resilience(e, caller, c);
            }
        }
    }

    /** Client methods the caller service invokes (its own code and library modules), with the first call site. */
    private Map<String, String> usedMethods(Service caller, String clientType) {
        Map<String, String> r = new LinkedHashMap<>();
        for (Object[] x : callsOn(clientType)) {
            JavaIndex.Type t = (JavaIndex.Type) x[0];
            Service owner = serviceOf(t.module);
            if (owner != null && owner != caller) continue;
            JavaIndex.Call c = (JavaIndex.Call) x[2];
            r.putIfAbsent(c.name, t.file + ":" + c.line);
        }
        return r;
    }

    private static final Pattern DURATION = Pattern.compile("(\\d+)\\s*(ms|s|m)?");

    static Integer millis(String v) {
        if (v == null) return null;
        Matcher m = DURATION.matcher(v.strip().toLowerCase(Locale.ROOT));
        if (!m.matches()) return null;
        long n = Long.parseLong(m.group(1));
        String u = m.group(2);
        return (int) Math.min(Integer.MAX_VALUE, u == null || u.equals("ms") ? n : u.equals("s") ? n * 1000 : n * 60_000);
    }

    private String cfg(Service s, String key) {
        if (s.dir == null) return null;
        JavaIndex.ModuleConfig c = ix.configs.get(s.dir);
        if (c == null) for (Map.Entry<Path, JavaIndex.ModuleConfig> e : ix.configs.entrySet()) if (norm(e.getKey()).equals(s.dir)) c = e.getValue();
        if (c == null) return null;
        String v = c.get(key);
        return v == null ? null : v.contains("${") ? ix.placeholders(v, s.dir) : v;
    }

    private String where(Service s, String key) {
        for (Map.Entry<Path, JavaIndex.ModuleConfig> e : ix.configs.entrySet())
            if (norm(e.getKey()).equals(s.dir)) return e.getValue().where.getOrDefault(Claims.canonicalKey(key), "configuration");
        return "configuration";
    }

    private void resilience(Edge e, Service caller, SpringModel.TypeInfo client) {
        String base = "spring.cloud.openfeign.client.config.";
        String[] names = e.clientName == null ? new String[] {"default"} : new String[] {e.clientName, "default"};
        for (String n : names) {
            String read = cfg(caller, base + n + ".read-timeout"), connect = cfg(caller, base + n + ".connect-timeout");
            if (read != null || connect != null) {
                Integer r = millis(read);
                e.readTimeoutMs = r;
                e.resilience.put("timeout", "connect " + (connect == null ? "default" : connect) + " ms, read " + (read == null ? "default" : read) + " ms ("
                        + where(caller, base + n + (read != null ? ".read-timeout" : ".connect-timeout")) + ")");
                break;
            }
        }
        if ("true".equalsIgnoreCase(String.valueOf(cfg(caller, "spring.cloud.openfeign.circuitbreaker.enabled")).strip()))
            e.resilience.put("circuitBreaker", "spring.cloud.openfeign.circuitbreaker.enabled=true (" + where(caller, "spring.cloud.openfeign.circuitbreaker.enabled") + ")");
        else {
            String cb = annotatedCaller(caller, client.name, "CircuitBreaker");
            if (cb != null) e.resilience.put("circuitBreaker", "@CircuitBreaker at " + cb);
        }
        String retry = annotatedCaller(caller, client.name, "Retry", "Retryable");
        if (retry != null) e.resilience.put("retry", "annotation at " + retry);
        else for (String n : names) {
            String r = cfg(caller, base + n + ".retryer");
            if (r != null && !r.contains("NEVER_RETRY")) { e.resilience.put("retry", "retryer " + r + " (" + where(caller, base + n + ".retryer") + ")"); break; }
        }
    }

    /** A method of the caller service that uses the client and carries one of the annotations. */
    private String annotatedCaller(Service caller, String clientType, String... anns) {
        for (Object[] x : callsOn(clientType)) {
            JavaIndex.Type t = (JavaIndex.Type) x[0];
            JavaIndex.Method m = (JavaIndex.Method) x[1];
            if (serviceOf(t.module) != caller) continue;
            for (String a : anns) if (m.ann(a) != null) return m.loc();
        }
        return null;
    }

    // ------------------------------------------------------------------ RestClient / RestTemplate / WebClient

    private static final Set<String> URL_METHODS = Set.of("uri", "baseUrl", "getForObject", "getForEntity", "postForObject", "postForEntity",
            "postForLocation", "put", "delete", "patchForObject", "exchange", "execute", "headForHeaders", "optionsForAllow");

    private void restCalls() {
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            Service caller = serviceOf(t.module);
            for (JavaIndex.Method m : t.methods) for (JavaIndex.Call c : m.calls) {
                if (!URL_METHODS.contains(c.name) || c.args.isEmpty()) continue;
                ExpressionTree a = c.args.get(0);
                String s = ix.string(a, t);
                if (s == null) {
                    JavaIndex.Field f = a instanceof com.sun.source.tree.IdentifierTree ? t.field(a.toString()) : null;
                    if (f != null && f.ann("Value") != null) s = ix.string(f.ann("Value").args().get("value"), t);
                }
                if (s == null || !(s.startsWith("http://") || s.startsWith("https://") || s.startsWith("lb://") || s.startsWith("${"))) continue;
                String url = s.contains("${") ? ix.placeholders(s, t.module) : s;
                String where = t.file + ":" + c.line;
                if (caller == null) { notes.add(where + ": HTTP call in a library module; its caller services are not attributed"); continue; }
                if (url == null || !(url.startsWith("http") || url.startsWith("lb://"))) { unresolved.add(caller.name + " → ? (" + where + "): URL " + Redactor.clean(s) + " is not resolvable statically"); continue; }
                StringBuilder via = new StringBuilder();
                Service target = target(url, via);
                if (target == null) { unresolved.add(caller.name + " → ? (" + where + "): " + Redactor.clean(url) + " matches no service in the scan"); continue; }
                if (target == caller) continue;
                Edge e = edge(caller.name, target.name, "http");
                String path = "";
                try { path = URI.create(url.replace("{", "%7B").replace("}", "%7D")).getPath(); } catch (IllegalArgumentException ignored) { /* keep empty */ }
                e.labels.add(c.name + " " + (path == null || path.isEmpty() ? "/" : path.replace("%7B", "{").replace("%7D", "}")));
                e.evidence.add(String.valueOf(c.receiver) + "." + c.name + "(…) at " + where + ", target via " + via);
                e.resilience.putIfAbsent("note", "timeouts of RestClient/RestTemplate/WebClient are set in code and not evaluated");
            }
        }
    }

    // ------------------------------------------------------------------ messaging

    private void messaging() {
        Map<String, List<DataIntel.Endpoint>> byDest = new LinkedHashMap<>();
        for (DataIntel.Endpoint e : di.endpoints) {
            if (e.destination().startsWith("?")) { unresolved.add(e.broker() + " " + e.role() + " at " + e.loc() + ": destination " + e.destination().substring(1) + " is computed at runtime"); continue; }
            String dest = e.broker().equals("rabbit") && e.role().equals("producer") ? rabbitQueue(e.destination()) : e.destination().replaceFirst("^declared:", "");
            if (dest == null) { unresolved.add("rabbit producer at " + e.loc() + ": exchange/routing key " + e.destination() + " not mapped to a queue (bindings are not evaluated)"); continue; }
            byDest.computeIfAbsent(e.broker() + ":" + dest, k -> new ArrayList<>()).add(e);
        }
        for (Map.Entry<String, List<DataIntel.Endpoint>> d : byDest.entrySet()) {
            String broker = d.getKey().substring(0, d.getKey().indexOf(':')), dest = d.getKey().substring(d.getKey().indexOf(':') + 1);
            List<DataIntel.Endpoint> prod = d.getValue().stream().filter(x -> x.role().equals("producer")).toList();
            List<DataIntel.Endpoint> cons = d.getValue().stream().filter(x -> x.role().equals("consumer")).toList();
            if (prod.isEmpty() || cons.isEmpty()) {
                DataIntel.Endpoint x = d.getValue().get(0);
                unresolved.add(broker + " " + dest + ": only " + (prod.isEmpty() ? "consumers" : "producers") + " in the scan (" + x.loc() + "); the other side is outside it");
                continue;
            }
            for (DataIntel.Endpoint p : prod) for (DataIntel.Endpoint c : cons) {
                Service from = serviceOf(p.module()), to = serviceOf(c.module());
                if (from == null || to == null) { notes.add(broker + " " + dest + ": producer or consumer is in a library module; edge not attributed"); continue; }
                Edge e = edge(from.name, to.name, broker);
                e.labels.add(dest + (p.payloadType() == null ? "" : " <" + p.payloadType() + ">"));
                e.evidence.add("producer " + p.loc() + " → consumer " + c.loc());
            }
        }
    }

    private static String rabbitQueue(String exchangeAndKey) {
        int slash = exchangeAndKey.indexOf('/');
        String ex = exchangeAndKey.substring(0, slash), rk = exchangeAndKey.substring(slash + 1);
        return ex.isEmpty() ? rk : null;   // only the default exchange routes by queue name
    }

    // ------------------------------------------------------------------ gateway

    record Route(Service gateway, String id, String uri, List<String> paths, List<String> filters, String where) {}

    final List<Route> routes = new ArrayList<>();

    private static final Pattern ROUTE = Pattern.compile("spring\\.cloud\\.gateway(?:\\.server\\.(?:webflux|webmvc))?(?:\\.mvc)?\\.routes\\[(\\d+)]\\.(.+)");

    private void gateway() {
        for (Service s : new ArrayList<>(services.values())) {
            if (s.dir == null) continue;
            JavaIndex.ModuleConfig c = null;
            for (Map.Entry<Path, JavaIndex.ModuleConfig> e : ix.configs.entrySet()) if (norm(e.getKey()).equals(s.dir)) c = e.getValue();
            if (c == null) continue;
            Map<Integer, Map<String, String>> raw = new java.util.TreeMap<>();
            for (Map.Entry<String, String> e : c.props.entrySet()) {
                Matcher m = ROUTE.matcher(e.getKey());
                if (m.matches()) raw.computeIfAbsent(Integer.parseInt(m.group(1)), k -> new LinkedHashMap<>()).put(m.group(2), e.getValue());
            }
            for (Map.Entry<Integer, Map<String, String>> r : raw.entrySet()) {
                Map<String, String> kv = r.getValue();
                String uri = kv.get("uri");
                if (uri != null && uri.contains("${")) uri = ix.placeholders(uri, s.dir);
                routes.add(new Route(s, kv.getOrDefault("id", "#" + r.getKey()), uri, specs(kv, "predicates", "Path"), specs(kv, "filters", null),
                        c.where.getOrDefault(Claims.canonicalKey(firstKey(c, r.getKey())), "configuration")));
            }
        }
        for (JavaIndex.Type t : ix.types) for (JavaIndex.Method m : t.methods) for (JavaIndex.Param p : m.params)
            if (p.type.contains("RouteLocatorBuilder")) notes.add(m.loc() + ": gateway routes defined in Java (RouteLocatorBuilder) are not analysed");
        for (Route r : routes) {
            StringBuilder via = new StringBuilder();
            Service target = target(r.uri(), via);
            if (target == null) { unresolved.add("route " + r.id() + " of " + r.gateway().name + " (" + r.where() + "): uri " + Redactor.clean(String.valueOf(r.uri())) + " matches no service in the scan"); continue; }
            Edge e = edge(r.gateway().name, target.name, "gateway");
            e.labels.add(String.join(",", r.paths()) + (r.filters().isEmpty() ? "" : " " + String.join(",", r.filters())));
            e.evidence.add("route " + r.id() + " (" + r.where() + ") uri " + r.uri());
            if (!target.external) routeCoverage(r, target);
        }
    }

    private static String firstKey(JavaIndex.ModuleConfig c, int idx) {
        for (String k : c.props.keySet()) { Matcher m = ROUTE.matcher(k); if (m.matches() && Integer.parseInt(m.group(1)) == idx) return k; }
        return "";
    }

    /** "Path=/a/**,/b" short forms and name/args long forms, as "Name=args" strings (only Path globs for predicates). */
    private static List<String> specs(Map<String, String> kv, String kind, String only) {
        List<String> out = new ArrayList<>();
        Map<String, Map<String, String>> longForm = new java.util.TreeMap<>();
        for (Map.Entry<String, String> e : kv.entrySet()) {
            Matcher m = Pattern.compile(kind + "\\[(\\d+)](?:\\.(.+))?").matcher(e.getKey());
            if (!m.matches()) continue;
            if (m.group(2) == null) {
                String v = e.getValue().strip();
                if (only == null) out.add(v);
                else if (v.startsWith(only + "=")) for (String x : v.substring(only.length() + 1).split(",")) out.add(x.strip());
            } else longForm.computeIfAbsent(m.group(1), k -> new LinkedHashMap<>()).put(m.group(2), e.getValue().strip());
        }
        for (Map<String, String> f : longForm.values()) {
            String name = f.get("name");
            if (name == null) continue;
            List<String> args = new ArrayList<>();
            for (Map.Entry<String, String> a : f.entrySet()) if (a.getKey().startsWith("args.")) args.add(a.getValue());
            if (only != null) { if (name.equals(only)) out.addAll(args); }
            else out.add(name + "=" + String.join(", ", args));
        }
        return out;
    }

    /** Applies StripPrefix, PrefixPath and RewritePath to a sample request under each route path. */
    static String rewrite(String path, List<String> filters) {
        String p = path;
        for (String f : filters) {
            int eq = f.indexOf('=');
            String name = eq < 0 ? f : f.substring(0, eq).strip(), args = eq < 0 ? "" : f.substring(eq + 1).strip();
            switch (name) {
                case "StripPrefix": {
                    int n;
                    try { n = Integer.parseInt(args.replaceAll("\\D", "")); } catch (NumberFormatException e) { return null; }
                    String[] seg = p.replaceFirst("^/", "").split("/", -1);
                    if (n >= seg.length) return "/";
                    p = "/" + String.join("/", java.util.Arrays.copyOfRange(seg, n, seg.length));
                    break;
                }
                case "PrefixPath": p = SpringModel.joinPath(args, p); break;
                case "RewritePath": {
                    int comma = topComma(args);
                    if (comma < 0) return null;
                    String regex = args.substring(0, comma).strip(), repl = args.substring(comma + 1).strip().replace("$\\{", "${");
                    try { p = p.replaceAll(regex, repl); } catch (RuntimeException e) { return null; }
                    break;
                }
                case "SetPath": return null;   // replaces the whole path from template variables: not simulated
                default: break;
            }
        }
        return p;
    }

    private static int topComma(String s) {
        int d = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(' || c == '{' || c == '[') d++;
            else if (c == ')' || c == '}' || c == ']') d--;
            else if (c == ',' && d == 0) return i;
        }
        return -1;
    }

    private void routeCoverage(Route r, Service target) {
        List<SpringModel.Endpoint> eps = new ArrayList<>();
        for (SpringModel.TypeInfo t : sm.types()) if ("server".equals(t.role) && norm(t.module.dir).equals(target.dir)) eps.addAll(sm.endpoints(t));
        if (eps.isEmpty()) return;
        for (String glob : r.paths()) {
            String prefix = glob.replaceAll("/?\\*\\*.*$", "").replaceAll("/\\*.*$", "");
            boolean wildcard = !prefix.equals(glob);
            String sample = wildcard ? SpringModel.joinPath(prefix, "x0x") : glob;
            String rewritten = rewrite(sample.isEmpty() ? "/" : sample, r.filters());
            if (rewritten == null) { notes.add("gateway route " + r.id() + ": filters " + r.filters() + " not simulated; path coverage not checked"); continue; }
            String want = wildcard ? (rewritten.contains("x0x") ? rewritten.substring(0, rewritten.indexOf("x0x")) : null) : rewritten;
            if (want == null) { notes.add("gateway route " + r.id() + ": rewrite drops the variable part; path coverage not checked"); continue; }
            String w = SpringModel.normPath(want.isEmpty() ? "/" : want);
            boolean hit = false;
            for (SpringModel.Endpoint ep : eps) {
                if (ep.unresolved) continue;
                if (wildcard ? (w.equals("/") || ep.path.equals(w) || ep.path.startsWith(w.endsWith("/") ? w : w + "/") || prefixMatches(ep.path, w))
                             : SpringModel.pathMatches(w, ep.path)) { hit = true; break; }
            }
            if (!hit) findings.add(new Finding(Sev.HIGH, "DEFECT", "GATEWAY_ROUTE_NO_ENDPOINT", r.where(), "gateway " + r.gateway().name + " route " + r.id() + " forwards "
                    + glob + " to " + target.name + " as " + w + (wildcard ? "/…" : "") + ", but " + target.name + " has no endpoint under that path: requests get 404",
                    "filters " + r.filters() + "; " + target.name + " endpoints: " + sample(eps), "fix the route's Path predicate or its StripPrefix/RewritePath filter"));
        }
    }

    /** "/api/{}" prefix against an endpoint path with variables: compares segment by segment. */
    private static boolean prefixMatches(String endpoint, String prefix) {
        String[] e = endpoint.split("/"), p = prefix.split("/");
        if (p.length > e.length) return false;
        for (int i = 0; i < p.length; i++) if (!p[i].equals(e[i]) && !e[i].equals("{}") && !p[i].equals("{}")) return false;
        return true;
    }

    private static String sample(List<SpringModel.Endpoint> eps) {
        Set<String> s = new LinkedHashSet<>();
        for (SpringModel.Endpoint e : eps) { s.add(e.verb + " " + e.path); if (s.size() >= 5) break; }
        return s + (eps.size() > 5 ? " …" : "");
    }

    // ------------------------------------------------------------------ analysis

    Map<String, List<Edge>> out(boolean syncOnly) {
        Map<String, List<Edge>> r = new LinkedHashMap<>();
        for (Edge e : edges.values()) if (!syncOnly || e.sync()) r.computeIfAbsent(e.from, k -> new ArrayList<>()).add(e);
        return r;
    }

    private void analyse() {
        // cycles (Tarjan over synchronous edges, then over all edges)
        for (boolean sync : new boolean[] {true, false}) {
            for (List<String> scc : scc(out(sync))) {
                if (scc.size() < 2) continue;
                String cycle = String.join(" → ", scc) + " → " + scc.get(0);
                if (sync) findings.add(new Finding(Sev.MEDIUM, "RISK", "SYNC_CYCLE", scc.get(0), "synchronous call cycle " + cycle
                        + ": a slow or failing service holds threads of the others, which may in turn be waiting on it; failures cascade in both directions",
                        edgeEvidence(scc, true), "break the cycle with an event, a cache or by moving the shared logic; at least bound every call with timeouts and a circuit breaker"));
                else if (findings.stream().noneMatch(f -> f.code().equals("SYNC_CYCLE") && new HashSet<>(scc).containsAll(List.of(f.where()))))
                    notes.add("dependency cycle including asynchronous edges: " + cycle + " (events decouple failures, but a change to the shared contract affects every service in it)");
            }
        }
        // timeouts and circuit breakers on synchronous client edges
        for (Edge e : edges.values()) {
            if (!e.kind.equals("http") || services.get(e.to) == null || services.get(e.to).external && e.resilience.containsKey("note")) continue;
            if (e.resilience.containsKey("note")) continue;
            if (!e.resilience.containsKey("timeout"))
                findings.add(new Finding(Sev.MEDIUM, "RISK", "CALL_WITHOUT_TIMEOUT", e.from + " → " + e.to, e.from + " calls " + e.to + " without a configured connect/read timeout"
                        + (e.clientName == null ? "" : " for client " + e.clientName) + ": the HTTP client's defaults apply, so a slow " + e.to + " can hold " + e.from + "'s request threads",
                        String.join("; ", e.evidence), "set spring.cloud.openfeign.client.config." + (e.clientName == null ? "default" : e.clientName) + ".read-timeout and connect-timeout"));
            if (!e.resilience.containsKey("circuitBreaker"))
                findings.add(new Finding(Sev.LOW, "RISK", "CALL_WITHOUT_CIRCUIT_BREAKER", e.from + " → " + e.to, e.from + " calls " + e.to
                        + " without a circuit breaker: while " + e.to + " is down every request still waits for the timeout", String.join("; ", e.evidence),
                        "enable spring.cloud.openfeign.circuitbreaker.enabled with Resilience4j, or wrap the call with @CircuitBreaker"));
        }
        // timeout budget along chains A → B → C
        Map<String, List<Edge>> sync = out(true);
        for (Edge ab : edges.values()) {
            if (!ab.kind.equals("http") || ab.readTimeoutMs == null) continue;
            for (Edge bc : sync.getOrDefault(ab.to, List.of())) {
                if (!bc.kind.equals("http") || bc.readTimeoutMs == null || bc.to.equals(ab.from)) continue;
                if (ab.readTimeoutMs <= bc.readTimeoutMs)
                    findings.add(new Finding(Sev.MEDIUM, "RISK", "TIMEOUT_BUDGET", ab.from + " → " + ab.to + " → " + bc.to, ab.from + " waits at most " + ab.readTimeoutMs + " ms for " + ab.to
                            + ", but " + ab.to + " itself may wait " + bc.readTimeoutMs + " ms for " + bc.to + ": when " + bc.to + " is slow, " + ab.from + " gives up first and "
                            + ab.to + " keeps working on a request nobody waits for" + (ab.resilience.containsKey("retry") ? " (and a retry from " + ab.from + " doubles the load)" : ""),
                            ab.resilience.get("timeout") + " / " + bc.resilience.get("timeout"), "give each hop a smaller read timeout than its caller's (" + ab.to + "'s calls to " + bc.to + " below " + ab.readTimeoutMs + " ms)"));
            }
        }
        // retries at more than one level of a chain
        for (Edge ab : edges.values()) {
            if (!ab.resilience.containsKey("retry")) continue;
            for (Edge bc : sync.getOrDefault(ab.to, List.of())) if (bc.resilience.containsKey("retry"))
                findings.add(new Finding(Sev.LOW, "RISK", "RETRY_AMPLIFICATION", ab.from + " → " + ab.to + " → " + bc.to, "retries at two levels (" + ab.from + " → " + ab.to + " and "
                        + ab.to + " → " + bc.to + "): one failing call to " + bc.to + " can become attempts(" + ab.from + ") × attempts(" + ab.to + ") requests",
                        ab.resilience.get("retry") + " / " + bc.resilience.get("retry"), "retry at one level only (usually the outermost), with backoff"));
        }
        // shared database
        Map<String, List<String>> byUrl = new LinkedHashMap<>();
        for (Service s : services.values()) {
            if (s.external) continue;
            String url = cfg(s, "spring.datasource.url");
            if (url == null || url.contains("${") || url.contains(":mem:")) continue;
            byUrl.computeIfAbsent(url.replaceAll("[?;].*$", ""), k -> new ArrayList<>()).add(s.name);
        }
        for (Map.Entry<String, List<String>> e : byUrl.entrySet()) if (e.getValue().size() > 1)
            findings.add(new Finding(Sev.MEDIUM, "RISK", "SHARED_DATABASE", String.join(", ", e.getValue()), String.join(" and ", e.getValue())
                    + " use the same database (" + Redactor.clean(e.getKey()) + "): a schema change or a lock in one affects the others, and neither owns the data",
                    "spring.datasource.url", "give each service its own schema, or make one service the owner and let the others call it"));
        // fan-in
        Map<String, Set<String>> callers = new LinkedHashMap<>();
        for (Edge e : edges.values()) if (e.kind.equals("http")) callers.computeIfAbsent(e.to, k -> new LinkedHashSet<>()).add(e.from);
        for (Map.Entry<String, Set<String>> e : callers.entrySet()) if (e.getValue().size() >= 3)
            notes.add(e.getKey() + " is called synchronously by " + e.getValue().size() + " services (" + String.join(", ", e.getValue()) + "): its outages and API changes affect all of them");
        findings.sort((a, b) -> a.sev() != b.sev() ? a.sev().compareTo(b.sev()) : a.where().compareTo(b.where()));
    }

    private String edgeEvidence(List<String> scc, boolean sync) {
        List<String> r = new ArrayList<>();
        for (Edge e : edges.values()) if ((!sync || e.sync()) && scc.contains(e.from) && scc.contains(e.to)) r.add(e.from + " → " + e.to + ": " + String.join("; ", e.evidence));
        return String.join(" | ", r);
    }

    static List<List<String>> scc(Map<String, List<Edge>> g) {
        Map<String, Integer> index = new HashMap<>(), low = new HashMap<>();
        Deque<String> stack = new ArrayDeque<>();
        Set<String> on = new HashSet<>();
        List<List<String>> out = new ArrayList<>();
        int[] counter = {0};
        Set<String> nodes = new LinkedHashSet<>(g.keySet());
        for (List<Edge> l : g.values()) for (Edge e : l) nodes.add(e.to);
        for (String n : nodes) if (!index.containsKey(n)) strong(n, g, index, low, stack, on, out, counter);
        return out;
    }

    private static void strong(String v, Map<String, List<Edge>> g, Map<String, Integer> index, Map<String, Integer> low, Deque<String> stack, Set<String> on,
                               List<List<String>> out, int[] counter) {
        index.put(v, counter[0]);
        low.put(v, counter[0]++);
        stack.push(v);
        on.add(v);
        for (Edge e : g.getOrDefault(v, List.of())) {
            if (!index.containsKey(e.to)) { strong(e.to, g, index, low, stack, on, out, counter); low.put(v, Math.min(low.get(v), low.get(e.to))); }
            else if (on.contains(e.to)) low.put(v, Math.min(low.get(v), index.get(e.to)));
        }
        if (low.get(v).equals(index.get(v))) {
            List<String> c = new ArrayList<>();
            String w;
            do { w = stack.pop(); on.remove(w); c.add(0, w); } while (!w.equals(v));
            out.add(c);
        }
    }

    // ------------------------------------------------------------------ output

    static String mermaidId(String s) { return s.replaceAll("[^A-Za-z0-9_]", "_"); }

    static String mermaidText(String s) { return s.replace("\"", "'").replace("|", "/").replace("<", "‹").replace(">", "›"); }

    String mermaid(Set<String> highlight) {
        StringBuilder b = new StringBuilder("flowchart LR\n");
        for (Service s : services.values())
            b.append("  ").append(mermaidId(s.name)).append(s.external ? "[[\"" : "[\"").append(mermaidText(s.name)).append(s.external ? "\"]]" : "\"]").append('\n');
        for (Edge e : edges.values()) {
            String label = e.kind + (e.labels.isEmpty() ? "" : ": " + (e.labels.size() > 3 ? e.labels.size() + " operations" : String.join(", ", e.labels)));
            b.append("  ").append(mermaidId(e.from)).append(e.sync() ? " -->|\"" : " -.->|\"").append(mermaidText(label)).append("\"| ").append(mermaidId(e.to)).append('\n');
        }
        for (String h : highlight) if (services.containsKey(h)) b.append("  style ").append(mermaidId(h)).append(" stroke-width:3px\n");
        return b.toString();
    }

    Map<String, Object> json() {
        Map<String, Object> o = new LinkedHashMap<>();
        List<Object> svc = new ArrayList<>();
        for (Service s : services.values()) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("name", s.name);
            x.put("external", s.external);
            x.put("module", s.dir == null ? null : TextFiles.rel(root, s.dir));
            x.put("port", s.port);
            svc.add(x);
        }
        o.put("services", svc);
        List<Object> es = new ArrayList<>();
        for (Edge e : edges.values()) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("from", e.from); x.put("to", e.to); x.put("kind", e.kind); x.put("sync", e.sync());
            x.put("operations", new ArrayList<>(e.labels)); x.put("evidence", new ArrayList<>(e.evidence)); x.put("resilience", e.resilience);
            es.add(x);
        }
        o.put("edges", es);
        List<Object> fs = new ArrayList<>();
        for (Finding f : findings) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("severity", f.sev().name()); x.put("kind", f.kind()); x.put("code", f.code()); x.put("location", f.where());
            x.put("message", Redactor.clean(f.message())); x.put("evidence", Redactor.clean(f.evidence())); x.put("fix", f.fix());
            fs.add(x);
        }
        o.put("findings", fs);
        o.put("unresolved", unresolved);
        o.put("notes", new ArrayList<>(notes));
        return o;
    }

    static final String NOTE = "Static graph from source and configuration (placeholder defaults used; profiles, environment variables, service discovery and runtime routing are not evaluated). "
            + "An edge means the code can make the call, not that it happens at runtime; unresolved relationships are listed, not guessed.";

    static int command(Path root, Charset fallback, boolean json, String format, String failOn, PrintStream out) throws IOException {
        if (!JavaIndex.available()) {
            out.println(json ? "{\"available\":false,\"reason\":\"no system Java compiler: run the engine with a JDK, not a JRE\"}"
                    : "Service graph is not available: no system Java compiler (run the engine with a JDK, not a JRE).");
            return 4;
        }
        ServiceGraph g = build(root, fallback);
        String fmt = format == null ? (json ? "json" : "text") : format.toLowerCase(Locale.ROOT);
        switch (fmt) {
            case "mermaid": out.print(g.mermaid(Set.of())); break;
            case "json": {
                Map<String, Object> o = new LinkedHashMap<>();
                o.put("engine", "microservice-guardian " + Guardian.VERSION);
                o.put("kind", "service-graph");
                o.putAll(g.json());
                o.put("mermaid", g.mermaid(Set.of()));
                o.put("note", NOTE);
                out.println(Json.write(o));
                break;
            }
            case "text": g.print(out); break;
            default: throw new IllegalArgumentException("--format must be text, json or mermaid");
        }
        return DataIntel.failCode(failOn, g.findings.stream().map(f -> f.sev().ordinal()).toList());
    }

    private void print(PrintStream o) {
        long internal = services.values().stream().filter(s -> !s.external).count();
        o.println("GUARDIAN SERVICE GRAPH v" + Guardian.VERSION + " | services=" + internal + " external=" + (services.size() - internal) + " edges=" + edges.size()
                + " findings=" + findings.size() + " unresolved=" + unresolved.size());
        o.println();
        o.println("SERVICES");
        for (Service s : services.values()) o.println("  " + s.name + (s.external ? " (external)" : "  " + TextFiles.rel(root, s.dir) + (s.port == null ? "" : " port=" + s.port)));
        o.println();
        o.println("EDGES (→ synchronous, ⇢ asynchronous)");
        for (Edge e : edges.values()) {
            o.println("  " + e.from + (e.sync() ? " → " : " ⇢ ") + e.to + "  [" + e.kind + "]");
            for (String l : e.labels) o.println("      " + l);
            for (String ev : e.evidence) o.println("      evidence: " + Redactor.shorten(Redactor.clean(ev), 300));
            for (Map.Entry<String, String> r : e.resilience.entrySet()) o.println("      " + r.getKey() + ": " + r.getValue());
        }
        int i = 0;
        for (Finding f : findings) {
            if (i == 0) { o.println(); o.println("FINDINGS"); }
            o.println("[" + (++i) + "] " + f.sev() + " " + f.kind() + " " + f.code() + "  " + f.where());
            o.println("    " + Redactor.clean(f.message()));
            o.println("    evidence: " + Redactor.shorten(Redactor.clean(f.evidence()), 400));
            o.println("    fix: " + f.fix());
        }
        if (!unresolved.isEmpty()) { o.println(); o.println("UNRESOLVED (not guessed)"); for (String u : unresolved) o.println("  - " + Redactor.clean(u)); }
        if (!notes.isEmpty()) { o.println(); o.println("NOTES"); for (String n : notes) o.println("  - " + n); }
        o.println();
        o.println(NOTE);
    }
}
