package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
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
 * Change impact across services. With {@code --base <dir>} (an older checkout of the same system) it diffs endpoints,
 * request/response DTOs, event payloads, configuration keys, method bodies and the service graph, and classifies each
 * change as BREAKING, POTENTIALLY_BREAKING, COMPATIBLE or CHANGED. With {@code --changed a,b} it starts from named methods,
 * types, files, endpoints, topics or configuration keys. Changed methods are followed up the call graph to entry points
 * (endpoints, listeners, schedulers), across services through the HTTP clients that call those endpoints, and to
 * consumers of the events they publish. Static: reflection, dynamic dispatch on untyped receivers and runtime wiring are
 * not followed, and the output says so.
 */
final class Impact {
    enum Cls { BREAKING, POTENTIALLY_BREAKING, COMPATIBLE, CHANGED }

    record Change(Cls cls, String code, String where, String message, List<String> affected) {}

    static final class Model {
        final Path root;
        final JavaIndex ix;
        final SpringModel sm;
        final ServiceGraph g;
        final Map<String, JavaIndex.Type> types = new LinkedHashMap<>();             // fqn (outer-qualified) -> type
        final Map<String, SpringModel.Endpoint> endpoints = new LinkedHashMap<>();   // service|VERB|path -> server endpoint
        final Map<String, List<Object[]>> callIndex = new HashMap<>();               // method name -> {caller Method, Call}

        Model(Path root, Charset cs) throws IOException {
            this.root = root;
            ix = JavaIndex.load(root, cs);
            sm = SpringModel.load(root, cs);
            sm.finishModules();
            g = ServiceGraph.build(root, ix, sm);
            for (JavaIndex.Type t : ix.types) if (!t.test) types.putIfAbsent(key(t), t);
            for (SpringModel.TypeInfo t : sm.types()) {
                if (!"server".equals(t.role)) continue;
                ServiceGraph.Service s = g.serviceOf(t.module.dir);
                if (s == null) continue;
                for (SpringModel.Endpoint e : sm.endpoints(t)) if (!e.unresolved) endpoints.putIfAbsent(s.name + "|" + e.verb + "|" + e.path, e);
            }
            for (JavaIndex.Type t : ix.types) {
                if (t.test) continue;
                for (JavaIndex.Method m : t.methods) for (JavaIndex.Call c : m.calls) callIndex.computeIfAbsent(c.name, k -> new ArrayList<>()).add(new Object[] {m, c});
            }
        }

        String service(JavaIndex.Type t) { ServiceGraph.Service s = g.serviceOf(t.module); return s == null ? TextFiles.rel(root, t.module) + " (library)" : s.name; }
    }

    static String key(JavaIndex.Type t) {
        StringBuilder n = new StringBuilder(t.name);
        for (JavaIndex.Type o = t.outer; o != null; o = o.outer) n.insert(0, o.name + ".");
        return (t.pkg.isEmpty() ? "" : t.pkg + ".") + n;
    }

    static String sig(JavaIndex.Method m) {
        List<String> p = new ArrayList<>();
        for (JavaIndex.Param x : m.params) p.add(JavaIndex.stripGenerics(x.type));
        return m.name + "(" + String.join(",", p) + ")";
    }

    /** JSON-visible properties of a DTO: non-static fields and record components, named by @JsonProperty when present. */
    static Map<String, JavaIndex.Field> props(JavaIndex.Type t) {
        Map<String, JavaIndex.Field> r = new LinkedHashMap<>();
        for (JavaIndex.Field f : t.fields) {
            if (f.isStatic || f.isTransient || f.ann("JsonIgnore") != null) continue;
            r.put(jsonName(f.name, f.ann("JsonProperty")), f);
        }
        if (t.kind.equals("record")) for (JavaIndex.Method m : t.methods) if (m.constructor) for (JavaIndex.Param p : m.params) {
            JavaIndex.Field f = new JavaIndex.Field();
            f.name = p.name; f.type = p.type; f.elementType = p.elementType; f.line = m.line;
            f.anns.putAll(p.anns);
            r.putIfAbsent(jsonName(p.name, p.anns.get("JsonProperty")), f);
        }
        return r;
    }

    private static String jsonName(String name, JavaIndex.Ann jp) {
        if (jp == null || !jp.has("value")) return name;
        String v = jp.args().get("value").toString();
        return v.startsWith("\"") && v.endsWith("\"") ? v.substring(1, v.length() - 1) : name;
    }

    static final Set<String> REQUIRED_ANNS = Set.of("NotNull", "NotBlank", "NotEmpty", "Positive", "PositiveOrZero", "Negative", "NegativeOrZero");

    private final Model cur, base;
    private final List<Change> changes = new ArrayList<>();
    private final List<String> paths = new ArrayList<>();
    private final Map<String, Set<String>> affected = new LinkedHashMap<>();   // service -> reasons
    private final Set<String> notes = new LinkedHashSet<>();
    private final Set<JavaIndex.Method> seeds = new LinkedHashSet<>();

    private Impact(Model cur, Model base) { this.cur = cur; this.base = base; }

    private void add(Cls c, String code, String where, String message, List<String> aff) {
        changes.add(new Change(c, code, where, message, aff));
    }

    private void affect(String service, String reason) { affected.computeIfAbsent(service, k -> new LinkedHashSet<>()).add(reason); }

    // ------------------------------------------------------------------ DTO roles in the current model

    /** type key -> roles: "response of S VERB path", "request of …", "event on kafka:topic". Nested DTO fields inherit roles. */
    private Map<String, Set<String>> dtoRoles(Model m) {
        Map<String, Set<String>> roles = new LinkedHashMap<>();
        for (Map.Entry<String, SpringModel.Endpoint> e : m.endpoints.entrySet()) {
            SpringModel.Endpoint ep = e.getValue();
            String label = e.getKey().replace('|', ' ');
            role(m, roles, ep.op.ret, "response of " + label, ep.module.dir, 0);
            role(m, roles, ep.op.body, "request of " + label, ep.module.dir, 0);
        }
        for (DataIntel.Endpoint d : m.g.di.endpoints) if (d.payloadType() != null)
            role(m, roles, d.payloadType(), "event on " + d.broker() + ":" + d.destination() + " (" + d.role() + " " + d.loc() + ")", d.module(), 0);
        return roles;
    }

    private void role(Model m, Map<String, Set<String>> roles, String type, String label, Path module, int depth) {
        if (type == null || depth > 3) return;
        String el = JavaIndex.elementOfText(type);
        String simple = JavaIndex.stripGenerics(el == null ? type : el);
        if (simple.equals("ResponseEntity") || simple.equals("Optional") || simple.equals("Mono") || simple.equals("Flux")) {
            int lt = type.indexOf('<');
            if (lt > 0) role(m, roles, type.substring(lt + 1, type.lastIndexOf('>')), label, module, depth);
            return;
        }
        JavaIndex.Type t = m.ix.type(simple, module);
        if (t == null || t.kind.equals("enum") || t.kind.equals("interface")) return;
        if (!roles.computeIfAbsent(key(t), k -> new LinkedHashSet<>()).add(label)) return;
        for (JavaIndex.Field f : props(t).values()) role(m, roles, f.type, label, t.module, depth + 1);
    }

    // ------------------------------------------------------------------ diff against a base checkout

    private void diff() {
        endpointsDiff();
        dtoDiff();
        methodDiff();
        configDiff();
        graphDiff();
    }

    private List<String> callersOf(Model m, String service, SpringModel.Endpoint ep) {
        List<String> r = new ArrayList<>();
        for (ServiceGraph.Link l : m.g.links) if (l.target().equals(service) && ep.op.display().equals(l.server()) && ep.op.where().equals(l.serverLoc()))
            r.add(l.caller() + " via " + l.client() + " (call at " + l.callerSite() + ")");
        return r;
    }

    private void endpointsDiff() {
        for (Map.Entry<String, SpringModel.Endpoint> e : base.endpoints.entrySet()) {
            String[] k = e.getKey().split("\\|", 3);
            SpringModel.Endpoint old = e.getValue();
            SpringModel.Endpoint now = cur.endpoints.get(e.getKey());
            if (now != null) {
                Set<String> added = new LinkedHashSet<>(now.op.required);
                added.removeAll(old.op.required);
                if (!added.isEmpty()) {
                    List<String> callers = callersOf(cur, k[0], now);
                    callers.forEach(c -> affect(c.substring(0, c.indexOf(' ')), "sends no " + added + " to " + k[1] + " " + k[2]));
                    add(callers.isEmpty() ? Cls.POTENTIALLY_BREAKING : Cls.BREAKING, "REQUIRED_PARAMETER_ADDED", now.op.where(), k[0] + " " + k[1] + " " + k[2] + " now requires "
                            + added + ": callers that do not send it get 400 Bad Request", callers.isEmpty() ? List.of("no caller in the scan; external callers are not visible") : callers);
                }
                continue;
            }
            String sameVerbElsewhere = null, otherVerb = null;
            for (String ck : cur.endpoints.keySet()) {
                String[] c = ck.split("\\|", 3);
                if (c[0].equals(k[0]) && c[2].equals(k[2]) && !c[1].equals(k[1])) otherVerb = c[1];
                if (c[0].equals(k[0]) && c[1].equals(k[1]) && cur.endpoints.get(ck).op.display().equals(old.op.display())) sameVerbElsewhere = c[2];
            }
            List<String> callers = new ArrayList<>(callersOf(base, k[0], old));
            for (String c : callers) affect(c.substring(0, c.indexOf(' ')), "calls " + k[1] + " " + k[2] + ", which " + k[0] + " no longer serves");
            String what = otherVerb != null ? "now answers " + otherVerb + " instead of " + k[1] + " (405 Method Not Allowed for old callers)"
                    : sameVerbElsewhere != null ? "moved to " + sameVerbElsewhere + " (404 Not Found for old callers)" : "was removed (404 Not Found for callers)";
            add(callers.isEmpty() ? Cls.POTENTIALLY_BREAKING : Cls.BREAKING, otherVerb != null ? "ENDPOINT_METHOD_CHANGED" : "ENDPOINT_REMOVED",
                    old.op.display() + " (base " + old.op.where() + ")", k[0] + " " + k[1] + " " + k[2] + " " + what,
                    callers.isEmpty() ? List.of("no caller in the scan; browsers, gateways and other systems are not visible") : callers);
        }
        for (Map.Entry<String, SpringModel.Endpoint> e : cur.endpoints.entrySet())
            if (!base.endpoints.containsKey(e.getKey())) add(Cls.COMPATIBLE, "ENDPOINT_ADDED", e.getValue().op.where(), e.getKey().replace('|', ' ') + " is new", List.of());
    }

    private void dtoDiff() {
        Map<String, Set<String>> roles = dtoRoles(cur), baseRoles = dtoRoles(base);
        Set<String> keys = new LinkedHashSet<>(roles.keySet());
        keys.addAll(baseRoles.keySet());
        for (String k : keys) {
            JavaIndex.Type now = cur.types.get(k), old = base.types.get(k);
            if (now == null || old == null) continue;
            Set<String> r = new LinkedHashSet<>(roles.getOrDefault(k, Set.of()));
            r.addAll(baseRoles.getOrDefault(k, Set.of()));
            Map<String, JavaIndex.Field> np = props(now), op = props(old);
            boolean response = r.stream().anyMatch(x -> x.startsWith("response")), request = r.stream().anyMatch(x -> x.startsWith("request")),
                    event = r.stream().anyMatch(x -> x.startsWith("event"));
            List<String> consumers = consumers(r);
            int before = changes.size();
            for (Map.Entry<String, JavaIndex.Field> f : op.entrySet()) {
                JavaIndex.Field nf = np.get(f.getKey());
                if (nf == null) {
                    if (response || event) add(Cls.BREAKING, "FIELD_REMOVED", now.loc(), now.name + "." + f.getKey() + " was removed; consumers of " + roleText(r)
                            + " still read it and get null (or fail if they require it)", consumers);
                    if (request) add(Cls.POTENTIALLY_BREAKING, "REQUEST_FIELD_REMOVED", now.loc(), now.name + "." + f.getKey() + " was removed from a request body; callers that still send it "
                            + "are rejected only if the server fails on unknown properties", consumers);
                } else if (!JavaIndex.stripGenerics(nf.type).equals(JavaIndex.stripGenerics(f.getValue().type)) || !String.valueOf(nf.elementType).equals(String.valueOf(f.getValue().elementType))) {
                    add(Cls.BREAKING, "FIELD_TYPE_CHANGED", now.file + ":" + nf.line, now.name + "." + f.getKey() + " changed from " + f.getValue().type + " to " + nf.type
                            + " in " + roleText(r) + ": JSON written with one type may not parse as the other", consumers);
                }
            }
            for (Map.Entry<String, JavaIndex.Field> f : np.entrySet()) {
                if (op.containsKey(f.getKey())) continue;
                boolean required = f.getValue().anns.keySet().stream().anyMatch(REQUIRED_ANNS::contains);
                if (request && required) add(Cls.BREAKING, "REQUIRED_FIELD_ADDED", now.file + ":" + f.getValue().line, now.name + "." + f.getKey() + " was added with a validation constraint "
                        + "to a request body: callers built against the old DTO do not send it and get 400 Bad Request", consumers);
                else add(Cls.COMPATIBLE, "FIELD_ADDED", now.file + ":" + f.getValue().line, now.name + "." + f.getKey() + " was added to " + roleText(r)
                        + " (compatible unless a consumer rejects unknown properties)", List.of());
            }
            boolean incompatible = changes.subList(before, changes.size()).stream().anyMatch(c -> c.cls() != Cls.COMPATIBLE);
            if (!incompatible) continue;
            for (String c : consumers) affect(c.substring(0, c.indexOf(' ') < 0 ? c.length() : c.indexOf(' ')), "uses the changed " + now.name);
            if (cur.g.serviceOf(now.module) == null && (response || request || event))
                notes.add(now.name + " is in a shared library (" + TextFiles.rel(cur.root, now.module) + "): its changes reach a service when that service is rebuilt with the new version; until all are redeployed, old and new versions talk to each other, so deploy order matters");
        }
    }

    private static String roleText(Set<String> roles) {
        List<String> l = new ArrayList<>(roles);
        return l.size() <= 2 ? String.join(" and ", l) : l.get(0) + " and " + (l.size() - 1) + " more";
    }

    /** Services that consume what a DTO is used for: callers of the endpoints, consumers of the events. */
    private List<String> consumers(Set<String> roles) {
        Set<String> r = new LinkedHashSet<>();
        for (String role : roles) {
            if (role.startsWith("response of ") || role.startsWith("request of ")) {
                String[] k = role.substring(role.indexOf(" of ") + 4).split(" ", 3);
                if (k.length < 3) continue;
                SpringModel.Endpoint ep = cur.endpoints.get(k[0] + "|" + k[1] + "|" + k[2]);
                if (ep != null) r.addAll(callersOf(cur, k[0], ep));
                else if (base != null && (ep = base.endpoints.get(k[0] + "|" + k[1] + "|" + k[2])) != null) r.addAll(callersOf(base, k[0], ep));
            } else if (role.startsWith("event on ")) {
                String dest = role.substring(9, role.indexOf(" (")).replaceFirst("^\\w+:", "");
                for (DataIntel.Endpoint d : cur.g.di.endpoints) if (d.role().equals("consumer") && d.destination().equals(dest)) {
                    ServiceGraph.Service s = cur.g.serviceOf(d.module());
                    r.add((s == null ? "library" : s.name) + " consumes " + dest + " at " + d.loc());
                }
            }
        }
        return new ArrayList<>(r);
    }

    private void methodDiff() {
        for (Map.Entry<String, JavaIndex.Type> e : cur.types.entrySet()) {
            JavaIndex.Type now = e.getValue(), old = base.types.get(e.getKey());
            if (old == null) { add(Cls.CHANGED, "TYPE_ADDED", now.loc(), key(now) + " is new", List.of()); continue; }
            Map<String, JavaIndex.Method> om = new LinkedHashMap<>();
            for (JavaIndex.Method m : old.methods) om.putIfAbsent(sig(m), m);
            for (JavaIndex.Method m : now.methods) {
                JavaIndex.Method o = om.remove(sig(m));
                if (o == null) continue;
                String a = m.tree == null ? "" : m.tree.toString(), b = o.tree == null ? "" : o.tree.toString();
                if (!a.equals(b)) {
                    seeds.add(m);
                    add(Cls.CHANGED, "METHOD_CHANGED", m.loc(), cur.service(now) + " " + now.name + "." + sig(m) + " changed", List.of());
                }
            }
            for (JavaIndex.Method gone : om.values()) {
                List<String> still = new ArrayList<>();
                for (Object[] x : cur.callIndex.getOrDefault(gone.name, List.of())) {
                    JavaIndex.Method caller = (JavaIndex.Method) x[0];
                    JavaIndex.Call c = (JavaIndex.Call) x[1];
                    if (c.args.size() == gone.params.size() && targets(cur, caller, c, now)) still.add(caller.owner.file + ":" + c.line);
                }
                add(still.isEmpty() ? Cls.CHANGED : Cls.BREAKING, "METHOD_REMOVED", now.loc() + " (base " + gone.loc() + ")", key(now) + "." + sig(gone) + " was removed"
                        + (still.isEmpty() ? "" : ", but it is still called: the build breaks"), still);
            }
        }
        for (Map.Entry<String, JavaIndex.Type> e : base.types.entrySet())
            if (!cur.types.containsKey(e.getKey())) add(Cls.CHANGED, "TYPE_REMOVED", "base " + e.getValue().loc(), e.getKey() + " was removed", List.of());
    }

    private static final Pattern VALUE_KEY = Pattern.compile("\\$\\{([^}:]+)(:[^}]*)?}");

    private void configDiff() {
        for (ServiceGraph.Service s : cur.g.services.values()) {
            if (s.external || s.dir == null) continue;
            JavaIndex.ModuleConfig now = config(cur, s.dir), old = null;
            Path rel = cur.root.relativize(s.dir);
            Path baseDir = base.root.resolve(rel).toAbsolutePath().normalize();
            old = config(base, baseDir);
            if (now == null || old == null) continue;
            int changed = 0;
            for (Map.Entry<String, String> e : old.props.entrySet()) {
                String nv = now.get(e.getKey());
                if (nv == null) {
                    List<String> refs = references(s, e.getKey());
                    add(refs.isEmpty() ? Cls.CHANGED : Cls.BREAKING, "CONFIG_KEY_REMOVED", s.name + " " + TextFiles.rel(cur.root, s.dir), e.getKey() + " was removed from " + s.name + "'s configuration"
                            + (refs.isEmpty() ? "" : " but is still read without a default: startup fails with \"Could not resolve placeholder\" unless an environment variable or profile sets it"), refs);
                    if (!refs.isEmpty()) affect(s.name, "reads removed key " + e.getKey());
                } else if (!nv.equals(e.getValue()) && changed++ < 30) {
                    add(Cls.CHANGED, "CONFIG_VALUE_CHANGED", now.where.getOrDefault(Claims.canonicalKey(e.getKey()), s.name), s.name + ": " + e.getKey() + " changed from "
                            + Redactor.clean(e.getValue()) + " to " + Redactor.clean(nv), List.of());
                }
            }
        }
    }

    private static JavaIndex.ModuleConfig config(Model m, Path dir) {
        for (Map.Entry<Path, JavaIndex.ModuleConfig> e : m.ix.configs.entrySet()) if (e.getKey().toAbsolutePath().normalize().equals(dir.toAbsolutePath().normalize())) return e.getValue();
        return null;
    }

    /** Code of the service (and library modules) that reads the key through @Value without a default. */
    private List<String> references(ServiceGraph.Service s, String key) {
        List<String> r = new ArrayList<>();
        String want = Claims.canonicalKey(key);
        for (JavaIndex.Type t : cur.ix.types) {
            if (t.test) continue;
            ServiceGraph.Service owner = cur.g.serviceOf(t.module);
            if (owner != null && owner != s) continue;
            List<JavaIndex.Ann> anns = new ArrayList<>();
            for (JavaIndex.Field f : t.fields) if (f.ann("Value") != null) anns.add(f.ann("Value"));
            for (JavaIndex.Method m : t.methods) { if (m.ann("Value") != null) anns.add(m.ann("Value")); for (JavaIndex.Param p : m.params) if (p.anns.get("Value") != null) anns.add(p.anns.get("Value")); }
            for (JavaIndex.Ann a : anns) {
                String v = cur.ix.string(a.args().get("value"), t);
                if (v == null) continue;
                Matcher m = VALUE_KEY.matcher(v);
                while (m.find()) if (m.group(2) == null && Claims.canonicalKey(m.group(1)).equals(want)) r.add(t.file + ":" + a.line());
            }
        }
        return r;
    }

    private void graphDiff() {
        Set<String> now = new LinkedHashSet<>(), old = new LinkedHashSet<>();
        for (ServiceGraph.Edge e : cur.g.edges.values()) now.add(e.from + " " + (e.sync() ? "→" : "⇢") + " " + e.to + " [" + e.kind + "]");
        for (ServiceGraph.Edge e : base.g.edges.values()) old.add(e.from + " " + (e.sync() ? "→" : "⇢") + " " + e.to + " [" + e.kind + "]");
        for (String e : old) if (!now.contains(e)) {
            boolean async = e.contains("⇢");
            add(async ? Cls.BREAKING : Cls.CHANGED, "DEPENDENCY_REMOVED", e, "the dependency " + e + " no longer exists"
                    + (async ? ": its consumer no longer receives these events (renamed topic or removed producer?)" : ""), List.of());
        }
        for (String e : now) if (!old.contains(e)) add(Cls.CHANGED, "DEPENDENCY_ADDED", e, "new dependency " + e, List.of());
        Set<String> baseFindings = new HashSet<>();
        for (ServiceGraph.Finding f : base.g.findings) baseFindings.add(f.code() + "|" + f.where());
        for (ServiceGraph.Finding f : cur.g.findings) if (!baseFindings.contains(f.code() + "|" + f.where()))
            add(f.kind().equals("DEFECT") ? Cls.BREAKING : Cls.POTENTIALLY_BREAKING, "NEW_" + f.code(), f.where(), f.message(), List.of(f.evidence()));
    }

    // ------------------------------------------------------------------ seeds from --changed

    private void seedsFrom(String spec) {
        for (String raw : spec.split(",")) {
            String s = raw.strip();
            if (s.isEmpty()) continue;
            int before = seeds.size();
            Matcher ep = Pattern.compile("(?i)^(GET|POST|PUT|DELETE|PATCH)\\s+(/\\S*)$").matcher(s);
            if (ep.matches()) {
                String path = SpringModel.normPath(ep.group(2));
                for (Map.Entry<String, SpringModel.Endpoint> e : cur.endpoints.entrySet()) {
                    String[] k = e.getKey().split("\\|", 3);
                    if (k[1].equalsIgnoreCase(ep.group(1)) && SpringModel.pathMatches(path, k[2]))
                        for (JavaIndex.Method m : methodsOf(e.getValue().op.owner.name, e.getValue().op.method)) seeds.add(m);
                }
            } else if (s.startsWith("topic:") || s.startsWith("queue:")) {
                String dest = s.substring(s.indexOf(':') + 1);
                boolean any = false;
                for (DataIntel.Endpoint d : cur.g.di.endpoints) if (d.destination().equals(dest)) {
                    any = true;
                    ServiceGraph.Service sv = cur.g.serviceOf(d.module());
                    affect(sv == null ? "library" : sv.name, (d.role().equals("producer") ? "publishes " : "consumes ") + dest + " at " + d.loc());
                    if (d.role().equals("consumer")) seeds.add(d.method());
                }
                if (!any) notes.add("no producer or consumer of " + dest + " in the scan");
                continue;
            } else if (s.endsWith(".java") || s.contains("/") || s.contains("\\")) {
                String norm = s.replace('\\', '/');
                for (JavaIndex.Type t : cur.ix.types) if (!t.test && (t.file.equals(norm) || t.file.endsWith("/" + norm) || norm.endsWith("/" + t.file))) seeds.addAll(t.methods);
            } else if (s.matches("[A-Z][\\w$]*\\.[a-z_$][\\w$]*(\\(\\))?")) {
                String[] p = s.replace("()", "").split("\\.");
                seeds.addAll(methodsOf(p[0], p[1]));
            } else if (s.matches("[A-Z][\\w$]*")) {
                boolean found = false;
                for (JavaIndex.Type t : cur.ix.types) if (!t.test && t.name.equals(s)) {
                    found = true;
                    seeds.addAll(t.methods);
                    Set<String> r = dtoRoles(cur).get(key(t));
                    if (r != null) {
                        add(Cls.CHANGED, "DTO_IN_USE", t.loc(), t.name + " is " + roleText(r), consumers(r));
                        for (String c : consumers(r)) affect(c.substring(0, c.indexOf(' ')), "uses " + t.name);
                    }
                }
                if (!found) notes.add("--changed " + s + ": no such type in the scan");
                continue;
            } else if (s.matches("[a-z][\\w.\\[\\]-]*")) {
                for (ServiceGraph.Service sv : cur.g.services.values()) {
                    if (sv.external) continue;
                    List<String> refs = references(sv, s);
                    for (String r : refs) affect(sv.name, "reads " + s + " at " + r);
                }
                notes.add("configuration key " + s + ": readers through @Value are listed; @ConfigurationProperties binding and Environment lookups are not followed");
                continue;
            }
            if (seeds.size() == before) notes.add("--changed " + s + ": nothing in the scan matches it");
        }
    }

    private List<JavaIndex.Method> methodsOf(String type, String name) {
        List<JavaIndex.Method> r = new ArrayList<>();
        for (JavaIndex.Type t : cur.ix.types) if (!t.test && t.name.equals(type)) r.addAll(t.methods(name));
        return r;
    }

    // ------------------------------------------------------------------ propagation

    private static Set<String> names(Model m, JavaIndex.Type t) {
        Set<String> r = new LinkedHashSet<>();
        Deque<JavaIndex.Type> q = new ArrayDeque<>();
        q.add(t);
        while (!q.isEmpty() && r.size() < 20) {
            JavaIndex.Type x = q.poll();
            if (!r.add(x.name)) continue;
            for (String i : x.interfaces) { JavaIndex.Type it = m.ix.type(i, x.module); if (it != null) q.add(it); else r.add(i); }
            if (x.superclass != null) { JavaIndex.Type st = m.ix.type(x.superclass, x.module); if (st != null) q.add(st); }
        }
        return r;
    }

    /** Does this call reach a method of the target type (directly, through `this`, or through a supertype it implements)? */
    private static boolean targets(Model m, JavaIndex.Method caller, JavaIndex.Call c, JavaIndex.Type target) {
        if (c.receiver == null || c.receiver.equals("this")) return caller.owner == target || m.ix.extendsOrImplements(caller.owner, target.name, 0);
        String rt = JavaIndex.receiverType(caller, c);
        return rt != null && names(m, target).contains(rt);
    }

    private static boolean entry(JavaIndex.Method m) {
        for (String a : List.of("GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping", "KafkaListener", "KafkaHandler",
                "RabbitListener", "RabbitHandler", "Scheduled", "EventListener", "TransactionalEventListener", "JmsListener", "StreamListener")) if (m.ann(a) != null) return true;
        return false;
    }

    private String label(JavaIndex.Method m) {
        String s = cur.service(m.owner) + " " + m.owner.name + "." + m.name + "()";
        for (Map.Entry<String, SpringModel.Endpoint> e : cur.endpoints.entrySet())
            if (e.getValue().op.owner.name.equals(m.owner.name) && e.getValue().op.method.equals(m.name) && e.getValue().op.file.equals(m.owner.file))
                return s + " [" + e.getKey().split("\\|", 2)[1].replace('|', ' ') + "]";
        for (String a : List.of("KafkaListener", "RabbitListener", "Scheduled", "EventListener", "TransactionalEventListener")) if (m.ann(a) != null) return s + " [@" + a + "]";
        return s;
    }

    private void propagate() {
        int pathCount = 0;
        for (JavaIndex.Method seed : seeds) {
            affect(cur.service(seed.owner), "changed: " + seed.owner.name + "." + seed.name + "()");
            Deque<List<JavaIndex.Method>> q = new ArrayDeque<>();
            q.add(List.of(seed));
            Set<JavaIndex.Method> seen = new HashSet<>();
            while (!q.isEmpty() && pathCount < 200) {
                List<JavaIndex.Method> p = q.poll();
                JavaIndex.Method m = p.get(p.size() - 1);
                if (!seen.add(m) || p.size() > 12) continue;
                List<JavaIndex.Method> next = new ArrayList<>();
                for (Object[] x : cur.callIndex.getOrDefault(m.name, List.of())) {
                    JavaIndex.Method caller = (JavaIndex.Method) x[0];
                    JavaIndex.Call c = (JavaIndex.Call) x[1];
                    if (caller != m && c.args.size() == m.params.size() && targets(cur, caller, c, m.owner)) next.add(caller);
                }
                // across services: an endpoint reached here is called through HTTP clients of other services
                for (Map.Entry<String, SpringModel.Endpoint> e : cur.endpoints.entrySet()) {
                    SpringModel.Endpoint ep = e.getValue();
                    if (!ep.op.owner.name.equals(m.owner.name) || !ep.op.method.equals(m.name) || !ep.op.file.equals(m.owner.file)) continue;
                    String svc = e.getKey().substring(0, e.getKey().indexOf('|'));
                    for (ServiceGraph.Link l : cur.g.links) {
                        if (!l.target().equals(svc) || !ep.op.display().equals(l.server())) continue;
                        String clientType = l.client().substring(0, l.client().indexOf('.')), clientMethod = l.client().substring(l.client().indexOf('.') + 1).replace("()", "");
                        for (JavaIndex.Method cm : methodsOf(clientType, clientMethod)) {
                            for (Object[] x : cur.callIndex.getOrDefault(clientMethod, List.of())) {
                                JavaIndex.Method caller = (JavaIndex.Method) x[0];
                                ServiceGraph.Service cs = cur.g.serviceOf(caller.owner.module);
                                if (cs != null && !cs.name.equals(l.caller())) continue;
                                if (targets(cur, caller, (JavaIndex.Call) x[1], cm.owner)) {
                                    affect(l.caller(), "calls " + e.getKey().split("\\|", 2)[1].replace('|', ' ') + " of " + svc + " through " + l.client() + " at " + caller.owner.file + ":" + ((JavaIndex.Call) x[1]).line);
                                    next.add(caller);
                                }
                            }
                        }
                    }
                }
                // events published here reach their consumers
                for (DataIntel.Endpoint d : cur.g.di.endpoints) {
                    if (!d.role().equals("producer") || d.method() != m) continue;
                    for (DataIntel.Endpoint c : cur.g.di.endpoints) if (c.role().equals("consumer") && c.destination().equals(d.destination()) && c.broker().equals(d.broker())) {
                        ServiceGraph.Service cs = cur.g.serviceOf(c.module());
                        affect(cs == null ? "library" : cs.name, "consumes " + d.destination() + " published by " + m.owner.name + "." + m.name + "() at " + c.loc());
                        if (pathCount < 200) { paths.add(chain(p) + " ⇢ " + d.broker() + ":" + d.destination() + " ⇢ " + label(c.method())); pathCount++; }
                    }
                }
                if (next.isEmpty() || entry(m) && next.stream().allMatch(seen::contains)) {
                    if (p.size() > 1 || entry(m)) { paths.add(chain(p)); pathCount++; }
                    continue;
                }
                for (JavaIndex.Method n : next) if (!p.contains(n)) { List<JavaIndex.Method> np = new ArrayList<>(p); np.add(n); q.add(np); }
            }
        }
        if (!seeds.isEmpty()) notes.add("callers are matched by method name, argument count and the declared type of the receiver: calls through reflection, lambdas on untyped values, "
                + "Spring events and dynamically chosen beans are not followed");
    }

    private String chain(List<JavaIndex.Method> p) {
        List<String> s = new ArrayList<>();
        for (JavaIndex.Method m : p) s.add(label(m));
        return String.join(" ← ", s);
    }

    // ------------------------------------------------------------------ command

    static int command(Path root, String baseDir, String changed, Charset fallback, boolean json, String format, String failOn, PrintStream out) throws IOException {
        if (!JavaIndex.available()) {
            out.println(json ? "{\"available\":false,\"reason\":\"no system Java compiler: run the engine with a JDK, not a JRE\"}"
                    : "Impact analysis is not available: no system Java compiler (run the engine with a JDK, not a JRE).");
            return 4;
        }
        if (baseDir == null && changed == null) throw new IllegalArgumentException("impact needs --base <older checkout> and/or --changed <items>");
        Model cur = new Model(root, fallback);
        Model base = null;
        if (baseDir != null) {
            Path b = Path.of(baseDir).toAbsolutePath().normalize();
            if (!Files.isDirectory(b)) throw new IllegalArgumentException("--base is not a directory: " + baseDir);
            base = new Model(b, fallback);
        }
        Impact im = new Impact(cur, base);
        if (base != null) im.diff();
        if (changed != null) im.seedsFrom(changed);
        im.propagate();
        im.changes.sort((a, b) -> a.cls().compareTo(b.cls()));
        int breaking = (int) im.changes.stream().filter(c -> c.cls() == Cls.BREAKING).count();
        String fmt = format == null ? (json ? "json" : "text") : format.toLowerCase(Locale.ROOT);
        switch (fmt) {
            case "mermaid": out.print(cur.g.mermaid(im.affected.keySet())); break;
            case "json": out.println(Json.write(im.json())); break;
            case "text": im.print(out); break;
            default: throw new IllegalArgumentException("--format must be text, json or mermaid");
        }
        if (failOn == null) return 0;
        if (failOn.equalsIgnoreCase("breaking")) return breaking > 0 ? 1 : 0;
        if (failOn.equalsIgnoreCase("potentially-breaking")) return im.changes.stream().anyMatch(c -> c.cls() == Cls.BREAKING || c.cls() == Cls.POTENTIALLY_BREAKING) ? 1 : 0;
        throw new IllegalArgumentException("--fail-on must be breaking or potentially-breaking");
    }

    static final String NOTE = "Static impact analysis: endpoints, DTOs, events and configuration are compared as source; callers are found by name, argument count and declared "
            + "receiver type. Consumers outside the scan (browsers, other systems), reflection, profiles and environment variables are not visible. BREAKING means a known consumer "
            + "is affected by the change as written; confirm with the consumer's contract tests.";

    private Map<String, Object> json() {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("engine", "microservice-guardian " + Guardian.VERSION);
        o.put("kind", "impact-analysis");
        o.put("base", base == null ? null : base.root.toString());
        Map<String, Integer> totals = new LinkedHashMap<>();
        for (Cls c : Cls.values()) totals.put(c.name(), (int) changes.stream().filter(x -> x.cls() == c).count());
        o.put("totals", totals);
        List<Object> cs = new ArrayList<>();
        for (Change c : changes) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("class", c.cls().name()); x.put("code", c.code()); x.put("location", c.where()); x.put("message", Redactor.clean(c.message())); x.put("affected", c.affected());
            cs.add(x);
        }
        o.put("changes", cs);
        Map<String, Object> aff = new LinkedHashMap<>();
        for (Map.Entry<String, Set<String>> e : affected.entrySet()) aff.put(e.getKey(), new ArrayList<>(e.getValue()));
        o.put("affectedServices", aff);
        o.put("impactPaths", paths);
        o.put("mermaid", cur.g.mermaid(affected.keySet()));
        o.put("notes", new ArrayList<>(notes));
        o.put("note", NOTE);
        return o;
    }

    private void print(PrintStream o) {
        Map<Cls, Long> n = new LinkedHashMap<>();
        for (Cls c : Cls.values()) n.put(c, changes.stream().filter(x -> x.cls() == c).count());
        o.println("GUARDIAN IMPACT v" + Guardian.VERSION + (base == null ? "" : " | base=" + base.root.getFileName()) + " | BREAKING " + n.get(Cls.BREAKING)
                + ", POTENTIALLY_BREAKING " + n.get(Cls.POTENTIALLY_BREAKING) + ", COMPATIBLE " + n.get(Cls.COMPATIBLE) + ", CHANGED " + n.get(Cls.CHANGED)
                + " | affected services: " + (affected.isEmpty() ? "none found" : String.join(", ", affected.keySet())));
        if (!changes.isEmpty()) { o.println(); o.println("CHANGES"); }
        int shown = 0;
        for (Change c : changes) {
            if (c.cls() == Cls.CHANGED && c.code().equals("METHOD_CHANGED") && shown > 60) continue;
            shown++;
            o.println("  [" + c.cls() + "] " + c.code() + "  " + c.where());
            o.println("      " + Redactor.clean(c.message()));
            for (String a : c.affected()) o.println("      affected: " + Redactor.clean(a));
        }
        if (!affected.isEmpty()) {
            o.println();
            o.println("AFFECTED SERVICES");
            for (Map.Entry<String, Set<String>> e : affected.entrySet()) {
                o.println("  " + e.getKey());
                int k = 0;
                for (String r : e.getValue()) { if (k++ >= 8) { o.println("      … " + (e.getValue().size() - 8) + " more"); break; } o.println("      " + r); }
            }
        }
        if (!paths.isEmpty()) {
            o.println();
            o.println("IMPACT PATHS (changed method ← its callers, up to entry points and across services)");
            for (String p : paths.subList(0, Math.min(40, paths.size()))) o.println("  " + p);
            if (paths.size() > 40) o.println("  … " + (paths.size() - 40) + " more (use --json)");
        }
        if (!notes.isEmpty()) { o.println(); o.println("NOTES"); for (String x : notes) o.println("  - " + x); }
        o.println();
        o.println(NOTE);
    }
}
