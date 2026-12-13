package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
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
import java.util.stream.Stream;

/**
 * Static model of Spring MVC controllers, OpenFeign clients and HTTP interface clients across modules,
 * used for the endpoint inventory and the client/server contract check.
 */
final class SpringModel {
    static final int MAX_FILES = 5000;
    static final Map<String, String> VERB = Map.of("GetMapping", "GET", "PostMapping", "POST", "PutMapping", "PUT", "DeleteMapping", "DELETE",
            "PatchMapping", "PATCH", "GetExchange", "GET", "PostExchange", "POST", "PutExchange", "PUT", "DeleteExchange", "DELETE", "PatchExchange", "PATCH");
    static final Set<String> MAPPING = new HashSet<>(VERB.keySet());
    static {
        MAPPING.add("RequestMapping");
        MAPPING.add("HttpExchange");
    }
    static final Pattern TYPE = Pattern.compile("\\b(class|interface|record|enum)\\s+([A-Za-z_$][\\w$]*)");
    static final Pattern CONST = Pattern.compile("\\bString\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*([^;]+);");
    static final Pattern PACKAGE = Pattern.compile("\\bpackage\\s+([\\w.]+)\\s*;");
    static final Pattern MODIFIERS = Pattern.compile("\\b(public|protected|private|static|final|abstract|default|synchronized|native|fun|override|suspend)\\b");
    static final Pattern NAMED_ARG = Pattern.compile("(?s)\\s*([A-Za-z_$][\\w$]*)\\s*=(?!=)(.*)");

    static final class Module {
        final Path dir;
        final String name;
        final Map<String, String> config = new LinkedHashMap<>();
        final List<String> profiles = new ArrayList<>();
        String app, port, base = "";
        boolean portDefault;

        Module(Path dir, String name) { this.dir = dir; this.name = name; }
    }

    static final class Ann {
        String name, args = "";
        final Map<String, String> attrs = new LinkedHashMap<>();
        int start, end;
    }

    static final class Op {
        TypeInfo owner;
        Ann ann;
        String method, file, ret, body;
        int line, pathVars;
        boolean queryMap;
        final List<String> verbs = new ArrayList<>(), paths = new ArrayList<>();
        final Set<String> params = new LinkedHashSet<>(), required = new LinkedHashSet<>();

        String display() { return owner.name + "." + method + "()"; }
        String where() { return file + ":" + line; }
    }

    static final class TypeInfo {
        String name, kind, file, role;
        int line;
        Module module;
        final Map<String, Ann> anns = new LinkedHashMap<>();
        final List<String> supers = new ArrayList<>();
        final List<Op> ops = new ArrayList<>();
        List<String> typePaths;
        List<String> typeVerbs = List.of();
    }

    static final class Endpoint {
        TypeInfo type;
        Op op;
        String verb, raw, path;
        boolean unresolved;
        Module module;
    }

    static final class Target {
        final List<Module> modules;
        final String via;

        Target(List<Module> modules, String via) { this.modules = modules; this.via = via; }
    }

    private final Path root;
    private final Charset fallback;
    private final Map<Path, Module> modules = new LinkedHashMap<>();
    private final Map<Path, Module> dirCache = new HashMap<>();
    private final List<TypeInfo> types = new ArrayList<>();
    private final Map<String, List<TypeInfo>> byName = new HashMap<>();
    private final Map<String, String> rawConstants = new LinkedHashMap<>();
    private final Map<String, String> constants = new HashMap<>();
    private int scanned, skipped;
    private boolean capped;

    private SpringModel(Path root, Charset fallback) {
        this.root = root;
        this.fallback = fallback;
    }

    static SpringModel load(Path root, Charset fallback) throws IOException {
        SpringModel m = new SpringModel(root, fallback);
        TextFiles.Scan scan = TextFiles.scan(root, n -> n.endsWith(".java"), true, MAX_FILES);
        m.capped = scan.capped();
        for (Path p : scan.files()) {
            if (TextFiles.rel(root, p).contains("/src/test/") || TextFiles.rel(root, p).startsWith("src/test/")) continue;
            try {
                if (Files.size(p) > 2_000_000) { m.skipped++; continue; }
                m.parse(p);
                m.scanned++;
            } catch (IOException e) {
                m.skipped++;
            }
        }
        m.resolveConstants();
        m.finishTypes();
        return m;
    }

    // ---------------------------------------------------------------- parsing

    private void parse(Path p) throws IOException {
        String src = TextFiles.readAll(p, fallback);
        byte[] k = Lexer.classify(src);
        String code = Lexer.stripComments(src, k);
        int[] lines = Lexer.lineStarts(src);
        String rel = TextFiles.rel(root, p);
        Module mod = moduleFor(p);

        Matcher cm = CONST.matcher(code);
        while (cm.find()) {
            if (k[cm.start()] == Lexer.CODE && !cm.group(2).contains("(")) rawConstants.putIfAbsent(cm.group(1), cm.group(2).strip());
        }

        List<int[]> typeRanges = new ArrayList<>(); // {blockStart, declPos, bodyOpen, bodyClose}
        List<TypeInfo> fileTypes = new ArrayList<>();
        Matcher tm = TYPE.matcher(code);
        while (tm.find()) {
            int pos = tm.start(1);
            if (k[pos] != Lexer.CODE) continue;
            if (pos > 0 && code.charAt(pos - 1) == '@') continue;
            int pb = pos - 1;
            while (pb >= 0 && Character.isWhitespace(code.charAt(pb))) pb--;
            if (pb >= 0 && code.charAt(pb) == '.') continue;
            int open = indexOfCode(code, k, '{', tm.end());
            if (open < 0) continue;
            int close = match(code, k, open, '{', '}');
            int blockStart = boundaryBefore(code, k, pos);
            TypeInfo t = new TypeInfo();
            t.name = tm.group(2);
            t.kind = tm.group(1);
            t.file = rel;
            t.line = Lexer.lineOf(lines, pos);
            t.module = mod;
            for (Ann a : annotations(code, k, blockStart, pos)) t.anns.put(a.name, a);
            parseSupers(code.substring(tm.end(), open), t);
            typeRanges.add(new int[] {blockStart, pos, open, close});
            fileTypes.add(t);
        }

        for (Ann a : annotations(code, k, 0, code.length())) {
            if (!MAPPING.contains(a.name)) continue;
            boolean typeLevel = false;
            for (int[] r : typeRanges) if (a.start >= r[0] && a.start < r[1]) { typeLevel = true; break; }
            if (typeLevel) continue;
            TypeInfo owner = null;
            int best = -1;
            for (int i = 0; i < typeRanges.size(); i++) {
                int[] r = typeRanges.get(i);
                if (a.start > r[2] && a.start < r[3] && r[2] > best) { best = r[2]; owner = fileTypes.get(i); }
            }
            if (owner == null) continue;
            Op op = method(code, k, a, owner, rel, lines);
            if (op != null) owner.ops.add(op);
        }
        for (TypeInfo t : fileTypes) {
            types.add(t);
            byName.computeIfAbsent(t.name, x -> new ArrayList<>()).add(t);
        }
    }

    private static void parseSupers(String header, TypeInfo t) {
        Matcher m = Pattern.compile("\\b(?:extends|implements)\\s+([^{]+?)(?=\\bimplements\\b|\\bpermits\\b|$)").matcher(header.replaceAll("\\s+", " "));
        while (m.find()) {
            for (String s : splitTop(m.group(1), ',')) {
                String n = s.strip().replaceAll("<.*", "");
                n = n.substring(n.lastIndexOf('.') + 1).strip();
                if (!n.isEmpty()) t.supers.add(n);
            }
        }
    }

    private static int indexOfCode(String s, byte[] k, char c, int from) {
        for (int i = Math.max(0, from); i < s.length(); i++) if (s.charAt(i) == c && k[i] == Lexer.CODE) return i;
        return -1;
    }

    /** Index of the bracket that closes the one at {@code open}; string and comment characters are ignored. */
    private static int match(String s, byte[] k, int open, char o, char c) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            if (k[i] != Lexer.CODE) continue;
            char x = s.charAt(i);
            if (x == o) depth++;
            else if (x == c && --depth == 0) return i;
        }
        return s.length() - 1;
    }

    /** Start of the annotation/modifier block that precedes a declaration. */
    private static int boundaryBefore(String s, byte[] k, int pos) {
        int paren = 0;
        for (int i = pos - 1; i >= 0; i--) {
            if (k[i] != Lexer.CODE) continue;
            char c = s.charAt(i);
            if (c == ')') paren++;
            else if (c == '(') paren--;
            else if (paren == 0 && (c == ';' || c == '{' || c == '}')) return i + 1;
        }
        return 0;
    }

    private static List<Ann> annotations(String s, byte[] k, int from, int to) {
        List<Ann> out = new ArrayList<>();
        int i = from;
        while (i < to) {
            if (s.charAt(i) == '@' && k[i] == Lexer.CODE && i + 1 < s.length() && Character.isJavaIdentifierStart(s.charAt(i + 1))) {
                int j = i + 1;
                while (j < s.length() && (Character.isJavaIdentifierPart(s.charAt(j)) || s.charAt(j) == '.')) j++;
                String full = s.substring(i + 1, j);
                if (full.equals("interface")) { i = j; continue; }
                Ann a = new Ann();
                a.name = full.substring(full.lastIndexOf('.') + 1);
                a.start = i;
                int w = j;
                while (w < s.length() && Character.isWhitespace(s.charAt(w))) w++;
                if (w < s.length() && s.charAt(w) == '(') {
                    int close = match(s, k, w, '(', ')');
                    a.args = s.substring(w + 1, Math.max(w + 1, close));
                    j = close + 1;
                }
                a.end = j;
                parseArgs(a);
                out.add(a);
                i = j;
            } else {
                i++;
            }
        }
        return out;
    }

    private static void parseArgs(Ann a) {
        if (a.args.isBlank()) return;
        for (String part : splitTop(a.args, ',')) {
            if (part.isBlank()) continue;
            Matcher m = NAMED_ARG.matcher(part);
            if (m.matches() && !part.strip().startsWith("\"")) a.attrs.put(m.group(1), m.group(2).strip());
            else a.attrs.put("value", part.strip());
        }
    }

    private Op method(String code, byte[] k, Ann a, TypeInfo owner, String rel, int[] lines) {
        int n = code.length();
        int i = a.end;
        while (true) {
            while (i < n && Character.isWhitespace(code.charAt(i))) i++;
            if (i < n && code.charAt(i) == '@' && k[i] == Lexer.CODE) {
                i++;
                while (i < n && (Character.isJavaIdentifierPart(code.charAt(i)) || code.charAt(i) == '.')) i++;
                int j = i;
                while (j < n && Character.isWhitespace(code.charAt(j))) j++;
                if (j < n && code.charAt(j) == '(') i = match(code, k, j, '(', ')') + 1;
                continue;
            }
            break;
        }
        int paren = indexOfCode(code, k, '(', i);
        if (paren < 0) return null;
        String head = code.substring(i, paren).strip();
        if (head.contains(";") || head.contains("{") || head.contains("=") || head.contains("}")) return null;
        Matcher nm = Pattern.compile("([\\w$]+)\\s*$").matcher(head);
        if (!nm.find()) return null;
        int close = match(code, k, paren, '(', ')');
        Op op = new Op();
        op.owner = owner;
        op.ann = a;
        op.method = nm.group(1);
        op.file = rel;
        op.line = Lexer.lineOf(lines, a.start);
        op.ret = cleanType(head.substring(0, nm.start()));
        params(code.substring(paren + 1, Math.max(paren + 1, close)), op);
        return op;
    }

    private void params(String s, Op op) {
        for (String p : splitTop(s, ',')) {
            p = p.strip();
            if (p.isEmpty()) continue;
            byte[] pk = Lexer.classify(p);
            List<Ann> anns = annotations(p, pk, 0, p.length());
            StringBuilder rest = new StringBuilder();
            int last = 0;
            for (Ann x : anns) {
                rest.append(p, last, x.start);
                last = x.end;
            }
            rest.append(p.substring(Math.min(last, p.length())));
            String r = rest.toString().replaceAll("\\bfinal\\b", "").strip();
            int sp = r.lastIndexOf(' ');
            String name = r.substring(sp + 1);
            String type = sp < 0 ? "" : r.substring(0, sp).strip();
            for (Ann x : anns) {
                switch (x.name) {
                    case "PathVariable":
                        op.pathVars++;
                        break;
                    case "RequestBody":
                        op.body = cleanType(type);
                        break;
                    case "RequestParam": {
                        if (type.startsWith("Map") || type.startsWith("MultiValueMap")) { op.queryMap = true; break; }
                        String pn = attrString(x, "value", "name");
                        if (pn == null || pn.isEmpty()) pn = name;
                        op.params.add(pn);
                        String req = x.attrs.get("required");
                        boolean optional = (req != null && req.strip().equals("false")) || x.attrs.containsKey("defaultValue") || type.startsWith("Optional");
                        if (!optional) op.required.add(pn);
                        break;
                    }
                    case "SpringQueryMap":
                    case "QueryMap":
                        op.queryMap = true;
                        break;
                    default:
                        break;
                }
            }
        }
    }

    static String cleanType(String t) {
        String r = t.replaceAll("@[\\w.]+(\\([^)]*\\))?", " ");
        r = MODIFIERS.matcher(r).replaceAll(" ").strip();
        if (r.startsWith("<")) {
            int depth = 0;
            for (int i = 0; i < r.length(); i++) {
                if (r.charAt(i) == '<') depth++;
                else if (r.charAt(i) == '>' && --depth == 0) { r = r.substring(i + 1).strip(); break; }
            }
        }
        r = r.replaceAll("\\s+", " ").replaceAll("\\b[a-z][\\w]*\\.", "");
        return r.isEmpty() ? null : r;
    }

    static List<String> splitTop(String s, char sep) {
        List<String> r = new ArrayList<>();
        int depth = 0, last = 0;
        char q = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (q != 0) {
                if (c == '\\') { i++; continue; }
                if (c == q) q = 0;
                continue;
            }
            if (c == '"' || c == '\'') { q = c; continue; }
            if (c == '(' || c == '{' || c == '[' || c == '<') depth++;
            else if (c == ')' || c == '}' || c == ']' || c == '>') depth--;
            else if (c == sep && depth == 0) { r.add(s.substring(last, i)); last = i + 1; }
        }
        r.add(s.substring(last));
        return r;
    }

    // ---------------------------------------------------------------- values

    private void resolveConstants() {
        for (int pass = 0; pass < 4; pass++) {
            for (Map.Entry<String, String> e : rawConstants.entrySet()) {
                List<String> v = evalStrings(e.getValue());
                if (v.size() == 1) constants.put(e.getKey(), v.get(0));
            }
        }
    }

    List<String> evalStrings(String expr) {
        expr = expr.strip();
        if (expr.startsWith("{") && expr.endsWith("}")) {
            List<String> out = new ArrayList<>();
            for (String p : splitTop(expr.substring(1, expr.length() - 1), ',')) if (!p.isBlank()) out.addAll(evalStrings(p));
            return out.isEmpty() ? List.of("") : out;
        }
        StringBuilder b = new StringBuilder();
        for (String part : splitTop(expr, '+')) {
            part = part.strip();
            if (part.length() >= 2 && part.startsWith("\"") && part.endsWith("\"")) b.append(unescape(part.substring(1, part.length() - 1)));
            else if (!part.isEmpty()) {
                String key = part.substring(part.lastIndexOf('.') + 1);
                String v = constants.get(key);
                b.append(v != null ? v : "${?" + part + "}");
            }
        }
        return List.of(b.toString());
    }

    private static String unescape(String s) {
        return s.replace("\\\"", "\"").replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\");
    }

    private static List<String> enums(String expr) {
        String e = expr.strip();
        if (e.startsWith("{") && e.endsWith("}")) e = e.substring(1, e.length() - 1);
        List<String> out = new ArrayList<>();
        for (String p : splitTop(e, ',')) {
            String x = p.strip();
            if (!x.isEmpty()) out.add(x.substring(x.lastIndexOf('.') + 1));
        }
        return out;
    }

    private String attrString(Ann a, String... names) {
        for (String n : names) {
            String v = a.attrs.get(n);
            if (v != null) {
                List<String> l = evalStrings(v);
                return l.isEmpty() ? null : l.get(0);
            }
        }
        return null;
    }

    private void mappingInfo(Ann a, List<String> verbs, List<String> paths) {
        String v = VERB.get(a.name);
        if (v != null) verbs.add(v);
        else {
            String m = a.attrs.get("method");
            if (m != null) for (String s : m.contains("\"") ? evalStrings(m) : enums(m)) verbs.add(s.toUpperCase(Locale.ROOT));
        }
        String expr = a.attrs.containsKey("value") ? a.attrs.get("value") : a.attrs.containsKey("path") ? a.attrs.get("path") : a.attrs.get("url");
        if (expr == null) paths.add("");
        else paths.addAll(evalStrings(expr));
    }

    private void finishTypes() {
        for (TypeInfo t : types) {
            Ann rm = t.anns.containsKey("RequestMapping") ? t.anns.get("RequestMapping") : t.anns.get("HttpExchange");
            if (rm != null) {
                List<String> v = new ArrayList<>(), p = new ArrayList<>();
                mappingInfo(rm, v, p);
                t.typePaths = p;
                t.typeVerbs = v;
            }
            for (Op o : t.ops) mappingInfo(o.ann, o.verbs, o.paths);
            boolean iface = t.kind.equals("interface");
            if (t.anns.containsKey("FeignClient")) t.role = "feign";
            else if (t.anns.containsKey("RestController") || t.anns.containsKey("Controller")) t.role = "server";
            else if (iface && (t.anns.containsKey("HttpExchange") || t.ops.stream().anyMatch(o -> o.ann.name.endsWith("Exchange")))) t.role = "http-interface";
            else if (iface && !t.ops.isEmpty()) t.role = "api";
        }
    }

    private List<Op> effectiveOps(TypeInfo t, Set<String> seen) {
        List<Op> r = new ArrayList<>(t.ops);
        Set<String> names = new HashSet<>();
        for (Op o : t.ops) names.add(o.method);
        for (String s : t.supers) {
            if (!seen.add(s)) continue;
            for (TypeInfo sup : byName.getOrDefault(s, List.of())) {
                for (Op o : effectiveOps(sup, seen)) if (names.add(o.method)) r.add(o);
            }
        }
        return r;
    }

    private List<String> effectiveTypePaths(TypeInfo t, int depth) {
        if (t.typePaths != null) return t.typePaths;
        if (depth < 5) {
            for (String s : t.supers) for (TypeInfo sup : byName.getOrDefault(s, List.of())) {
                List<String> p = effectiveTypePaths(sup, depth + 1);
                if (!p.equals(List.of(""))) return p;
            }
        }
        return List.of("");
    }

    // ---------------------------------------------------------------- modules and configuration

    private Module moduleFor(Path file) {
        Path d = file.getParent();
        List<Path> visited = new ArrayList<>();
        Module found = null;
        while (d != null && d.startsWith(root)) {
            Module cached = dirCache.get(d);
            if (cached != null) { found = cached; break; }
            visited.add(d);
            if (Files.exists(d.resolve("pom.xml")) || Files.exists(d.resolve("build.gradle")) || Files.exists(d.resolve("build.gradle.kts"))) {
                found = module(d);
                break;
            }
            if (d.equals(root)) break;
            d = d.getParent();
        }
        if (found == null) found = module(root);
        for (Path v : visited) dirCache.put(v, found);
        return found;
    }

    private Module module(Path d) {
        Module existing = modules.get(d);
        if (existing != null) return existing;
        String name = d.equals(root) ? (root.getFileName() == null ? "root" : root.getFileName().toString()) : TextFiles.rel(root, d);
        Module m = new Module(d, name);
        modules.put(d, m);
        Path res = d.resolve("src").resolve("main").resolve("resources");
        for (String f : List.of("application.properties", "application.yml", "application.yaml", "bootstrap.properties", "bootstrap.yml", "bootstrap.yaml")) {
            Path p = res.resolve(f);
            if (!Files.isRegularFile(p)) continue;
            try {
                List<String> lines = TextFiles.readAll(p, fallback).lines().toList();
                if (f.endsWith(".properties")) loadProperties(lines, m.config);
                else loadYaml(lines, m.config);
            } catch (IOException ignored) { /* unreadable config is reported as missing values */ }
        }
        if (Files.isDirectory(res)) {
            try (Stream<Path> s = Files.list(res)) {
                s.map(x -> x.getFileName().toString())
                        .filter(n -> n.matches("application-.+\\.(properties|ya?ml)"))
                        .sorted()
                        .forEach(n -> m.profiles.add(n.replaceAll("^application-|\\.(properties|ya?ml)$", "")));
            } catch (IOException ignored) { /* no profiles */ }
        }
        return m;
    }

    java.util.Collection<Module> modules() { return modules.values(); }

    /** An annotation attribute of a type, unresolved (constants are evaluated, placeholders are not). */
    String attr(TypeInfo t, String annotation, String... names) {
        Ann a = t.anns.get(annotation);
        return a == null ? null : attrString(a, names);
    }

    /** Resolves ${...} with the given module's configuration first, then any module's, then the default. */
    String resolveIn(String v, Module m) { return resolve(v, m, 0); }

    List<TypeInfo> types() { return types; }

    Path root() { return root; }

    void finishModules() {
        for (Module m : modules.values()) {
            m.app = resolve(m.config.get("spring.application.name"), m);
            String port = resolve(m.config.get("server.port"), m);
            if (port == null || port.isBlank()) { port = "8080"; m.portDefault = true; }
            m.port = port.strip();
            m.base = joinPath(resolve(m.config.getOrDefault("server.servlet.context-path", ""), m),
                    resolve(m.config.getOrDefault("spring.mvc.servlet.path", ""), m));
        }
    }

    static void loadProperties(List<String> lines, Map<String, String> out) {
        StringBuilder pending = null;
        for (String raw : lines) {
            String l = raw.strip();
            if (pending != null) {
                pending.append(l.endsWith("\\") ? l.substring(0, l.length() - 1) : l);
                if (l.endsWith("\\")) continue;
                l = pending.toString();
                pending = null;
            } else if (l.endsWith("\\") && !l.startsWith("#")) {
                pending = new StringBuilder(l.substring(0, l.length() - 1));
                continue;
            }
            if (l.isEmpty() || l.startsWith("#") || l.startsWith("!")) continue;
            int sep = -1;
            for (int i = 0; i < l.length(); i++) {
                char c = l.charAt(i);
                if (c == '\\') { i++; continue; }
                if (c == '=' || c == ':') { sep = i; break; }
            }
            if (sep < 0) continue;
            out.putIfAbsent(l.substring(0, sep).strip(), l.substring(sep + 1).strip());
        }
    }

    static void loadYaml(List<String> lines, Map<String, String> out) {
        List<int[]> indents = new ArrayList<>();
        List<String> keys = new ArrayList<>();
        for (String raw : lines) {
            if (raw.isBlank() || raw.strip().startsWith("#")) continue;
            if (raw.startsWith("---")) { indents.clear(); keys.clear(); continue; }
            int ind = 0;
            while (ind < raw.length() && raw.charAt(ind) == ' ') ind++;
            String l = raw.strip();
            if (l.startsWith("- ") || l.equals("-")) continue;
            int c = l.indexOf(": ");
            boolean endColon = l.endsWith(":");
            if (c < 0 && !endColon) continue;
            String key = unquote((c < 0 ? l.substring(0, l.length() - 1) : l.substring(0, c)).strip());
            String val = c < 0 ? "" : l.substring(c + 2).strip();
            while (!indents.isEmpty() && indents.get(indents.size() - 1)[0] >= ind) {
                indents.remove(indents.size() - 1);
                keys.remove(keys.size() - 1);
            }
            String full = keys.isEmpty() ? key : String.join(".", keys) + "." + key;
            if (val.isEmpty() || val.equals("|") || val.equals(">")) {
                indents.add(new int[] {ind});
                keys.add(key);
            } else {
                int hash = val.indexOf(" #");
                if (hash >= 0 && !val.startsWith("\"") && !val.startsWith("'")) val = val.substring(0, hash).strip();
                out.putIfAbsent(full, unquote(val));
            }
        }
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) return s.substring(1, s.length() - 1);
        return s;
    }

    String resolve(String v, Module m) { return resolve(v, m, 0); }

    private String resolve(String v, Module m, int depth) {
        if (v == null || depth > 8 || !v.contains("${")) return v;
        StringBuilder b = new StringBuilder();
        int i = 0;
        while (i < v.length()) {
            int s = v.indexOf("${", i);
            if (s < 0) { b.append(v.substring(i)); break; }
            b.append(v, i, s);
            int e = s + 2, d = 1;
            while (e < v.length() && d > 0) {
                if (v.startsWith("${", e)) { d++; e += 2; continue; }
                if (v.charAt(e) == '}') d--;
                e++;
            }
            if (d > 0) { b.append(v.substring(s)); break; }
            String inner = v.substring(s + 2, e - 1);
            int colon = topColon(inner);
            String key = colon < 0 ? inner : inner.substring(0, colon);
            String def = colon < 0 ? null : inner.substring(colon + 1);
            String val = lookup(key, m);
            if (val == null) val = def;
            b.append(val == null ? "${" + inner + "}" : resolve(val, m, depth + 1));
            i = e;
        }
        return b.toString();
    }

    private static int topColon(String s) {
        int d = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.startsWith("${", i)) { d++; i++; continue; }
            char c = s.charAt(i);
            if (c == '}') d--;
            else if (c == ':' && d == 0) return i;
        }
        return -1;
    }

    private String lookup(String key, Module m) {
        if (m != null && m.config.containsKey(key)) return m.config.get(key);
        for (Module o : modules.values()) if (o.config.containsKey(key)) return o.config.get(key);
        return null;
    }

    // ---------------------------------------------------------------- endpoints

    static String joinPath(String... parts) {
        StringBuilder b = new StringBuilder();
        for (String p : parts) {
            if (p == null || p.isBlank()) continue;
            String x = p.strip();
            if (b.length() > 0 && b.charAt(b.length() - 1) != '/' && !x.startsWith("/")) b.append('/');
            b.append(x);
        }
        return b.toString();
    }

    static String normPath(String p) {
        String s = ("/" + p).replaceAll("/{2,}", "/");
        s = s.replaceAll("\\{[^/{}]*(?:\\{[^/{}]*\\}[^/{}]*)*\\}", "{}");
        if (s.length() > 1 && s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }

    private String urlPath(String url) {
        if (url == null || url.isBlank() || url.contains("${")) return "";
        try {
            URI u = URI.create(url.contains("://") ? url : "http://" + url);
            return u.getPath() == null ? "" : u.getPath();
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private String clientUrl(TypeInfo t) {
        Ann f = t.anns.get("FeignClient");
        if (f == null) return null;
        String url = attrString(f, "url");
        return url == null ? null : resolve(url, t.module);
    }

    List<Endpoint> endpoints(TypeInfo t) {
        List<Endpoint> out = new ArrayList<>();
        String base;
        if ("server".equals(t.role)) base = t.module.base;
        else {
            Ann f = t.anns.get("FeignClient");
            String feignPath = f == null ? null : attrString(f, "path");
            base = joinPath(urlPath(clientUrl(t)), feignPath == null ? "" : resolve(feignPath, t.module));
        }
        List<String> prefixes = effectiveTypePaths(t, 0);
        for (Op o : effectiveOps(t, new HashSet<>())) {
            List<String> verbs = !o.verbs.isEmpty() ? o.verbs : !t.typeVerbs.isEmpty() ? t.typeVerbs : List.of("ANY");
            for (String pre : prefixes) for (String path : o.paths) for (String v : verbs) {
                Endpoint e = new Endpoint();
                e.type = t;
                e.op = o;
                e.verb = v;
                e.module = t.module;
                e.raw = resolve(joinPath(base, pre, path), t.module);
                e.unresolved = e.raw.contains("${");
                e.path = normPath(e.raw);
                out.add(e);
            }
        }
        return out;
    }

    private static Pattern serverPattern(String norm) {
        StringBuilder b = new StringBuilder("^");
        StringBuilder lit = new StringBuilder();
        int i = 0;
        while (i < norm.length()) {
            String add = null;
            int step = 1;
            if (norm.startsWith("{}", i)) { add = "[^/]+"; step = 2; }
            else if (norm.startsWith("**", i)) { add = ".*"; step = 2; }
            else if (norm.charAt(i) == '*') add = "[^/]*";
            if (add != null) {
                if (lit.length() > 0) { b.append(Pattern.quote(lit.toString())); lit.setLength(0); }
                b.append(add);
            } else lit.append(norm.charAt(i));
            i += step;
        }
        if (lit.length() > 0) b.append(Pattern.quote(lit.toString()));
        return Pattern.compile(b.append("$").toString());
    }

    static boolean pathMatches(String clientPath, String serverPath) {
        if (clientPath.equals(serverPath)) return true;
        return serverPattern(serverPath).matcher(clientPath.replace("{}", "\u0001")).matches();
    }

    private static boolean verbMatches(String c, String s) { return c.equals("ANY") || s.equals("ANY") || c.equals(s); }

    List<Module> byAppName(String n, List<Module> mods) {
        String x = n.toLowerCase(Locale.ROOT);
        List<Module> exact = new ArrayList<>(), loose = new ArrayList<>();
        for (Module m : mods) for (String c : candidates(m)) if (c.equals(x)) { exact.add(m); break; }
        if (!exact.isEmpty()) return exact;
        for (Module m : mods) {
            for (String c : candidates(m)) {
                if (c.startsWith(x + "-") || x.startsWith(c + "-") || bare(c).equals(bare(x))) { loose.add(m); break; }
            }
        }
        return loose;
    }

    private static List<String> candidates(Module m) {
        List<String> l = new ArrayList<>();
        if (m.app != null && !m.app.contains("${")) l.add(m.app.toLowerCase(Locale.ROOT));
        l.add(m.dir.getFileName() == null ? m.name.toLowerCase(Locale.ROOT) : m.dir.getFileName().toString().toLowerCase(Locale.ROOT));
        return l;
    }

    private static String bare(String s) { return s.replaceAll("[-_]?(service|svc|api|app|server)$", ""); }

    Target target(TypeInfo t, List<Module> serverMods) {
        Ann f = t.anns.get("FeignClient");
        String name = f == null ? null : attrString(f, "name", "value", "serviceId");
        String url = clientUrl(t);
        if (url != null && !url.isBlank() && !url.contains("${")) {
            try {
                URI u = URI.create(url.contains("://") ? url : "http://" + url);
                String host = u.getHost();
                int port = u.getPort();
                if (host != null) {
                    List<Module> byHost = byAppName(host, serverMods);
                    if (!byHost.isEmpty()) return new Target(byHost, "url host " + host);
                }
                if (port < 0 && u.getScheme() != null && !u.getScheme().equalsIgnoreCase("lb")) port = u.getScheme().equalsIgnoreCase("https") ? 443 : 80;
                String ps = String.valueOf(port);
                List<Module> byPort = new ArrayList<>();
                for (Module m : serverMods) if (ps.equals(m.port)) byPort.add(m);
                if (byPort.size() == 1) return new Target(byPort, "url port " + port + (byPort.get(0).portDefault ? " (Spring default)" : ""));
            } catch (IllegalArgumentException ignored) { /* fall back to the client name */ }
        }
        if (name != null && !name.isBlank() && !name.contains("${")) {
            List<Module> byName = byAppName(name, serverMods);
            if (!byName.isEmpty()) return new Target(byName, "client name " + name);
        }
        return new Target(serverMods, "unresolved: compared against every service in the scan");
    }

    // ---------------------------------------------------------------- commands

    record Route(String verb, String path, String raw, String location, String module) {}

    record Routes(List<Route> routes, boolean capped) {}

    /** Server-side endpoints only, with normalised paths, for claim verification. */
    static Routes serverRoutes(Path root, Charset fallback) throws IOException {
        SpringModel m = load(root, fallback);
        m.finishModules();
        List<Route> r = new ArrayList<>();
        for (TypeInfo t : m.types) {
            if (!"server".equals(t.role)) continue;
            for (Endpoint e : m.endpoints(t)) r.add(new Route(e.verb, e.path, e.raw.isEmpty() ? "/" : e.raw, e.op.where(), t.module.name));
        }
        return new Routes(r, m.capped);
    }

    static int endpointsCommand(Path root, Charset fallback, boolean json, PrintStream out) throws IOException {
        SpringModel m = load(root, fallback);
        m.finishModules();
        List<Object> rows = new ArrayList<>();
        if (!json) {
            out.printf("GUARDIAN ENDPOINT INVENTORY v%s (static: profiles, env vars, gateways and runtime registration not evaluated)%n", Guardian.VERSION);
            out.printf("scanned=%d skipped=%d capped=%s%n", m.scanned, m.skipped, m.capped);
        }
        for (Module mod : m.modules.values()) {
            List<TypeInfo> ts = new ArrayList<>();
            for (TypeInfo t : m.types) if (t.module == mod && ("server".equals(t.role) || "feign".equals(t.role) || "http-interface".equals(t.role))) ts.add(t);
            if (ts.isEmpty()) continue;
            if (!json) out.printf("%nMODULE %s  app=%s port=%s%s base=%s%s%n", mod.name, mod.app, mod.port, mod.portDefault ? "(default)" : "",
                    mod.base.isEmpty() ? "/" : mod.base, mod.profiles.isEmpty() ? "" : " profiles=" + mod.profiles);
            for (TypeInfo t : ts) {
                String role = "server".equals(t.role) ? "SERVER" : "feign".equals(t.role) ? "FEIGN" : "HTTP-IF";
                for (Endpoint e : m.endpoints(t)) {
                    if (json) {
                        Map<String, Object> r = new LinkedHashMap<>();
                        r.put("module", mod.name);
                        r.put("role", role);
                        r.put("method", e.verb);
                        r.put("path", e.raw.isEmpty() ? "/" : e.raw);
                        r.put("handler", e.op.display());
                        r.put("location", e.op.where());
                        r.put("requestBody", e.op.body);
                        r.put("returns", e.op.ret);
                        r.put("unresolved", e.unresolved);
                        rows.add(r);
                    } else {
                        out.printf("  %-7s %-6s %-45s %s %s%s%n", role, e.verb, e.raw.isEmpty() ? "/" : e.raw, e.op.display(), e.op.where(),
                                e.unresolved ? "  [UNRESOLVED placeholder]" : "");
                    }
                }
            }
        }
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "endpoint-inventory");
            o.put("scanned", m.scanned);
            o.put("capped", m.capped);
            o.put("endpoints", rows);
            out.println(Json.write(o));
        }
        return 0;
    }

    static int contractsCommand(Path root, Charset fallback, boolean json, boolean failOnMismatch, PrintStream out) throws IOException {
        SpringModel m = load(root, fallback);
        m.finishModules();
        List<Endpoint> serverEps = new ArrayList<>();
        List<TypeInfo> clients = new ArrayList<>();
        for (TypeInfo t : m.types) {
            if ("server".equals(t.role)) serverEps.addAll(m.endpoints(t));
            else if ("feign".equals(t.role) || "http-interface".equals(t.role)) clients.add(t);
        }
        List<Module> serverMods = new ArrayList<>();
        for (Endpoint e : serverEps) if (!serverMods.contains(e.module)) serverMods.add(e.module);

        Map<String, Integer> totals = new LinkedHashMap<>();
        for (String k : List.of("OK", "METHOD_MISMATCH", "MISSING", "WRONG_TARGET", "UNRESOLVED", "WARN", "NOTE")) totals.put(k, 0);
        Set<Endpoint> called = new HashSet<>();
        List<Object> jsonClients = new ArrayList<>();
        StringBuilder text = new StringBuilder();

        for (TypeInfo c : clients) {
            Target tg = m.target(c, serverMods);
            List<Endpoint> inTarget = new ArrayList<>();
            for (Endpoint e : serverEps) if (tg.modules.contains(e.module)) inTarget.add(e);
            String url = m.clientUrl(c);
            Ann f = c.anns.get("FeignClient");
            String name = f == null ? null : m.attrString(f, "name", "value");
            text.append(String.format("%nCLIENT %s (%s%s) %s:%d%n", c.name, "feign".equals(c.role) ? "feign" : "http interface",
                    name == null ? "" : " name=" + name, c.file, c.line));
            List<String> tnames = new ArrayList<>();
            for (Module tm : tg.modules) tnames.add(tm.name);
            text.append("  target: ").append(tnames.isEmpty() ? "(no server modules found)" : String.join(", ", tnames)).append(" via ").append(tg.via)
                    .append(url == null ? "" : " (url -> " + Redactor.clean(url) + ")").append('\n');
            List<Object> jsonOps = new ArrayList<>();
            for (Endpoint ce : m.endpoints(c)) {
                String status;
                String detail = "";
                List<String> notes = new ArrayList<>();
                Endpoint hit = null;
                if (ce.unresolved) {
                    status = "UNRESOLVED";
                    detail = "client path has an unresolved placeholder: " + ce.raw;
                } else {
                    List<Endpoint> pathHits = new ArrayList<>();
                    for (Endpoint se : inTarget) if (!se.unresolved && pathMatches(ce.path, se.path)) pathHits.add(se);
                    List<Endpoint> verbHits = new ArrayList<>();
                    for (Endpoint se : pathHits) if (verbMatches(ce.verb, se.verb)) verbHits.add(se);
                    if (!verbHits.isEmpty()) {
                        hit = verbHits.get(0);
                        for (Endpoint se : verbHits) if (se.path.equals(ce.path)) { hit = se; break; }
                        status = "OK";
                        detail = "-> " + hit.op.display() + " " + hit.op.where();
                        called.add(hit);
                        check(ce.op, hit.op, notes);
                    } else if (!pathHits.isEmpty()) {
                        Set<String> allowed = new LinkedHashSet<>();
                        for (Endpoint se : pathHits) { allowed.add(se.verb); called.add(se); }
                        status = "METHOD_MISMATCH";
                        detail = "server path exists but allows " + allowed + " at " + pathHits.get(0).op.where();
                    } else {
                        Endpoint other = null;
                        for (Endpoint se : serverEps) {
                            if (!tg.modules.contains(se.module) && !se.unresolved && pathMatches(ce.path, se.path) && verbMatches(ce.verb, se.verb)) { other = se; break; }
                        }
                        if (other != null) {
                            status = "WRONG_TARGET";
                            detail = "found in module " + other.module.name + " (" + other.op.where() + "), not in the resolved target";
                        } else {
                            status = "MISSING";
                            detail = "no matching server endpoint in target" + nearest(ce, inTarget);
                        }
                    }
                }
                totals.merge(status, 1, Integer::sum);
                for (String n : notes) totals.merge(n.startsWith("WARN") ? "WARN" : "NOTE", 1, Integer::sum);
                text.append(String.format("  %-15s %-6s %-42s %s %s%n", status, ce.verb, ce.raw.isEmpty() ? "/" : ce.raw, ce.op.display(), detail));
                text.append(String.format("  %-15s %s%n", "", "client at " + ce.op.where()));
                for (String n : notes) text.append("                  ").append(n).append('\n');
                Map<String, Object> jo = new LinkedHashMap<>();
                jo.put("status", status);
                jo.put("method", ce.verb);
                jo.put("path", ce.raw);
                jo.put("client", ce.op.display());
                jo.put("clientLocation", ce.op.where());
                jo.put("server", hit == null ? null : hit.op.display());
                jo.put("serverLocation", hit == null ? null : hit.op.where());
                jo.put("detail", detail);
                jo.put("notes", notes);
                jsonOps.add(jo);
            }
            Map<String, Object> jc = new LinkedHashMap<>();
            jc.put("client", c.name);
            jc.put("type", c.role);
            jc.put("location", c.file + ":" + c.line);
            jc.put("target", tnames);
            jc.put("via", tg.via);
            jc.put("operations", jsonOps);
            jsonClients.add(jc);
        }

        List<Endpoint> uncalled = new ArrayList<>();
        for (Endpoint e : serverEps) if (!called.contains(e)) uncalled.add(e);
        boolean bad = totals.get("METHOD_MISMATCH") + totals.get("MISSING") + totals.get("WRONG_TARGET") > 0;

        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "contract-check");
            o.put("scanned", m.scanned);
            o.put("capped", m.capped);
            List<Object> mods = new ArrayList<>();
            for (Module mod : serverMods) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("module", mod.name);
                x.put("app", mod.app);
                x.put("port", mod.port);
                x.put("portDefault", mod.portDefault);
                x.put("basePath", mod.base);
                x.put("profiles", mod.profiles);
                mods.add(x);
            }
            o.put("serverModules", mods);
            o.put("clients", jsonClients);
            o.put("summary", totals);
            List<Object> un = new ArrayList<>();
            for (Endpoint e : uncalled) un.add(e.verb + " " + (e.raw.isEmpty() ? "/" : e.raw) + " " + e.op.display() + " " + e.op.where());
            o.put("serverEndpointsWithoutClient", un);
            o.put("note", CONTRACT_NOTE);
            out.println(Json.write(o));
        } else {
            out.printf("GUARDIAN CONTRACT CHECK v%s%n", Guardian.VERSION);
            out.println(CONTRACT_NOTE);
            out.printf("scanned=%d java files, server modules=%d, clients=%d, capped=%s%n", m.scanned, serverMods.size(), clients.size(), m.capped);
            out.println("\nSERVER MODULES");
            for (Module mod : serverMods) {
                out.printf("  %-28s app=%s port=%s%s base=%s%s%n", mod.name, mod.app, mod.port, mod.portDefault ? "(default)" : "",
                        mod.base.isEmpty() ? "/" : mod.base, mod.profiles.isEmpty() ? "" : " profiles=" + mod.profiles + " (not evaluated)");
            }
            out.print(text);
            out.println("\nSUMMARY " + totals.toString().replaceAll("[{}]", "").replace(", ", " "));
            if (clients.isEmpty()) out.println("No @FeignClient or @HttpExchange clients found in the scan.");
            if (!uncalled.isEmpty()) {
                out.println("\nSERVER ENDPOINTS WITHOUT A CLIENT IN THE SCAN (informational: browsers, gateways and external callers are not visible)");
                int k = 0;
                for (Endpoint e : uncalled) {
                    if (k++ >= 50) { out.println("  … " + (uncalled.size() - 50) + " more"); break; }
                    out.printf("  %-6s %-42s %s %s%n", e.verb, e.raw.isEmpty() ? "/" : e.raw, e.op.display(), e.op.where());
                }
            }
        }
        return failOnMismatch && bad ? 1 : 0;
    }

    static final String CONTRACT_NOTE = "Static analysis: gateways and path rewrites, service discovery, Spring profiles, environment variables "
            + "(placeholder defaults are used), interceptors and runtime-registered routes are NOT evaluated.";

    private static void check(Op client, Op server, List<String> notes) {
        if (client.body != null && server.body == null) notes.add("WARN client sends a request body (" + client.body + ") but the server handler declares no @RequestBody");
        if (client.body == null && server.body != null) notes.add("WARN server expects @RequestBody " + server.body + " but the client sends none");
        if (client.body != null && server.body != null && !simpleType(client.body).equals(simpleType(server.body))) {
            notes.add("NOTE request body types differ: client " + client.body + " vs server " + server.body + " (fine only if JSON-compatible)");
        }
        String cr = simpleType(unwrap(client.ret)), sr = simpleType(unwrap(server.ret));
        if (!cr.isEmpty() && !sr.isEmpty() && !cr.equals("void") && !sr.equals("void") && !cr.equals(sr)) {
            notes.add("NOTE response types differ: client " + client.ret + " vs server " + server.ret + " (fine only if JSON-compatible)");
        }
        if (!client.queryMap) {
            for (String p : server.required) if (!client.params.contains(p)) notes.add("WARN server requires query parameter '" + p + "' that the client does not send");
        }
    }

    private static String unwrap(String t) {
        if (t == null) return "";
        String r = t.strip();
        for (String w : List.of("ResponseEntity", "Mono", "CompletableFuture", "Optional", "HttpEntity")) {
            if (r.startsWith(w + "<") && r.endsWith(">")) r = r.substring(w.length() + 1, r.length() - 1).strip();
        }
        return r.equals("ResponseEntity") || r.equals("HttpEntity") ? "" : r;
    }

    private static String simpleType(String t) {
        if (t == null) return "";
        return t.replaceAll("\\b[a-z][\\w]*\\.", "").replaceAll("\\s+", "").replace("?extends", "");
    }

    private static String nearest(Endpoint ce, List<Endpoint> inTarget) {
        String[] cs = ce.path.split("/");
        Endpoint best = null;
        int bestScore = 0;
        for (Endpoint se : inTarget) {
            String[] ss = se.path.split("/");
            int score = 0;
            for (int i = 0; i < Math.min(cs.length, ss.length); i++) if (!cs[i].isEmpty() && cs[i].equals(ss[i])) score++;
            if (ss.length == cs.length) score++;
            if (score > bestScore) { bestScore = score; best = se; }
        }
        return best == null || bestScore < 2 ? "" : "; closest: " + best.verb + " " + best.raw + " " + best.op.where();
    }
}
