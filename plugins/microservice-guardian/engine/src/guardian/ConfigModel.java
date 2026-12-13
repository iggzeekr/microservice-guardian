package guardian;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Spring Boot configuration as one deployment would see it: config files packaged in the jar (base documents, then
 * documents and files of the active profiles, last profile wins, {@code .properties} over YAML in the same location,
 * {@code spring.config.import} over the importing file), then operating-system environment variables (relaxed binding),
 * then {@code SPRING_APPLICATION_JSON}, then command-line arguments. Files outside the jar, {@code spring.config.location},
 * system properties, config servers and Vault are not visible and are reported as such.
 */
final class ConfigModel {
    /** One property value and where it came from. */
    record Val(String key, String value, String where, String layer) {}

    /** A configuration document: a file, or one document of a multi-document YAML file. */
    record Doc(String file, String profile, boolean properties, List<MiniYaml.Entry> entries, boolean profileSpecificFile) {}

    static final class Module {
        final Path dir;
        final String rel;
        String name;
        final List<Doc> docs = new ArrayList<>();
        final List<Path> resources = new ArrayList<>();
        Module(Path dir, String rel) { this.dir = dir; this.rel = rel; }
    }

    /** A place the application runs: a Compose service or a Kubernetes/OpenShift container. */
    static final class Target {
        final String kind, name, where;
        Path module;
        final Map<String, String[]> env = new LinkedHashMap<>();   // NAME -> {value or null when hidden, where}
        final List<String> args = new ArrayList<>();
        final List<String> unknownEnvSources = new ArrayList<>();
        Target(String kind, String name, String where) { this.kind = kind; this.name = name; this.where = where; }
        String label() { return kind + " " + name; }
    }

    static final class Effective {
        final List<String> profiles = new ArrayList<>();
        String profileSource;
        final Map<String, List<Val>> values = new LinkedHashMap<>();   // canonical key -> values, winner first
        final List<String> layers = new ArrayList<>();
        Val get(String key) { List<Val> l = values.get(Claims.canonicalKey(key)); return l == null || l.isEmpty() ? null : l.get(0); }
        String value(String key) { Val v = get(key); return v == null ? null : v.value(); }
    }

    record Finding(String sev, String code, String where, String message, String evidence, String fix) {}

    static final Pattern CONFIG_NAME = Pattern.compile("(application|bootstrap)(-[^.]+)?\\.(ya?ml|properties)");
    static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([^}:]+)(?::([^}]*))?}");
    /** Deliberately broad (also misspellings such as "pasword"): a value shown by mistake cannot be taken back. */
    static final Pattern LOOSE_SECRET = Pattern.compile("(?i)pas+w|passwd|pwd|secr|token|api.?key|private|credential|auth|cert|salt|signing|cookie|session");
    static final Pattern SECRET = Pattern.compile("(?i).*(password|passwd|pwd|secret|token|api[-_]?key|apikey|credentials?|private[-_]?key)");

    final Path root;
    final Charset fallback;
    final Map<Path, Module> modules = new LinkedHashMap<>();
    final List<Finding> findings = new ArrayList<>();
    final Set<String> notes = new LinkedHashSet<>();

    private ConfigModel(Path root, Charset fallback) { this.root = root; this.fallback = fallback; }

    private void addFinding(Finding f) { if (!findings.contains(f)) findings.add(f); }

    static ConfigModel load(Path root, Charset fallback) throws IOException {
        ConfigModel c = new ConfigModel(root, fallback);
        TextFiles.Scan scan = TextFiles.scan(root, n -> CONFIG_NAME.matcher(n).matches() || n.endsWith(".properties") || n.endsWith(".yml") || n.endsWith(".yaml"), true, 4000);
        for (Path p : scan.files()) {
            String rel = TextFiles.rel(root, p);
            int i = rel.indexOf("src/main/resources/");
            if (i < 0) continue;
            Path dir = (i == 0 ? root : root.resolve(rel.substring(0, i - 1))).toAbsolutePath().normalize();
            Module m = c.modules.computeIfAbsent(dir, d -> new Module(d, i == 0 ? "." : rel.substring(0, i - 1)));
            Path res = dir.resolve("src/main/resources");
            if (!m.resources.contains(res)) m.resources.add(res);
            String name = p.getFileName().toString();
            // only application*/bootstrap* files directly in the resources root (or config/) are config data
            String under = rel.substring(i + "src/main/resources/".length());
            if (CONFIG_NAME.matcher(name).matches() && (under.equals(name) || under.equals("config/" + name))) c.read(m, p, rel, name);
        }
        for (Module m : c.modules.values()) {
            for (Doc d : m.docs) if (d.profile() == null) for (MiniYaml.Entry e : d.entries())
                if (Claims.canonicalKey(e.key()).equals("spring.application.name") && !e.value().contains("${")) m.name = e.value();
            if (m.name == null) m.name = m.dir.getFileName() == null ? "root" : m.dir.getFileName().toString();
        }
        c.checkFiles();
        return c;
    }

    private void read(Module m, Path p, String rel, String name) throws IOException {
        Matcher nm = CONFIG_NAME.matcher(name);
        nm.matches();
        if (nm.group(1).equals("bootstrap")) { notes.add(rel + ": bootstrap configuration (Spring Cloud legacy bootstrap context) is read only when spring-cloud-starter-bootstrap is present; treated like application configuration"); }
        String fileProfile = nm.group(2) == null ? null : nm.group(2).substring(1);
        String text = TextFiles.readAll(p, fallback);
        if (name.endsWith(".properties")) {
            m.docs.add(new Doc(rel, fileProfile, true, Audit.properties(text), fileProfile != null));
            return;
        }
        for (MiniYaml.Node doc : MiniYaml.parseAll(text)) {
            MiniYaml.Node on = doc.path("spring", "config", "activate", "on-profile");
            if (on == null) on = doc.path("spring", "profiles");   // legacy (Boot < 2.4) form
            String docProfile = on != null && on.scalar != null ? on.scalar.strip() : null;
            m.docs.add(new Doc(rel, fileProfile != null ? fileProfile : docProfile, false, MiniYaml.flatten(doc), fileProfile != null));
        }
    }

    Module moduleOf(Path dir) { return dir == null ? null : modules.get(dir.toAbsolutePath().normalize()); }

    /** A module by application name or directory name (case and a -service suffix ignored). */
    Module moduleNamed(String n) {
        if (n == null) return null;
        String x = RootCause.bare(n.toLowerCase(Locale.ROOT));
        Module hit = null;
        for (Module m : modules.values()) {
            String a = RootCause.bare(m.name.toLowerCase(Locale.ROOT)), d = m.dir.getFileName() == null ? "" : RootCause.bare(m.dir.getFileName().toString().toLowerCase(Locale.ROOT));
            if (a.equals(x) || d.equals(x)) { if (hit != null && hit != m) return null; hit = m; }
        }
        return hit;
    }

    // ------------------------------------------------------------------ file-level checks

    private void checkFiles() {
        for (Module m : modules.values()) {
            for (Doc d : m.docs) {
                if (d.profile() == null) continue;
                for (MiniYaml.Entry e : d.entries()) {
                    String k = Claims.canonicalKey(e.key());
                    if (k.equals("spring.profiles.active") || k.equals("spring.profiles.default"))
                        addFinding(new Finding("HIGH", "CONFIG_PROFILE_KEY_IN_PROFILE_DOCUMENT", d.file() + ":" + e.line(),
                                e.key() + " is set in a document for profile '" + d.profile() + "': Spring Boot allows spring.profiles.active and spring.profiles.default only in "
                                        + "non-profile-specific documents and fails at startup when the profile is active",
                                e.key() + "=" + e.value(), "move it to application.properties/yml (a document without spring.config.activate.on-profile), or use spring.profiles.group"));
                }
            }
            // .properties and YAML in the same location with different values: .properties wins
            Map<String, String[]> yml = new LinkedHashMap<>();
            for (Doc d : m.docs) if (!d.properties() && d.profile() == null) for (MiniYaml.Entry e : d.entries()) yml.put(Claims.canonicalKey(e.key()), new String[] {e.value(), d.file() + ":" + e.line()});
            for (Doc d : m.docs) {
                if (!d.properties() || d.profile() != null) continue;
                for (MiniYaml.Entry e : d.entries()) {
                    String[] y = yml.get(Claims.canonicalKey(e.key()));
                    if (y != null && !y[0].equals(e.value()))
                        addFinding(new Finding("LOW", "CONFIG_PROPERTIES_OVERRIDE_YAML", d.file() + ":" + e.line(), e.key() + " has different values in application.properties and "
                                + "application.yml of " + m.name + ": the .properties value wins, so the YAML value at " + y[1] + " is never used",
                                e.key() + ": " + shown(e.key(), e.value()) + " (properties) vs " + shown(e.key(), y[0]) + " (yaml)", "keep one format per module, as the Spring Boot documentation recommends"));
                }
            }
        }
    }

    // ------------------------------------------------------------------ effective configuration

    /** The configuration of a module as a target runs it; profiles forced by the caller win over everything else. */
    Effective effective(Module m, Target t, List<String> forced) {
        Effective ef = new Effective();
        // active profiles, by the same precedence as the properties that set them
        String cmd = t == null ? null : argValue(t, "spring.profiles.active");
        String json = t == null ? null : jsonValue(t, "spring.profiles.active");
        String env = t == null ? null : envValue(t, "spring.profiles.active");
        String conf = null;
        for (Doc d : m.docs) if (d.profile() == null) for (MiniYaml.Entry e : d.entries()) if (Claims.canonicalKey(e.key()).equals("spring.profiles.active")) conf = e.value();
        String chosen;
        if (forced != null && !forced.isEmpty()) { chosen = String.join(",", forced); ef.profileSource = "--profile"; }
        else if (cmd != null) { chosen = cmd; ef.profileSource = "command-line argument of " + t.label(); }
        else if (json != null) { chosen = json; ef.profileSource = "SPRING_APPLICATION_JSON of " + t.label(); }
        else if (env != null) { chosen = env; ef.profileSource = "SPRING_PROFILES_ACTIVE of " + t.label() + " (" + t.env.get(envKey(t, "spring.profiles.active"))[1] + ")"; }
        else if (conf != null) { chosen = conf; ef.profileSource = "spring.profiles.active in " + m.rel + " configuration"; }
        else { chosen = "default"; ef.profileSource = "no active profile set: the 'default' profile"; }
        List<String> profiles = new ArrayList<>();
        for (Doc d : m.docs) if (d.profile() == null) for (MiniYaml.Entry e : d.entries())
            if (Claims.canonicalKey(e.key()).startsWith("spring.profiles.include")) for (String p : e.value().split(",")) if (!p.isBlank()) profiles.add(p.strip());
        for (String p : chosen.split(",")) if (!p.isBlank() && !profiles.contains(p.strip())) profiles.add(p.strip());
        // profile groups expand after their profile
        for (int i = 0; i < profiles.size(); i++) {
            String g = groupOf(m, profiles.get(i));
            if (g != null) for (String x : g.split(",")) if (!x.isBlank() && !profiles.contains(x.strip())) profiles.add(i + 1, x.strip());
        }
        ef.profiles.addAll(profiles);

        List<Map.Entry<String, List<Val>>> layers = new ArrayList<>();
        // 1. base documents: YAML first, .properties over it
        add(ef, m, d -> d.profile() == null && !d.properties(), "application (yaml)");
        add(ef, m, d -> d.profile() == null && d.properties(), "application (properties)");
        // 2. profile documents and files, in profile order (last wins)
        for (String p : profiles) {
            add(ef, m, d -> p.equals(d.profile()) && !d.profileSpecificFile(), "profile document '" + p + "'");
            add(ef, m, d -> p.equals(d.profile()) && d.profileSpecificFile() && !d.properties(), "application-" + p + " (yaml)");
            add(ef, m, d -> p.equals(d.profile()) && d.profileSpecificFile() && d.properties(), "application-" + p + " (properties)");
        }
        imports(ef, m, profiles);
        // 3. environment variables (relaxed binding), 4. SPRING_APPLICATION_JSON, 5. command-line arguments
        if (t != null) {
            ef.layers.add("environment of " + t.label());
            for (Map.Entry<String, String[]> e : t.env.entrySet()) {
                if (e.getKey().equals("SPRING_APPLICATION_JSON")) continue;
                String key = keyForEnv(ef, e.getKey());
                put(ef, new Val(key, e.getValue()[0], e.getValue()[1], "environment variable " + e.getKey() + " of " + t.label()));
            }
            String[] sj = t.env.get("SPRING_APPLICATION_JSON");
            if (sj != null && sj[0] != null) {
                ef.layers.add("SPRING_APPLICATION_JSON of " + t.label());
                try {
                    Object o = Json.parse(sj[0]);
                    if (o instanceof Map<?, ?> map) {
                        @SuppressWarnings("unchecked") Map<String, Object> f = Json.flatten((Map<String, Object>) map);
                        for (Map.Entry<String, Object> e : f.entrySet()) put(ef, new Val(e.getKey(), String.valueOf(e.getValue()), sj[1], "SPRING_APPLICATION_JSON of " + t.label()));
                    }
                } catch (RuntimeException bad) { notes.add(t.label() + ": SPRING_APPLICATION_JSON is not valid JSON; Spring Boot fails to start with it"); }
            }
            if (!t.args.isEmpty()) ef.layers.add("command-line arguments of " + t.label());
            for (String a : t.args) {
                if (!a.startsWith("--") || !a.contains("=")) continue;
                put(ef, new Val(a.substring(2, a.indexOf('=')), a.substring(a.indexOf('=') + 1), t.where, "command-line argument of " + t.label()));
            }
        }
        return ef;
    }

    private interface DocFilter { boolean test(Doc d); }

    private void add(Effective ef, Module m, DocFilter f, String layer) {
        boolean any = false;
        for (Doc d : m.docs) {
            if (!f.test(d)) continue;
            any = true;
            for (MiniYaml.Entry e : d.entries()) put(ef, new Val(e.key(), e.value(), d.file() + ":" + e.line(), layer));
        }
        if (any) ef.layers.add(layer);
    }

    private static void put(Effective ef, Val v) {
        List<Val> l = ef.values.computeIfAbsent(Claims.canonicalKey(v.key()), k -> new ArrayList<>());
        l.add(0, v);
    }

    /** spring.config.import=[optional:]classpath:x.(properties|yml|yaml), with its profile variants; imported values win over the importer. */
    private void imports(Effective ef, Module m, List<String> profiles) {
        Val imp = ef.get("spring.config.import");
        if (imp == null) return;
        for (String raw : imp.value().split(",")) {
            String s = raw.strip();
            boolean optional = s.startsWith("optional:");
            if (optional) s = s.substring(9);
            if (!s.startsWith("classpath:")) {
                if (!s.isEmpty()) notes.add(m.name + ": spring.config.import " + s + " (" + imp.where() + ") is not read: only classpath: files are");
                continue;
            }
            String rel = s.substring(10).replaceFirst("^/", "");
            if (rel.contains("..") || !rel.matches("[\\w./-]+\\.(properties|ya?ml)")) continue;
            List<String> names = new ArrayList<>(List.of(rel));
            int dot = rel.lastIndexOf('.');
            for (String p : profiles) names.add(rel.substring(0, dot) + "-" + p + rel.substring(dot));
            boolean found = false;
            for (String n : names) {
                Path f = find(m, n);
                if (f == null) continue;
                found = true;
                try {
                    String text = TextFiles.readAll(f, fallback);
                    List<MiniYaml.Entry> entries = new ArrayList<>();
                    if (n.endsWith(".properties")) entries.addAll(Audit.properties(text));
                    else for (MiniYaml.Node d : MiniYaml.parseAll(text)) entries.addAll(MiniYaml.flatten(d));
                    String where = TextFiles.rel(root, f);
                    ef.layers.add("import " + where);
                    for (MiniYaml.Entry e : entries) put(ef, new Val(e.key(), e.value(), where + ":" + e.line(), "import " + n));
                } catch (IOException e) { notes.add("cannot read " + f); }
            }
            if (!found && !optional) notes.add(m.name + ": spring.config.import " + raw.strip() + " (" + imp.where() + ") is not found in any module's resources: if it is not on the classpath at runtime, startup fails");
        }
    }

    private Path find(Module m, String rel) {
        for (Path r : m.resources) { Path f = r.resolve(rel); if (Files.isRegularFile(f)) return f; }
        for (Module o : modules.values()) for (Path r : o.resources) { Path f = r.resolve(rel); if (Files.isRegularFile(f)) return f; }
        return null;
    }

    private static String groupOf(Module m, String p) {
        String want = Claims.canonicalKey("spring.profiles.group." + p);
        String v = null;
        for (Doc d : m.docs) if (d.profile() == null) for (MiniYaml.Entry e : d.entries()) {
            String k = Claims.canonicalKey(e.key()).replaceAll("\\[\\d+]$", "");
            if (k.equals(want)) v = v == null ? e.value() : v + "," + e.value();
        }
        return v;
    }

    /** The property an environment variable binds to: an existing key whose relaxed name matches, else the lower-case dotted form. */
    static String keyForEnv(Effective ef, String env) {
        for (List<Val> l : ef.values.values()) for (Val v : l) if (Audit.envName(v.key()).equals(env)) return v.key();
        return env.toLowerCase(Locale.ROOT).replace('_', '.');
    }

    private static String envKey(Target t, String key) {
        String n = Audit.envName(key);
        return t.env.containsKey(n) ? n : null;
    }

    private static String envValue(Target t, String key) { String k = envKey(t, key); return k == null ? null : t.env.get(k)[0]; }

    private static String argValue(Target t, String key) {
        for (String a : t.args) if (a.startsWith("--" + key + "=")) return a.substring(key.length() + 3);
        return null;
    }

    private static String jsonValue(Target t, String key) {
        String[] sj = t.env.get("SPRING_APPLICATION_JSON");
        if (sj == null || sj[0] == null) return null;
        try {
            Object o = Json.parse(sj[0]);
            if (!(o instanceof Map<?, ?> map)) return null;
            @SuppressWarnings("unchecked") Map<String, Object> f = Json.flatten((Map<String, Object>) map);
            for (Map.Entry<String, Object> e : f.entrySet()) if (Claims.canonicalKey(e.getKey()).equals(Claims.canonicalKey(key))) return String.valueOf(e.getValue());
        } catch (RuntimeException ignored) { /* reported elsewhere */ }
        return null;
    }

    /** Resolves ${...} in a value with the effective configuration and the target's environment; null when a placeholder has no value and no default. */
    String resolve(Effective ef, Target t, String v, int depth) {
        if (v == null || !v.contains("${") || depth > 8) return v;
        Matcher m = PLACEHOLDER.matcher(v);
        StringBuilder b = new StringBuilder();
        while (m.find()) {
            String name = m.group(1).strip();
            String r = ef.value(name);
            if (r == null && t != null && t.env.containsKey(name)) r = t.env.get(name)[0] == null ? "[from secret]" : t.env.get(name)[0];
            if (r == null && t != null && t.env.containsKey(Audit.envName(name))) r = t.env.get(Audit.envName(name))[0];
            if (r == null) r = m.group(2);
            if (r == null) return null;
            m.appendReplacement(b, Matcher.quoteReplacement(resolve(ef, t, r, depth + 1) == null ? "" : resolve(ef, t, r, depth + 1)));
        }
        m.appendTail(b);
        return b.toString();
    }

    // ------------------------------------------------------------------ deployment-level checks

    /** Placeholders without a value, profile names and environment variable names that are near misses. */
    void checkTarget(Target t, Effective ef, Module m) {
        // a profile that has no document while a near name has one
        Set<String> known = new LinkedHashSet<>();
        for (Doc d : m.docs) if (d.profile() != null) known.add(d.profile());
        for (String p : ef.profiles) {
            if (p.equals("default") || known.contains(p) || groupOf(m, p) != null) continue;
            for (String k : known) if (DataIntel.distance(p.toLowerCase(Locale.ROOT), k.toLowerCase(Locale.ROOT)) <= 2 && Math.abs(p.length() - k.length()) <= 2) {
                addFinding(new Finding("MEDIUM", "CONFIG_PROFILE_NEAR_MISS", t.where, t.label() + " activates profile '" + p + "' (" + ef.profileSource + "), which has no configuration in "
                        + m.name + ", while profile '" + k + "' has: the application starts with the base configuration only", "profiles with configuration: " + known, "use '" + k + "' if that is the intended profile"));
                break;
            }
        }
        // environment variables one or two characters away from a property's relaxed name
        Set<String> envNames = new LinkedHashSet<>();
        Set<String> placeholders = new LinkedHashSet<>();
        for (List<Val> l : ef.values.values()) for (Val v : l) {
            if (!v.layer().startsWith("environment")) envNames.add(Audit.envName(v.key()));
            if (v.value() != null) { Matcher pm = PLACEHOLDER.matcher(v.value()); while (pm.find()) placeholders.add(pm.group(1).strip()); }
        }
        envNames.addAll(placeholders);
        for (Map.Entry<String, String[]> e : t.env.entrySet()) {
            String n = e.getKey();
            if (!n.contains("_") || !n.equals(n.toUpperCase(Locale.ROOT)) || envNames.contains(n) || setOutsideEnvironment(ef, n)) continue;
            if (placeholders.contains(n)) continue;
            for (String k : envNames) {
                if (!k.contains("_") || k.length() < 8) continue;
                int dist = DataIntel.distance(n, k);
                if (dist >= 1 && dist <= 2 && n.substring(0, n.indexOf('_')).equals(k.substring(0, k.indexOf('_')))) {
                    addFinding(new Finding("MEDIUM", "CONFIG_ENV_NEAR_MISS", e.getValue()[1], t.label() + " sets " + n + ", which binds to no property of " + m.name + "; "
                            + k + (placeholders.contains(k) ? " (a placeholder in the configuration)" : " (" + keyOfEnv(ef, k) + ")") + " differs by " + dist + " character(s): the intended override is probably ignored", n + " vs " + k, "rename it to " + k));
                    break;
                }
            }
        }
        // placeholders the deployment does not provide
        for (Map.Entry<String, List<Val>> e : ef.values.entrySet()) {
            Val v = e.getValue().get(0);
            if (v.value() == null || !v.value().contains("${")) continue;
            Matcher pm = PLACEHOLDER.matcher(v.value());
            while (pm.find()) {
                if (pm.group(2) != null) continue;
                String name = pm.group(1).strip();
                boolean provided = ef.value(name) != null || t.env.containsKey(name) || t.env.containsKey(Audit.envName(name));
                if (provided) continue;
                String hint = t.unknownEnvSources.isEmpty() ? "" : " (unless it comes from " + String.join(", ", t.unknownEnvSources) + ", which is not in the scan)";
                String leaf = v.key().substring(v.key().lastIndexOf('.') + 1);
                addFinding(new Finding(t.unknownEnvSources.isEmpty() ? "MEDIUM" : "LOW", "CONFIG_PLACEHOLDER_UNSET", v.where(), v.key() + (SECRET.matcher(leaf).matches() ? "" : " = " + v.value()) + " needs ${" + name + "}, which "
                        + t.label() + " does not set and which has no default" + hint + ": when the property is read (for most Spring settings: at startup) the application fails with "
                        + "\"Could not resolve placeholder\"", "set by: none of the configuration files, environment variables or arguments of " + t.label(),
                        "add " + name + " to the environment of " + t.name + " (from a Secret or ConfigMap for sensitive values), or give the placeholder a default"));
            }
        }
    }

    /** True when the variable binds to a property that a configuration file (not only the environment itself) defines. */
    private static boolean setOutsideEnvironment(Effective ef, String env) {
        List<Val> l = ef.values.get(Claims.canonicalKey(env.toLowerCase(Locale.ROOT).replace('_', '.')));
        if (l != null) for (Val v : l) if (!v.layer().startsWith("environment")) return true;
        return false;
    }

    private static String keyOfEnv(Effective ef, String env) {
        for (List<Val> l : ef.values.values()) for (Val v : l) if (Audit.envName(v.key()).equals(env)) return v.key();
        return env;
    }

    static String shown(String key, String value) {
        if (value == null) return "[from secret]";
        String leaf = key.substring(key.lastIndexOf('.') + 1);
        return (SECRET.matcher(leaf).matches() || LOOSE_SECRET.matcher(key).find()) && !value.matches("\\$\\{[^}:]+}") ? "[hidden, " + value.length() + " chars]" : Redactor.clean(value);
    }

    // ------------------------------------------------------------------ command

    static int command(Path root, Charset fallback, boolean json, String profile, String key, java.io.PrintStream out) throws IOException {
        Infra infra = Infra.scan(root, fallback);
        ConfigModel c = infra.config;
        List<String> forced = profile == null ? List.of() : List.of(profile.split(","));
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Module m : c.modules.values()) {
            List<Target> targets = new ArrayList<>();
            for (Target t : infra.targets) if (t.module != null && t.module.equals(m.dir)) targets.add(t);
            if (targets.isEmpty()) targets.add(null);
            for (Target t : targets) {
                Effective ef = c.effective(m, t, forced);
                if (t != null) c.checkTarget(t, ef, m);
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("module", m.rel);
                r.put("application", m.name);
                r.put("target", t == null ? null : t.label() + " (" + t.where + ")");
                r.put("profiles", ef.profiles);
                r.put("profileSource", ef.profileSource);
                r.put("layers", ef.layers);
                List<Object> vals = new ArrayList<>();
                for (List<Val> l : ef.values.values()) {
                    Val w = l.get(0);
                    boolean wanted = key != null ? Claims.canonicalKey(w.key()).equals(Claims.canonicalKey(key)) : l.size() > 1 || !w.layer().startsWith("application (");
                    if (!wanted) continue;
                    Map<String, Object> v = new LinkedHashMap<>();
                    v.put("key", w.key());
                    v.put("value", shown(w.key(), w.value()));
                    v.put("from", w.layer() + " (" + w.where() + ")");
                    List<String> over = new ArrayList<>();
                    for (Val o : l.subList(1, l.size())) over.add(shown(o.key(), o.value()) + " from " + o.layer() + " (" + o.where() + ")");
                    v.put("overrides", over);
                    vals.add(v);
                }
                r.put("values", vals);
                rows.add(r);
            }
        }
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "effective-configuration");
            o.put("modules", rows);
            o.put("findings", findingsJson(c.findings));
            o.put("notes", new ArrayList<>(c.notes));
            o.put("note", NOTE);
            out.println(Json.write(o));
            return 0;
        }
        out.println("GUARDIAN CONFIGURATION v" + Guardian.VERSION + " | modules=" + c.modules.size() + " deployments=" + infra.targets.size() + " findings=" + c.findings.size());
        for (Map<String, Object> r : rows) {
            out.println();
            out.println(r.get("application") + " (" + r.get("module") + ")" + (r.get("target") == null ? " — no deployment descriptor in the scan" : " as " + r.get("target")));
            out.println("  profiles: " + r.get("profiles") + " — " + r.get("profileSource"));
            out.println("  sources, lowest first: " + (stringList(r.get("layers")).isEmpty() ? "none (no application.properties/yml in this module)" : String.join(" < ", stringList(r.get("layers")))));
            List<?> vals = (List<?>) r.get("values");
            if (vals.isEmpty()) out.println("  " + (key == null ? "no value overridden by a profile, an import, the environment or arguments" : "key not set"));
            for (Object x : vals) {
                Map<?, ?> v = (Map<?, ?>) x;
                out.println("  " + v.get("key") + " = " + v.get("value") + "   ← " + v.get("from"));
                for (Object ov : (List<?>) v.get("overrides")) out.println("      overrides " + ov);
            }
        }
        printFindings(c.findings, out);
        if (!c.notes.isEmpty()) { out.println(); out.println("NOTES"); for (String n : c.notes) out.println("  - " + n); }
        out.println();
        out.println(NOTE);
        return 0;
    }

    static List<String> stringList(Object o) { List<String> l = new ArrayList<>(); for (Object x : (List<?>) o) l.add(String.valueOf(x)); return l; }

    static List<Object> findingsJson(List<Finding> fs) {
        List<Object> l = new ArrayList<>();
        for (Finding f : fs) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("severity", f.sev()); x.put("code", f.code()); x.put("location", f.where()); x.put("message", Redactor.clean(f.message()));
            x.put("evidence", Redactor.clean(f.evidence())); x.put("fix", f.fix());
            l.add(x);
        }
        return l;
    }

    static void printFindings(List<Finding> fs, java.io.PrintStream out) {
        if (fs.isEmpty()) return;
        out.println();
        out.println("FINDINGS");
        int i = 0;
        for (Finding f : fs) {
            out.println("[" + (++i) + "] " + f.sev() + " " + f.code() + "  " + f.where());
            out.println("    " + Redactor.clean(f.message()));
            if (f.evidence() != null) out.println("    evidence: " + Redactor.shorten(Redactor.clean(f.evidence()), 400));
            out.println("    fix: " + f.fix());
        }
    }

    static final String NOTE = "Effective configuration from files packaged in the jar, then environment variables, SPRING_APPLICATION_JSON and command-line arguments of each deployment "
            + "in the scan. Not visible: files outside the jar, spring.config.location, system properties, config servers, Vault, and environment set outside these descriptors. "
            + "Secret values are hidden.";
}
