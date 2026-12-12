package guardian;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Offline model of a Maven or Gradle build: modules, Java release, Spring Boot version, and the dependency tree resolved
 * from the local repository only (~/.m2/repository, the Gradle module cache). Maven semantics are followed where they
 * matter for evidence: parent inheritance, properties, dependencyManagement with BOM imports, scopes, optional and
 * excluded dependencies, and nearest-wins mediation (Gradle: highest version wins). Nothing is downloaded and no build
 * tool is run, so a dependency missing from the local repository is reported as UNRESOLVED rather than guessed.
 * Profiles are not activated.
 */
final class BuildModel {
    static final int MAX_NODES = 6000, MAX_DEPTH = 40, MAX_PARENTS = 25;

    record Coord(String group, String artifact, String version) {
        String ga() { return group + ":" + artifact; }
        @Override public String toString() { return group + ":" + artifact + ":" + version; }
    }

    static final class Dep {
        String group, artifact, version, scope, type = "jar", classifier;
        boolean optional;
        final List<String> exclusions = new ArrayList<>();
        String ga() { return group + ":" + artifact; }
        Dep copy() {
            Dep d = new Dep();
            d.group = group; d.artifact = artifact; d.version = version; d.scope = scope; d.type = type; d.classifier = classifier; d.optional = optional;
            d.exclusions.addAll(exclusions);
            return d;
        }
    }

    /** A pom.xml as written (nothing inherited or interpolated). */
    static final class Pom {
        Path file;
        String group, artifact, version, packaging = "jar", parentGroup, parentArtifact, parentVersion, parentRelativePath;
        final Map<String, String> props = new LinkedHashMap<>();
        final List<Dep> deps = new ArrayList<>(), managed = new ArrayList<>();
        final List<String> modules = new ArrayList<>();
        final Map<String, String> compiler = new LinkedHashMap<>();
    }

    /** A pom with its parents merged and properties interpolated. */
    static final class Effective {
        Coord coord;
        final Map<String, String> props = new LinkedHashMap<>();
        final List<Dep> rawDeps = new ArrayList<>(), rawManaged = new ArrayList<>(), rawImports = new ArrayList<>();
        final List<Dep> deps = new ArrayList<>();
        final Map<String, Dep> managed = new LinkedHashMap<>();
        final Map<String, String> compiler = new LinkedHashMap<>();
        final List<Coord> parents = new ArrayList<>();
        final List<String> problems = new ArrayList<>();
        String packaging = "jar";
    }

    record Resolved(String group, String artifact, String version, String scope, int depth, String via, Path jar, String versionSource,
                    boolean optional, Path reactorDir) {
        String ga() { return group + ":" + artifact; }
        String coord() { return group + ":" + artifact + ":" + version; }
    }

    record Conflict(String ga, String kept, String omitted, String via) {}

    record Finding(String severity, String code, String module, String location, String message, String fix) {}

    static final class Module {
        String name, build, javaRelease, javaReleaseFrom, bootVersion, bootVersionFrom;
        Path dir;
        Effective model;
        final List<Resolved> declared = new ArrayList<>(), all = new ArrayList<>();
        final List<String> unresolved = new ArrayList<>(), notes = new ArrayList<>();
        final List<Conflict> conflicts = new ArrayList<>();
        final List<Path> sourceRoots = new ArrayList<>();
        Coord coord;
    }

    final Path root, m2, gradleCache;
    final List<Module> modules = new ArrayList<>();
    final List<Finding> findings = new ArrayList<>();
    private final Map<String, Pom> pomCache = new HashMap<>();
    private final Map<String, Effective> effCache = new HashMap<>();
    private final Map<String, Module> reactor = new LinkedHashMap<>();
    boolean capped;

    private BuildModel(Path root, Path m2, Path gradleCache) {
        this.root = root;
        this.m2 = m2;
        this.gradleCache = gradleCache;
    }

    // ------------------------------------------------------------------ entry points

    static BuildModel load(Path root) throws IOException {
        BuildModel b = new BuildModel(root, localRepository(), gradleCache());
        TextFiles.Scan poms = TextFiles.scan(root, n -> n.equals("pom.xml"), true, 2000);
        TextFiles.Scan gradles = TextFiles.scan(root, n -> n.equals("build.gradle") || n.equals("build.gradle.kts"), true, 2000);
        b.capped = poms.capped() || gradles.capped();
        for (Path p : poms.files()) {
            Pom pom = b.readPom(p);
            if (pom == null) {
                b.findings.add(new Finding("LOW", "UNREADABLE_POM", TextFiles.rel(root, p.getParent()), TextFiles.rel(root, p),
                        "pom.xml could not be parsed (malformed XML, a DOCTYPE, or larger than 8 MB); the module is left out", "check the file; DOCTYPEs are rejected on purpose"));
                continue;
            }
            Module m = new Module();
            m.build = "maven";
            m.dir = p.getParent();
            m.name = TextFiles.rel(root, m.dir);
            m.model = b.effective(pom, new HashSet<>());
            m.coord = m.model.coord;
            b.reactor.put(m.coord.ga(), m);
            b.modules.add(m);
        }
        Set<Path> mavenDirs = new HashSet<>();
        for (Module m : b.modules) mavenDirs.add(m.dir);
        for (Path g : gradles.files()) if (!mavenDirs.contains(g.getParent())) b.modules.add(b.gradleModule(g));
        for (Module m : b.modules) {
            for (String s : List.of("src/main/java", "src/main/kotlin", "target/generated-sources/annotations", "build/generated/sources/annotationProcessor/java/main")) {
                Path sr = m.dir.resolve(s);
                if (Files.isDirectory(sr)) m.sourceRoots.add(sr);
            }
            if ("maven".equals(m.build)) {
                b.javaAndBoot(m);
                b.resolveTree(m, false);
            }
        }
        b.checks();
        return b;
    }

    /** settings.xml localRepository, else ~/.m2/repository. GUARDIAN_M2_REPO overrides both. */
    static Path localRepository() {
        String env = System.getenv("GUARDIAN_M2_REPO");
        if (env != null && !env.isBlank()) return Path.of(env);
        Path home = Path.of(System.getProperty("user.home"), ".m2");
        Path settings = home.resolve("settings.xml");
        if (Files.isRegularFile(settings)) {
            try {
                Matcher m = Pattern.compile("<localRepository>\\s*([^<]+?)\\s*</localRepository>").matcher(Files.readString(settings, StandardCharsets.UTF_8));
                if (m.find()) return Path.of(m.group(1).replace("${user.home}", System.getProperty("user.home")));
            } catch (IOException | RuntimeException ignored) { /* default below */ }
        }
        return home.resolve("repository");
    }

    static Path gradleCache() {
        String env = System.getenv("GUARDIAN_GRADLE_CACHE");
        if (env != null && !env.isBlank()) return Path.of(env);
        String gh = System.getenv("GRADLE_USER_HOME");
        Path base = gh != null && !gh.isBlank() ? Path.of(gh) : Path.of(System.getProperty("user.home"), ".gradle");
        return base.resolve("caches").resolve("modules-2").resolve("files-2.1");
    }

    // ------------------------------------------------------------------ pom reading

    private DocumentBuilder xml;

    private DocumentBuilder parser() throws Exception {
        if (xml != null) { xml.reset(); return xml; }
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setFeature("http://xml.org/sax/features/external-general-entities", false);
        f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        f.setXIncludeAware(false);
        f.setExpandEntityReferences(false);
        f.setNamespaceAware(false);
        xml = f.newDocumentBuilder();
        xml.setErrorHandler(new org.xml.sax.helpers.DefaultHandler()); // silent: a broken pom is reported, not printed
        return xml;
    }

    Pom readPom(Path file) {
        String key = file.toAbsolutePath().normalize().toString();
        if (pomCache.containsKey(key)) return pomCache.get(key);
        Pom p = null;
        try (InputStream in = Files.newInputStream(file)) {
            if (Files.size(file) > 8_000_000) throw new IOException("pom too large");
            Document d = parser().parse(in);
            Element prj = d.getDocumentElement();
            p = new Pom();
            p.file = file;
            p.group = text(prj, "groupId");
            p.artifact = text(prj, "artifactId");
            p.version = text(prj, "version");
            String pk = text(prj, "packaging");
            if (pk != null) p.packaging = pk;
            Element parent = child(prj, "parent");
            if (parent != null) {
                p.parentGroup = text(parent, "groupId");
                p.parentArtifact = text(parent, "artifactId");
                p.parentVersion = text(parent, "version");
                p.parentRelativePath = parent.getElementsByTagName("relativePath").getLength() > 0 ? nz(text(parent, "relativePath")) : "../pom.xml";
            }
            Element props = child(prj, "properties");
            if (props != null) for (Element e : children(props)) p.props.put(e.getTagName(), e.getTextContent().strip());
            Element deps = child(prj, "dependencies");
            if (deps != null) for (Element e : children(deps)) if (e.getTagName().equals("dependency")) p.deps.add(dep(e));
            Element dm = child(prj, "dependencyManagement");
            Element dmd = dm == null ? null : child(dm, "dependencies");
            if (dmd != null) for (Element e : children(dmd)) if (e.getTagName().equals("dependency")) p.managed.add(dep(e));
            Element mods = child(prj, "modules");
            if (mods != null) for (Element e : children(mods)) p.modules.add(e.getTextContent().strip());
            Element build = child(prj, "build");
            for (Element plugins : build == null ? new Element[0] : new Element[] {child(build, "plugins"), pluginManagement(build)}) {
                if (plugins == null) continue;
                for (Element pl : children(plugins)) {
                    if (!"maven-compiler-plugin".equals(text(pl, "artifactId"))) continue;
                    Element cfg = child(pl, "configuration");
                    if (cfg != null) for (String k : List.of("release", "source", "target")) if (text(cfg, k) != null) p.compiler.putIfAbsent(k, text(cfg, k));
                }
            }
        } catch (Exception e) {
            p = null;
        }
        pomCache.put(key, p);
        return p;
    }

    private static Element pluginManagement(Element build) {
        Element pm = child(build, "pluginManagement");
        return pm == null ? null : child(pm, "plugins");
    }

    private static Dep dep(Element e) {
        Dep d = new Dep();
        d.group = text(e, "groupId");
        d.artifact = text(e, "artifactId");
        d.version = text(e, "version");
        d.scope = text(e, "scope");
        String t = text(e, "type");
        if (t != null) d.type = t;
        d.classifier = text(e, "classifier");
        d.optional = "true".equalsIgnoreCase(text(e, "optional"));
        Element ex = child(e, "exclusions");
        if (ex != null) for (Element x : children(ex)) d.exclusions.add(nz(text(x, "groupId")) + ":" + nz(text(x, "artifactId")));
        return d;
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static Element child(Element e, String name) {
        if (e == null) return null;
        for (Node n = e.getFirstChild(); n != null; n = n.getNextSibling()) if (n instanceof Element && ((Element) n).getTagName().equals(name)) return (Element) n;
        return null;
    }

    private static List<Element> children(Element e) {
        List<Element> r = new ArrayList<>();
        NodeList nl = e.getChildNodes();
        for (int i = 0; i < nl.getLength(); i++) if (nl.item(i) instanceof Element) r.add((Element) nl.item(i));
        return r;
    }

    private static String text(Element e, String name) {
        Element c = child(e, name);
        if (c == null) return null;
        String t = c.getTextContent().strip();
        return t.isEmpty() ? null : t;
    }

    // ------------------------------------------------------------------ repositories

    Path repoFile(String g, String a, String v, String classifier, String ext) {
        if (g == null || a == null || v == null || v.contains("${")) return null;
        String name = a + "-" + v + (classifier == null ? "" : "-" + classifier) + "." + ext;
        Path p = m2.resolve(g.replace('.', '/')).resolve(a).resolve(v).resolve(name);
        if (Files.isRegularFile(p)) return p;
        Path gdir = gradleCache.resolve(g).resolve(a).resolve(v);
        if (Files.isDirectory(gdir)) {
            try (var s = Files.list(gdir)) {
                for (Path hash : (Iterable<Path>) s::iterator) {
                    Path f = hash.resolve(name);
                    if (Files.isRegularFile(f)) return f;
                }
            } catch (IOException ignored) { /* not found */ }
        }
        return null;
    }

    Effective effectiveOf(String g, String a, String v, Set<String> stack) {
        String key = g + ":" + a + ":" + v;
        if (effCache.containsKey(key)) return effCache.get(key);
        Path pf = repoFile(g, a, v, null, "pom");
        Pom p = pf == null ? null : readPom(pf);
        Effective e = p == null ? null : effective(p, stack);
        effCache.put(key, e);
        return e;
    }

    Effective effective(Pom p, Set<String> stack) {
        String key = p.file.toAbsolutePath().normalize().toString();
        if (effCache.containsKey(key)) return effCache.get(key);
        Effective e = new Effective();
        if (!stack.add(key) || stack.size() > MAX_PARENTS) {
            e.problems.add("parent cycle or chain too long at " + p.file);
            e.coord = new Coord(nz(p.group), nz(p.artifact), nz(p.version));
            return e;
        }
        Effective parent = null;
        if (p.parentArtifact != null) {
            Pom pp = null;
            if (p.parentRelativePath != null && !p.parentRelativePath.isEmpty()) {
                Path rel = p.file.getParent().resolve(p.parentRelativePath).normalize();
                if (Files.isDirectory(rel)) rel = rel.resolve("pom.xml");
                Pom cand = Files.isRegularFile(rel) ? readPom(rel) : null;
                if (cand != null && p.parentArtifact.equals(cand.artifact)) pp = cand;
            }
            if (pp != null) parent = effective(pp, stack);
            else {
                Path pf = repoFile(p.parentGroup, p.parentArtifact, p.parentVersion, null, "pom");
                Pom rp = pf == null ? null : readPom(pf);
                if (rp != null) parent = effective(rp, stack);
                else e.problems.add("parent " + p.parentGroup + ":" + p.parentArtifact + ":" + p.parentVersion + " is not in the local repository");
            }
        }
        if (parent != null) {
            e.props.putAll(parent.props);
            e.rawManaged.addAll(parent.rawManaged);
            e.rawImports.addAll(parent.rawImports);
            e.rawDeps.addAll(parent.rawDeps);
            e.compiler.putAll(parent.compiler);
            e.parents.addAll(parent.parents);
            e.problems.addAll(parent.problems);
        }
        String g = p.group != null ? p.group : p.parentGroup;
        String v = p.version != null ? p.version : p.parentVersion;
        e.props.putAll(p.props);
        e.props.put("project.groupId", nz(g));
        e.props.put("project.artifactId", nz(p.artifact));
        e.props.put("project.version", nz(v));
        e.props.put("pom.version", nz(v));
        e.props.put("version", nz(v));
        e.props.put("project.packaging", p.packaging);
        if (p.parentArtifact != null) {
            e.props.put("project.parent.groupId", nz(p.parentGroup));
            e.props.put("project.parent.artifactId", p.parentArtifact);
            e.props.put("project.parent.version", nz(p.parentVersion));
            e.parents.add(0, new Coord(nz(p.parentGroup), p.parentArtifact, nz(p.parentVersion)));
        }
        e.props.put("project.basedir", p.file.getParent().toString());
        e.packaging = p.packaging;
        e.coord = new Coord(interpolate(nz(g), e.props), interpolate(nz(p.artifact), e.props), interpolate(nz(v), e.props));
        for (Dep d : p.managed) {
            if ("import".equals(d.scope) && "pom".equals(d.type)) e.rawImports.add(d.copy());
            else e.rawManaged.add(d.copy());
        }
        e.compiler.putAll(p.compiler);
        for (Dep d : p.deps) e.rawDeps.add(d.copy());
        // interpolate with the final properties: a child property overrides the value used in an inherited section
        for (Dep raw : e.rawManaged) { Dep d = interpolated(raw, e.props); e.managed.put(d.ga(), d); }
        for (Dep raw : e.rawImports) {
            Dep d = interpolated(raw, e.props);
            Effective bom = effectiveOf(d.group, d.artifact, d.version, new HashSet<>(stack));
            if (bom == null) { e.problems.add("imported BOM " + d.group + ":" + d.artifact + ":" + d.version + " is not in the local repository"); continue; }
            for (Map.Entry<String, Dep> me : bom.managed.entrySet()) e.managed.putIfAbsent(me.getKey(), me.getValue());
        }
        Map<String, Dep> deps = new LinkedHashMap<>();
        for (Dep raw : e.rawDeps) {
            Dep d = interpolated(raw, e.props);
            Dep m = e.managed.get(d.ga());
            if (m != null) {
                if (d.version == null) d.version = m.version;
                if (d.scope == null) d.scope = m.scope;
                if (d.exclusions.isEmpty()) d.exclusions.addAll(m.exclusions);
            }
            deps.put(d.ga() + ":" + d.type + ":" + nz(d.classifier), d);
        }
        e.deps.addAll(deps.values());
        for (Map.Entry<String, String> c : new ArrayList<>(e.compiler.entrySet())) e.compiler.put(c.getKey(), interpolate(c.getValue(), e.props));
        stack.remove(key);
        effCache.put(key, e);
        return e;
    }

    private static Dep interpolated(Dep raw, Map<String, String> props) {
        Dep d = raw.copy();
        d.group = interpolate(d.group, props);
        d.artifact = interpolate(d.artifact, props);
        d.version = interpolate(d.version, props);
        d.scope = interpolate(d.scope, props);
        d.classifier = interpolate(d.classifier, props);
        d.type = interpolate(d.type, props);
        return d;
    }

    private static final Pattern PROP = Pattern.compile("\\$\\{([^}]+)}");

    static String interpolate(String s, Map<String, String> props) {
        if (s == null) return null;
        for (int pass = 0; pass < 10 && s.contains("${"); pass++) {
            Matcher m = PROP.matcher(s);
            StringBuilder b = new StringBuilder();
            boolean changed = false;
            while (m.find()) {
                String v = props.get(m.group(1));
                if (v != null) changed = true;
                m.appendReplacement(b, Matcher.quoteReplacement(v != null ? v : m.group()));
            }
            m.appendTail(b);
            s = b.toString();
            if (!changed) break;
        }
        return s;
    }

    // ------------------------------------------------------------------ Java and Spring Boot versions

    private void javaAndBoot(Module m) {
        Effective e = m.model;
        String[][] sources = {
            {e.compiler.get("release"), "maven-compiler-plugin <release>"},
            {e.props.get("maven.compiler.release"), "maven.compiler.release"},
            {e.props.get("java.version"), "java.version"},
            {e.compiler.get("target"), "maven-compiler-plugin <target>"},
            {e.props.get("maven.compiler.target"), "maven.compiler.target"},
            {e.props.get("maven.compiler.source"), "maven.compiler.source"},
        };
        for (String[] s : sources) {
            if (s[0] != null && !s[0].contains("${")) { m.javaRelease = s[0].replaceFirst("^1\\.", ""); m.javaReleaseFrom = s[1]; break; }
        }
        for (Coord c : e.parents) {
            if (c.group().equals("org.springframework.boot") && (c.artifact().equals("spring-boot-starter-parent") || c.artifact().equals("spring-boot-dependencies"))) {
                m.bootVersion = c.version(); m.bootVersionFrom = "parent " + c.artifact(); break;
            }
        }
        if (m.bootVersion == null) {
            Dep d = e.managed.get("org.springframework.boot:spring-boot");
            if (d != null && d.version != null && !d.version.contains("${")) { m.bootVersion = d.version; m.bootVersionFrom = "managed org.springframework.boot:spring-boot"; }
        }
    }

    static int major(String version) {
        if (version == null) return -1;
        Matcher m = Pattern.compile("^(\\d+)").matcher(version.strip());
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    // ------------------------------------------------------------------ dependency tree

    private static final Map<String, Integer> SCOPE_ORDER = Map.of("compile", 0, "provided", 1, "runtime", 2, "test", 3, "system", 1);

    private static String mediate(String parent, String child) {
        child = child == null ? "compile" : child;
        if (parent.equals("compile")) return child.equals("runtime") ? "runtime" : "compile";
        if (parent.equals("runtime")) return "runtime";
        return parent; // provided, test
    }

    private record Step(Dep dep, int depth, String scope, String via, Set<String> exclusions, boolean managedByRoot) {}

    void resolveTree(Module m, boolean highestWins) {
        Effective root = m.model;
        Deque<Step> queue = new ArrayDeque<>();
        for (Dep d : root.deps) {
            Dep c = d.copy();
            if (c.version == null) {
                if (!m.model.problems.isEmpty()) {   // a parent or BOM we could not read may well manage it
                    m.notes.add(c.ga() + " has no version here; it may come from a parent or BOM that is not in the local repository");
                    continue;
                }
                findings.add(new Finding("HIGH", "MISSING_VERSION", m.name, TextFiles.rel(this.root, m.dir.resolve(m.build.equals("maven") ? "pom.xml" : "build.gradle")),
                        c.ga() + " has no version and no dependencyManagement entry provides one: the build cannot resolve it", "declare a version or import the BOM that manages it"));
                continue;
            }
            queue.add(new Step(c, 1, c.scope == null ? "compile" : c.scope, null, new HashSet<>(c.exclusions), false));
        }
        // Phase 1: versions, nearest first (Maven) or highest (Gradle). Phase 2 below derives scopes from the edges of the
        // winning nodes, widening a node reached first through a test dependency when a compile path also reaches it.
        Map<String, Resolved> seen = new LinkedHashMap<>();
        Map<String, List<String[]>> edges = new HashMap<>();
        Set<String> pomTyped = new HashSet<>();
        int nodes = 0;
        while (!queue.isEmpty()) {
            Step n = queue.poll();
            if (++nodes > MAX_NODES) { m.notes.add("dependency tree capped at " + MAX_NODES + " nodes"); break; }
            Dep d = n.dep();
            String ga = d.ga();
            Resolved prev = seen.get(ga);
            if (prev != null) {
                if (!prev.version().equals(d.version)) {
                    boolean replace = highestWins && compareVersions(d.version, prev.version()) > 0;
                    m.conflicts.add(new Conflict(ga, replace ? d.version : prev.version(), replace ? prev.version() : d.version, n.via()));
                    if (replace) seen.put(ga, resolved(d, n, m));
                }
                continue;
            }
            Resolved r = resolved(d, n, m);
            seen.put(ga, r);
            if ("pom".equals(d.type)) pomTyped.add(ga);
            if (n.depth() == 1) m.declared.add(r);
            if (n.depth() >= MAX_DEPTH) continue;
            Effective child;
            Module rm = reactor.get(ga);
            if (rm != null) child = rm.model;
            else child = effectiveOf(d.group, d.artifact, d.version, new HashSet<>());
            if (child == null) continue;
            for (Dep cd : child.deps) {
                String cs = cd.scope == null ? "compile" : cd.scope;
                if (cd.optional || cs.equals("test") || cs.equals("provided") || cs.equals("system") || cs.equals("import")) continue;
                if (n.exclusions().contains(cd.ga()) || n.exclusions().contains(cd.group + ":*") || n.exclusions().contains("*:*")) continue;
                Dep x = cd.copy();
                Dep managed = root.managed.get(x.ga());
                boolean byRoot = managed != null && managed.version != null;
                if (byRoot) x.version = managed.version;
                if (x.version == null) continue;
                Set<String> excl = new HashSet<>(n.exclusions());
                excl.addAll(x.exclusions);
                x.scope = cs;
                queue.add(new Step(x, n.depth() + 1, cs, (n.via() == null ? "" : n.via() + " > ") + d.ga(), excl, byRoot));
                edges.computeIfAbsent(ga, k -> new ArrayList<>()).add(new String[] {x.ga(), cs});
            }
        }
        Map<String, String> scope = new HashMap<>();
        Deque<String> work = new ArrayDeque<>();
        for (Resolved r : m.declared) { scope.put(r.ga(), r.scope()); work.add(r.ga()); }
        while (!work.isEmpty()) {
            String p = work.poll();
            for (String[] e : edges.getOrDefault(p, List.of())) {
                String cand = mediate(scope.get(p), e[1]), cur = scope.get(e[0]);
                if (cur == null || SCOPE_ORDER.getOrDefault(cand, 9) < SCOPE_ORDER.getOrDefault(cur, 9)) { scope.put(e[0], cand); work.add(e[0]); }
            }
        }
        for (Resolved r : seen.values()) {
            String sc = scope.getOrDefault(r.ga(), r.scope());
            Resolved x = sc.equals(r.scope()) ? r : new Resolved(r.group(), r.artifact(), r.version(), sc, r.depth(), r.via(), r.jar(), r.versionSource(), r.optional(), r.reactorDir());
            m.all.add(x);
            if (x.jar() == null && x.reactorDir() == null && !pomTyped.contains(x.ga())) m.unresolved.add(x.coord());
        }
    }

    private Resolved resolved(Dep d, Step n, Module m) {
        Module rm = reactor.get(d.ga());
        Path jar = rm != null || "pom".equals(d.type) ? null : repoFile(d.group, d.artifact, d.version, d.classifier, "jar");
        String source;
        if (n.depth() == 1) {
            Dep raw = null;
            for (Dep x : m.model.rawDeps) if (d.artifact.equals(interpolate(x.artifact, m.model.props))) raw = x;
            source = raw != null && raw.version != null ? "declared" : "dependencyManagement";
        } else source = n.managedByRoot() ? "dependencyManagement (root)" : "transitive";
        return new Resolved(d.group, d.artifact, d.version, n.scope(), n.depth(), n.via(), jar, source, d.optional, rm == null ? null : rm.dir);
    }

    static int compareVersions(String a, String b) {
        String[] x = a.split("[.\\-]"), y = b.split("[.\\-]");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            String p = i < x.length ? x[i] : "", q = i < y.length ? y[i] : "";
            boolean pn = p.matches("\\d+"), qn = q.matches("\\d+");
            if (pn && qn) {
                int c = Long.compare(Long.parseLong(p), Long.parseLong(q));
                if (c != 0) return c;
            } else if (pn != qn) {
                if (p.isEmpty()) return q.matches("(?i)ga|final|release") ? 0 : 1;   // 1.0 > 1.0-RC1
                if (q.isEmpty()) return p.matches("(?i)ga|final|release") ? 0 : -1;
                return pn ? 1 : -1;
            } else {
                int c = p.compareToIgnoreCase(q);
                if (c != 0) return c;
            }
        }
        return 0;
    }

    // ------------------------------------------------------------------ Gradle (declared dependencies)

    private static final Pattern G_PLUGIN = Pattern.compile("id\\s*\\(?\\s*[\"']([\\w.-]+)[\"']\\s*\\)?\\s*version\\s*\\(?\\s*[\"']([^\"']+)[\"']");
    private static final Pattern G_DEP = Pattern.compile("(?m)^\\s*(implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|annotationProcessor|developmentOnly)"
            + "\\s*\\(?\\s*(?:(platform|enforcedPlatform)\\s*\\(\\s*)?[\"']([^\"':\\s]+):([^\"':\\s]+)(?::([^\"':\\s]+))?(?::([^\"'\\s]+))?[\"']");
    private static final Pattern G_DEP_MAP = Pattern.compile("(?m)^\\s*(implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly)\\s*\\(?\\s*group\\s*[:=]\\s*[\"']([^\"']+)[\"']\\s*,\\s*name\\s*[:=]\\s*[\"']([^\"']+)[\"'](?:\\s*,\\s*version\\s*[:=]\\s*[\"']([^\"']+)[\"'])?");
    private static final Pattern G_PROJECT = Pattern.compile("(?m)^\\s*(implementation|api|compileOnly|runtimeOnly|testImplementation)\\s*\\(?\\s*project\\s*\\(\\s*[\"']:?([^\"']+)[\"']");
    private static final Pattern G_JAVA = Pattern.compile("(?:languageVersion\\s*(?:=|\\.set\\s*\\()\\s*JavaLanguageVersion\\.of\\s*\\(\\s*(\\d+)|jvmToolchain\\s*\\(\\s*(\\d+)|sourceCompatibility\\s*=\\s*[\"']?(?:JavaVersion\\.VERSION_)?(?:1[._])?(\\d+))");

    private Module gradleModule(Path buildFile) throws IOException {
        Module m = new Module();
        m.build = "gradle";
        m.dir = buildFile.getParent();
        m.name = TextFiles.rel(root, m.dir);
        m.model = new Effective();
        m.coord = new Coord("", m.dir.getFileName() == null ? m.name : m.dir.getFileName().toString(), "");
        m.model.coord = m.coord;
        StringBuilder text = new StringBuilder(TextFiles.readAll(buildFile, StandardCharsets.UTF_8));
        Path rootBuild = null;
        for (Path p = m.dir.getParent(); p != null && p.startsWith(root); p = p.getParent()) {
            for (String n : List.of("build.gradle", "build.gradle.kts")) if (Files.isRegularFile(p.resolve(n))) rootBuild = p.resolve(n);
        }
        if (rootBuild != null) text.append('\n').append(TextFiles.readAll(rootBuild, StandardCharsets.UTF_8)); // plugin versions and subprojects{} in the root build
        String t = text.toString();
        Matcher pm = G_PLUGIN.matcher(t);
        while (pm.find()) if (pm.group(1).equals("org.springframework.boot")) { m.bootVersion = pm.group(2); m.bootVersionFrom = "Gradle plugin org.springframework.boot"; }
        Matcher jm = G_JAVA.matcher(t);
        if (jm.find()) {
            m.javaRelease = jm.group(1) != null ? jm.group(1) : jm.group(2) != null ? jm.group(2) : jm.group(3);
            m.javaReleaseFrom = jm.group(1) != null ? "toolchain languageVersion" : jm.group(2) != null ? "jvmToolchain" : "sourceCompatibility";
        }
        Map<String, Dep> managed = new LinkedHashMap<>();
        List<Dep> boms = new ArrayList<>();
        if (m.bootVersion != null) { Dep b = new Dep(); b.group = "org.springframework.boot"; b.artifact = "spring-boot-dependencies"; b.version = m.bootVersion; boms.add(b); }
        List<Dep> declared = new ArrayList<>();
        Matcher dm = G_DEP.matcher(t);
        while (dm.find()) {
            Dep d = new Dep();
            d.group = dm.group(3); d.artifact = dm.group(4); d.version = dm.group(5); d.classifier = dm.group(6);
            d.scope = gradleScope(dm.group(1));
            if (dm.group(2) != null) boms.add(d); else declared.add(d);
        }
        dm = G_DEP_MAP.matcher(t);
        while (dm.find()) { Dep d = new Dep(); d.group = dm.group(2); d.artifact = dm.group(3); d.version = dm.group(4); d.scope = gradleScope(dm.group(1)); declared.add(d); }
        for (Dep b : boms) {
            Effective e = effectiveOf(b.group, b.artifact, b.version, new HashSet<>());
            if (e == null) { m.model.problems.add("BOM " + b.group + ":" + b.artifact + ":" + b.version + " is not in the local repository or Gradle cache"); continue; }
            for (Map.Entry<String, Dep> me : e.managed.entrySet()) managed.putIfAbsent(me.getKey(), me.getValue());
        }
        m.model.managed.putAll(managed);
        Map<String, Dep> uniq = new LinkedHashMap<>();
        for (Dep d : declared) {
            if (d.version == null && managed.containsKey(d.ga())) d.version = managed.get(d.ga()).version;
            uniq.putIfAbsent(d.ga(), d);
        }
        m.model.deps.addAll(uniq.values());
        m.model.rawDeps.addAll(uniq.values());
        Matcher pj = G_PROJECT.matcher(TextFiles.readAll(buildFile, StandardCharsets.UTF_8));
        while (pj.find()) m.notes.add("project dependency :" + pj.group(2) + " (resolved to its sources)");
        if (Files.isRegularFile(root.resolve("gradle/libs.versions.toml")) || t.contains("libs.")) m.notes.add("version-catalog (libs.*) dependencies are not resolved");
        resolveTree(m, true);
        return m;
    }

    private static String gradleScope(String conf) {
        switch (conf) {
            case "compileOnly": case "annotationProcessor": return "provided";
            case "runtimeOnly": case "developmentOnly": return "runtime";
            case "testImplementation": case "testRuntimeOnly": return "test";
            default: return "compile";
        }
    }

    // ------------------------------------------------------------------ classpath

    /** Jars (plus sibling module class folders) for analysing the module's main code; test scope included when asked. */
    List<Classpath.Origin> classpath(Module m, boolean includeTest, boolean includeRuntime) {
        List<Classpath.Origin> r = new ArrayList<>();
        for (Resolved d : m.all) {
            if (!includeTest && "test".equals(d.scope())) continue;
            if (!includeRuntime && "runtime".equals(d.scope())) continue;
            if (d.jar() != null) r.add(new Classpath.Origin(d.coord(), d.jar()));
            else if (d.reactorDir() != null) {
                Path classes = d.reactorDir().resolve("target/classes");
                if (Files.isDirectory(classes)) r.add(new Classpath.Origin(d.coord() + " (module classes)", classes));
            }
        }
        return r;
    }

    /** Every jar of every module (first module wins on duplicates), for repository-wide claim checks. */
    List<Classpath.Origin> allJars() {
        Map<String, Classpath.Origin> r = new LinkedHashMap<>();
        for (Module m : modules) for (Classpath.Origin o : classpath(m, true, true)) r.putIfAbsent(o.label().replaceFirst(":[^:]+$", ""), o);
        return new ArrayList<>(r.values());
    }

    // ------------------------------------------------------------------ checks

    private void checks() {
        int runtime = Runtime.version().feature();
        for (Module m : modules) {
            String loc = TextFiles.rel(root, m.dir.resolve("maven".equals(m.build) ? "pom.xml" : "build.gradle"));
            int boot = major(m.bootVersion), java = major(m.javaRelease);
            if (boot >= 3 && java > 0 && java < 17) findings.add(new Finding("HIGH", "BOOT_JAVA_BASELINE", m.name, loc,
                    "Spring Boot " + m.bootVersion + " requires Java 17 or later, but the module targets Java " + m.javaRelease + " (" + m.javaReleaseFrom + ")",
                    "set the Java release to 17 or later"));
            if (java > runtime) m.notes.add("the module targets Java " + java + " but the engine runs on Java " + runtime + ": JDK APIs newer than " + runtime + " cannot be checked");
            for (String u : m.unresolved) findings.add(new Finding("MEDIUM", "UNRESOLVED_DEPENDENCY", m.name, loc, u + " is not in the local repository"
                    + " (not downloaded yet, or the coordinates/version do not exist)", "run the build once with network access, or check the coordinates on the artifact repository"));
            for (String p : m.model.problems) findings.add(new Finding("MEDIUM", "UNRESOLVED_PARENT_OR_BOM", m.name, loc, p, "build once so the local repository has it"));
            Map<String, List<Conflict>> byGa = new LinkedHashMap<>();
            for (Conflict c : m.conflicts) byGa.computeIfAbsent(c.ga(), k -> new ArrayList<>()).add(c);
            for (Map.Entry<String, List<Conflict>> e : byGa.entrySet()) {
                Conflict c = e.getValue().get(0);
                Set<String> omitted = new java.util.TreeSet<>();
                for (Conflict x : e.getValue()) omitted.add(x.omitted());
                findings.add(new Finding("LOW", "VERSION_CONFLICT", m.name, loc, e.getKey() + ": " + c.kept() + " is used; also requested " + String.join(", ", omitted)
                        + (c.via() == null ? "" : " (e.g. via " + c.via() + ")"), "pin the version in dependencyManagement if the omitted version is required"));
            }
        }
    }


    // ------------------------------------------------------------------ CLI

    static final String NOTE = "Offline: resolved from the local Maven repository and Gradle cache only; profiles are not activated and"
            + " Gradle version catalogs and dynamic versions are not resolved. Compare with `mvn dependency:tree` when exactness matters.";

    static int command(Path root, boolean json, String failOn, boolean tree, PrintStream out) throws IOException {
        long t0 = System.nanoTime();
        BuildModel b = load(root);
        long ms = (System.nanoTime() - t0) / 1_000_000;
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("root", root.toString());
            o.put("localRepository", b.m2.toString());
            List<Object> mods = new ArrayList<>();
            for (Module m : b.modules) {
                Map<String, Object> mo = new LinkedHashMap<>();
                mo.put("module", m.name);
                mo.put("build", m.build);
                mo.put("coordinates", m.coord.toString());
                mo.put("java", m.javaRelease);
                mo.put("javaFrom", m.javaReleaseFrom);
                mo.put("springBoot", m.bootVersion);
                mo.put("springBootFrom", m.bootVersionFrom);
                List<Object> deps = new ArrayList<>();
                for (Resolved r : tree ? m.all : m.declared) {
                    Map<String, Object> d = new LinkedHashMap<>();
                    d.put("coordinates", r.coord());
                    d.put("scope", r.scope());
                    d.put("depth", r.depth());
                    d.put("versionFrom", r.versionSource());
                    d.put("status", r.reactorDir() != null ? "MODULE" : r.jar() != null ? "RESOLVED" : "UNRESOLVED");
                    if (r.via() != null) d.put("via", r.via());
                    deps.add(d);
                }
                mo.put(tree ? "dependencies" : "declared", deps);
                mo.put("resolvedCount", m.all.size());
                mo.put("unresolved", m.unresolved);
                mo.put("notes", m.notes);
                mods.add(mo);
            }
            o.put("modules", mods);
            o.put("findings", findingsJson(b.findings));
            o.put("capped", b.capped);
            o.put("elapsedMillis", ms);
            o.put("note", NOTE);
            out.println(Json.write(o));
        } else {
            out.println("Build model of " + root + " (" + b.modules.size() + " module(s), local repository " + b.m2 + ", " + ms + " ms)");
            for (Module m : b.modules) {
                out.println();
                out.println("[" + m.build + "] " + m.name + "  " + m.coord);
                out.println("  Java " + nvl(m.javaRelease) + (m.javaReleaseFrom == null ? "" : " (" + m.javaReleaseFrom + ")")
                        + "   Spring Boot " + nvl(m.bootVersion) + (m.bootVersionFrom == null ? "" : " (" + m.bootVersionFrom + ")"));
                int resolved = 0;
                for (Resolved r : m.all) if (r.jar() != null || r.reactorDir() != null) resolved++;
                out.println("  " + m.declared.size() + " declared, " + m.all.size() + " in the tree, " + resolved + " found locally, "
                        + m.unresolved.size() + " unresolved, " + m.conflicts.size() + " version conflict(s)");
                for (Resolved r : tree ? m.all : m.declared) {
                    String status = r.reactorDir() != null ? "module" : r.jar() != null ? "ok" : "UNRESOLVED";
                    out.println("    " + "  ".repeat(Math.max(0, r.depth() - 1)) + r.coord() + " [" + r.scope() + "] " + status
                            + (r.depth() == 1 ? "  (version: " + r.versionSource() + ")" : ""));
                }
                for (String n : m.notes) out.println("  note: " + n);
            }
            out.println();
            if (b.findings.isEmpty()) out.println("Findings: none");
            else {
                out.println("Findings:");
                for (Finding f : b.findings) out.println("  " + f.severity() + " " + f.code() + " " + f.location() + ": " + Redactor.clean(f.message()) + " -> " + f.fix());
            }
            if (b.capped) out.println("Scan capped: some build files were not read.");
            out.println(NOTE);
        }
        return failCode(b.findings, failOn);
    }

    static List<Object> findingsJson(List<Finding> fs) {
        List<Object> r = new ArrayList<>();
        for (Finding f : fs) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("severity", f.severity());
            x.put("code", f.code());
            x.put("module", f.module());
            x.put("location", f.location());
            x.put("message", Redactor.clean(f.message()));
            x.put("fix", f.fix());
            r.add(x);
        }
        return r;
    }

    static int failCode(List<Finding> fs, String failOn) {
        if (failOn == null) return 0;
        int limit = switch (failOn.toLowerCase(Locale.ROOT)) {
            case "high" -> 0; case "medium" -> 1; case "low" -> 2;
            default -> throw new IllegalArgumentException("--fail-on must be high, medium or low");
        };
        for (Finding f : fs) if (List.of("HIGH", "MEDIUM", "LOW").indexOf(f.severity()) <= limit) return 1;
        return 0;
    }

    private static String nvl(String s) { return s == null ? "unknown" : s; }

    static String lower(String s) { return s == null ? null : s.toLowerCase(Locale.ROOT); }
}
