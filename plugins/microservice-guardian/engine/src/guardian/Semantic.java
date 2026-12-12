package guardian;

import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.MemberReferenceTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.Tree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import java.io.IOException;
import java.io.PrintStream;
import java.io.StringWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import javax.lang.model.element.Element;
import javax.lang.model.element.ElementKind;
import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.Modifier;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.DeclaredType;
import javax.lang.model.type.TypeKind;
import javax.lang.model.type.TypeMirror;
import javax.lang.model.util.Elements;
import javax.lang.model.util.Types;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Optional semantic analysis with the JDK's own compiler (javax.tools + com.sun.source, module jdk.compiler): sources are
 * parsed and attributed against the module's offline classpath ({@link BuildModel}), so types, overloads, overrides,
 * inheritance and calls are resolved the way javac resolves them. Nothing is written: analyze() stops before code
 * generation. Annotation processors are off unless --allow-processors is given, because they are code from dependency jars.
 * Needs a JDK (not a JRE); without one the command says so and exits 4.
 */
final class Semantic {
    static final int MAX_DIAGNOSTICS = 200, MAX_EDGES = 200_000;

    record Diag(String kind, String code, String file, long line, String message) {}
    record TypeInfo(String name, String kind, String file, long line, List<String> supertypes, boolean deprecated) {}
    record MethodInfo(String owner, String signature, String file, long line, List<String> overrides, boolean deprecated) {}
    record Edge(String caller, String callee, String file, long line) {}

    static final class ModuleResult {
        String module, skipped, release;
        int sources, classpathEntries;
        long millis;
        boolean processorsOff, lombok;
        final List<Diag> errors = new ArrayList<>(), deprecations = new ArrayList<>(), otherWarnings = new ArrayList<>();
        final List<TypeInfo> types = new ArrayList<>();
        final List<MethodInfo> methods = new ArrayList<>();
        final List<Edge> edges = new ArrayList<>();
        final List<String> notes = new ArrayList<>();
        int errorCount, deprecationCount;
    }

    private Semantic() {}

    static boolean available() {
        try {
            return ToolProvider.getSystemJavaCompiler() != null;
        } catch (RuntimeException | LinkageError e) {
            return false;
        }
    }

    static ModuleResult analyze(BuildModel b, BuildModel.Module m, boolean allowProcessors, Charset charset) throws IOException {
        ModuleResult r = new ModuleResult();
        r.module = m.name;
        List<Path> files = new ArrayList<>();
        for (Path root : m.sourceRoots) {
            if (!root.toString().replace('\\', '/').endsWith("src/main/java") && !root.toString().contains("generated")) continue;
            try (var s = Files.walk(root)) { s.filter(p -> p.toString().endsWith(".java") && Files.isRegularFile(p)).forEach(files::add); }
        }
        r.sources = files.size();
        if (files.isEmpty()) { r.skipped = "no Java sources under src/main/java"; return r; }
        if (files.size() > 20_000) { r.skipped = "more than 20000 source files"; return r; }
        List<Classpath.Origin> cp = b.classpath(m, false, false);
        // the module's own compiled classes are left out on purpose: the sources are the truth being analysed
        r.classpathEntries = cp.size();
        for (BuildModel.Resolved d : m.all) if ("org.projectlombok:lombok".equals(d.ga())) r.lombok = true;
        int runtime = Runtime.version().feature();
        int release = BuildModel.major(m.javaRelease);
        List<String> opts = new ArrayList<>(List.of("-Xlint:deprecation,removal", "-implicit:none", "-encoding", charset.name(), "-Xmaxerrs", "100000", "-Xmaxwarns", "100000"));
        if (release > 0 && release <= runtime) { opts.add("--release"); opts.add(String.valueOf(release)); r.release = String.valueOf(release); }
        else {
            r.release = String.valueOf(runtime);
            if (release > runtime) r.notes.add("the module targets Java " + release + "; analysed with the running JDK " + runtime + ", so newer language features and APIs show as errors");
        }
        if (!allowProcessors) { opts.add("-proc:none"); r.processorsOff = true; }
        if (!cp.isEmpty()) {
            opts.add("-classpath");
            opts.add(cp.stream().map(o -> o.path().toString()).collect(Collectors.joining(java.io.File.pathSeparator)));
        }
        if (!m.unresolved.isEmpty()) r.notes.add(m.unresolved.size() + " dependency(ies) are not in the local repository; errors about their types are expected");
        if (r.lombok && r.processorsOff) r.notes.add("Lombok is on the classpath but annotation processing is off: errors about generated getters, setters, builders or loggers are expected (rerun with --allow-processors to run it)");

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
        long t0 = System.nanoTime();
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(diags, Locale.ROOT, charset)) {
            Iterable<? extends JavaFileObject> units = fm.getJavaFileObjectsFromPaths(files);
            JavacTask task = (JavacTask) compiler.getTask(new StringWriter(), fm, diags, opts, null, units);
            Iterable<? extends CompilationUnitTree> parsed = task.parse();
            task.analyze();
            Trees trees = Trees.instance(task);
            Elements elements = task.getElements();
            Types types = task.getTypes();
            for (CompilationUnitTree cu : parsed) new Scanner(b.root, cu, trees, elements, types, r).scan(cu, null);
        } catch (IllegalArgumentException e) {
            r.skipped = "javac rejected the options: " + e.getMessage();
            return r;
        }
        r.millis = (System.nanoTime() - t0) / 1_000_000;
        for (Diagnostic<? extends JavaFileObject> d : diags.getDiagnostics()) {
            String code = d.getCode() == null ? "" : d.getCode();
            String file = d.getSource() == null ? "" : TextFiles.rel(b.root, Path.of(d.getSource().toUri()));
            Diag x = new Diag(d.getKind().name(), code, file, d.getLineNumber(), Redactor.shorten(Redactor.clean(d.getMessage(Locale.ROOT).replaceAll("\\s+", " ")), 300));
            if (d.getKind() == Diagnostic.Kind.ERROR) { r.errorCount++; if (r.errors.size() < MAX_DIAGNOSTICS) r.errors.add(x); }
            else if (code.contains("deprecated") || code.contains("removal")) { r.deprecationCount++; if (r.deprecations.size() < MAX_DIAGNOSTICS) r.deprecations.add(x); }
            else if (d.getKind() == Diagnostic.Kind.WARNING || d.getKind() == Diagnostic.Kind.MANDATORY_WARNING) { if (r.otherWarnings.size() < MAX_DIAGNOSTICS) r.otherWarnings.add(x); }
        }
        return r;
    }

    /** Collects declared types, methods with what they override, and resolved call edges. */
    private static final class Scanner extends TreePathScanner<Void, Void> {
        final Path root;
        final CompilationUnitTree cu;
        final Trees trees;
        final Elements elements;
        final Types types;
        final ModuleResult r;
        final SourcePositions pos;
        final String file;

        Scanner(Path root, CompilationUnitTree cu, Trees trees, Elements elements, Types types, ModuleResult r) {
            this.root = root; this.cu = cu; this.trees = trees; this.elements = elements; this.types = types; this.r = r;
            this.pos = trees.getSourcePositions();
            this.file = TextFiles.rel(root, Path.of(cu.getSourceFile().toUri()));
        }

        long line(Tree t) {
            long p = pos.getStartPosition(cu, t);
            return p < 0 ? 0 : cu.getLineMap().getLineNumber(p);
        }

        @Override
        public Void visitClass(ClassTree node, Void v) {
            Element e = trees.getElement(getCurrentPath());
            if (e instanceof TypeElement) {
                TypeElement te = (TypeElement) e;
                List<String> sup = new ArrayList<>();
                for (TypeMirror t : types.directSupertypes(te.asType())) {
                    String s = erasure(t);
                    if (!s.equals("java.lang.Object") || te.getKind() == ElementKind.CLASS) sup.add(s);
                }
                r.types.add(new TypeInfo(te.getQualifiedName().toString(), te.getKind().name().toLowerCase(Locale.ROOT), file, line(node), sup, elements.isDeprecated(te)));
            }
            return super.visitClass(node, v);
        }

        @Override
        public Void visitMethod(MethodTree node, Void v) {
            Element e = trees.getElement(getCurrentPath());
            if (e instanceof ExecutableElement && e.getEnclosingElement() instanceof TypeElement) {
                ExecutableElement m = (ExecutableElement) e;
                TypeElement owner = (TypeElement) m.getEnclosingElement();
                List<String> overrides = new ArrayList<>();
                if (m.getKind() == ElementKind.METHOD && !m.getModifiers().contains(Modifier.STATIC) && !m.getModifiers().contains(Modifier.PRIVATE)) {
                    Set<TypeElement> seen = new LinkedHashSet<>();
                    collectOverrides(m, owner, owner.asType(), seen, overrides);
                }
                r.methods.add(new MethodInfo(owner.getQualifiedName().toString(), sig(m), file, line(node), overrides, elements.isDeprecated(m)));
            }
            return super.visitMethod(node, v);
        }

        private void collectOverrides(ExecutableElement m, TypeElement owner, TypeMirror type, Set<TypeElement> seen, List<String> out) {
            for (TypeMirror st : types.directSupertypes(type)) {
                if (!(st instanceof DeclaredType)) continue;
                TypeElement se = (TypeElement) ((DeclaredType) st).asElement();
                if (!seen.add(se)) continue;
                for (Element x : se.getEnclosedElements()) {
                    if (x.getKind() == ElementKind.METHOD && x.getSimpleName().contentEquals(m.getSimpleName()) && elements.overrides(m, (ExecutableElement) x, owner)) {
                        String s = se.getQualifiedName() + "." + sig((ExecutableElement) x);
                        if (!out.contains(s)) out.add(s);
                    }
                }
                collectOverrides(m, owner, st, seen, out);
            }
        }

        private String enclosingMethod() {
            for (TreePath p = getCurrentPath(); p != null; p = p.getParentPath()) {
                Tree l = p.getLeaf();
                if (l instanceof MethodTree) {
                    Element e = trees.getElement(p);
                    if (e instanceof ExecutableElement && e.getEnclosingElement() instanceof TypeElement)
                        return ((TypeElement) e.getEnclosingElement()).getQualifiedName() + "." + sig((ExecutableElement) e);
                }
                if (l instanceof ClassTree) {
                    Element e = trees.getElement(p);
                    return e instanceof TypeElement ? ((TypeElement) e).getQualifiedName() + ".<init-or-field>" : null;
                }
            }
            return null;
        }

        private void edge(Tree node) {
            if (r.edges.size() >= MAX_EDGES) return;
            Element e = trees.getElement(getCurrentPath());
            if (!(e instanceof ExecutableElement) || !(e.getEnclosingElement() instanceof TypeElement)) return;
            String caller = enclosingMethod();
            if (caller == null) return;
            r.edges.add(new Edge(caller, ((TypeElement) e.getEnclosingElement()).getQualifiedName() + "." + sig((ExecutableElement) e), file, line(node)));
        }

        @Override public Void visitMethodInvocation(MethodInvocationTree node, Void v) { edge(node); return super.visitMethodInvocation(node, v); }
        @Override public Void visitNewClass(NewClassTree node, Void v) { edge(node); return super.visitNewClass(node, v); }
        @Override public Void visitMemberReference(MemberReferenceTree node, Void v) { edge(node); return super.visitMemberReference(node, v); }

        private String sig(ExecutableElement m) {
            String name = m.getKind() == ElementKind.CONSTRUCTOR ? "<init>" : m.getSimpleName().toString();
            return name + "(" + m.getParameters().stream().map(p -> simple(types.erasure(p.asType()))).collect(Collectors.joining(", ")) + ")";
        }

        private String erasure(TypeMirror t) { return types.erasure(t).toString(); }

        private static String simple(TypeMirror t) {
            if (t.getKind() == TypeKind.ARRAY) return simple(((javax.lang.model.type.ArrayType) t).getComponentType()) + "[]";
            String s = t.toString();
            int lt = s.indexOf('<');
            if (lt >= 0) s = s.substring(0, lt);
            return s.substring(s.lastIndexOf('.') + 1);
        }
    }

    // ------------------------------------------------------------------ CLI

    static final String NOTE = "javac attribution against the offline classpath; annotation processors are off unless --allow-processors."
            + " Reflection, proxies, Spring bean wiring and runtime class generation are not part of the call graph.";

    static int command(Path root, String moduleName, String type, String calls, boolean allowProcessors, Charset fallback, boolean json, String failOn, PrintStream out) throws IOException {
        if (!available()) {
            out.println(json ? "{\"available\":false,\"reason\":\"no system Java compiler: run the engine with a JDK, not a JRE\"}"
                    : "Semantic analysis is not available: no system Java compiler (run the engine with a JDK, not a JRE).");
            return 4;
        }
        BuildModel b = BuildModel.load(root);
        List<ModuleResult> results = new ArrayList<>();
        for (BuildModel.Module m : b.modules) {
            if (moduleName != null && !moduleName.equals(m.name) && !moduleName.equals(m.coord.artifact())) continue;
            results.add(analyze(b, m, allowProcessors, sourceCharset(m, fallback)));
        }
        if (moduleName != null && results.isEmpty()) throw new IllegalArgumentException("no module " + moduleName);
        if (json) out.println(Json.write(toJson(results, type, calls)));
        else print(results, type, calls, out);
        if (failOn == null) return 0;
        if (!failOn.equals("errors") && !failOn.equals("deprecations")) throw new IllegalArgumentException("--fail-on must be errors or deprecations");
        for (ModuleResult r : results) if (r.errorCount > 0 || failOn.equals("deprecations") && r.deprecationCount > 0) return 1;
        return 0;
    }

    /** project.build.sourceEncoding when the build declares it, else --charset, else UTF-8. */
    static Charset sourceCharset(BuildModel.Module m, Charset explicit) {
        String enc = m.model == null ? null : m.model.props.get("project.build.sourceEncoding");
        try {
            if (enc != null && !enc.contains("${")) return Charset.forName(enc);
        } catch (RuntimeException ignored) { /* unknown name: fall through */ }
        return explicit != null ? explicit : StandardCharsets.UTF_8;
    }

    private static void print(List<ModuleResult> results, String type, String calls, PrintStream out) {
        for (ModuleResult r : results) {
            out.println("[" + r.module + "] " + (r.skipped != null ? "skipped: " + r.skipped
                    : r.sources + " source file(s), " + r.classpathEntries + " classpath entries, Java " + r.release + ", " + r.millis + " ms"
                    + (r.processorsOff ? ", annotation processors off" : "")));
            if (r.skipped != null) continue;
            out.println("  types " + r.types.size() + ", methods " + r.methods.size() + ", overriding methods " + r.methods.stream().filter(m -> !m.overrides().isEmpty()).count()
                    + ", call edges " + r.edges.size());
            out.println("  compile errors " + r.errorCount + ", deprecated API uses " + r.deprecationCount);
            for (Diag d : r.errors.subList(0, Math.min(15, r.errors.size()))) out.println("    ERROR " + d.file() + ":" + d.line() + " " + d.message());
            for (Diag d : r.deprecations.subList(0, Math.min(15, r.deprecations.size()))) out.println("    DEPRECATED " + d.file() + ":" + d.line() + " " + d.message());
            for (String n : r.notes) out.println("  note: " + n);
            Map<String, List<String>> impls = implementations(r);
            if (!impls.isEmpty()) {
                out.println("  implementations:");
                impls.forEach((k, v) -> out.println("    " + k + " <- " + String.join(", ", v)));
            }
            if (type != null) printType(r, type, out);
            if (calls != null) printCalls(r, calls, out);
        }
        out.println(NOTE);
    }

    /** Project supertype (interface or class) -> project types that extend or implement it. */
    static Map<String, List<String>> implementations(ModuleResult r) {
        Set<String> own = r.types.stream().map(TypeInfo::name).collect(Collectors.toSet());
        Map<String, List<String>> m = new TreeMap<>();
        for (TypeInfo t : r.types) for (String s : t.supertypes()) if (own.contains(s)) m.computeIfAbsent(s, k -> new ArrayList<>()).add(t.name());
        return m;
    }

    private static boolean nameMatches(String qualified, String query) {
        return qualified.equals(query) || qualified.endsWith("." + query);
    }

    private static void printType(ModuleResult r, String type, PrintStream out) {
        for (TypeInfo t : r.types) {
            if (!nameMatches(t.name(), type)) continue;
            out.println("  type " + t.kind() + " " + t.name() + " at " + t.file() + ":" + t.line() + (t.deprecated() ? " (deprecated)" : ""));
            out.println("    supertypes: " + (t.supertypes().isEmpty() ? "-" : String.join(", ", t.supertypes())));
            List<String> subs = new ArrayList<>();
            for (TypeInfo x : r.types) if (x.supertypes().contains(t.name())) subs.add(x.name());
            out.println("    subtypes in module: " + (subs.isEmpty() ? "-" : String.join(", ", subs)));
            Map<String, List<MethodInfo>> byName = new LinkedHashMap<>();
            for (MethodInfo m : r.methods) if (m.owner().equals(t.name())) byName.computeIfAbsent(m.signature().substring(0, m.signature().indexOf('(')), k -> new ArrayList<>()).add(m);
            for (Map.Entry<String, List<MethodInfo>> e : byName.entrySet()) {
                for (MethodInfo m : e.getValue()) {
                    out.println("    " + m.signature() + "  " + m.file() + ":" + m.line() + (e.getValue().size() > 1 ? "  [overload " + e.getValue().size() + "]" : "")
                            + (m.overrides().isEmpty() ? "" : "  overrides " + String.join(", ", m.overrides())) + (m.deprecated() ? "  (deprecated)" : ""));
                }
            }
        }
    }

    private static void printCalls(ModuleResult r, String calls, PrintStream out) {
        int dot = calls.lastIndexOf('.');
        String t = dot < 0 ? null : calls.substring(0, dot), name = calls.substring(dot + 1).replaceAll("\\(.*$", "");
        List<Edge> in = new ArrayList<>(), outE = new ArrayList<>();
        for (Edge e : r.edges) {
            if (matchesMethod(e.callee(), t, name)) in.add(e);
            if (matchesMethod(e.caller(), t, name)) outE.add(e);
        }
        out.println("  callers of " + calls + " (" + in.size() + "):");
        for (Edge e : in.subList(0, Math.min(50, in.size()))) out.println("    " + e.caller() + "  at " + e.file() + ":" + e.line());
        out.println("  calls made by " + calls + " (" + outE.size() + "):");
        for (Edge e : outE.subList(0, Math.min(50, outE.size()))) out.println("    -> " + e.callee() + "  at " + e.file() + ":" + e.line());
    }

    static boolean matchesMethod(String qualifiedSig, String type, String name) {
        int paren = qualifiedSig.indexOf('(');
        String head = paren < 0 ? qualifiedSig : qualifiedSig.substring(0, paren);
        int dot = head.lastIndexOf('.');
        String owner = head.substring(0, Math.max(0, dot)), m = head.substring(dot + 1);
        return m.equals(name) && (type == null || nameMatches(owner, type));
    }

    private static Map<String, Object> toJson(List<ModuleResult> results, String type, String calls) {
        Map<String, Object> o = new LinkedHashMap<>();
        List<Object> mods = new ArrayList<>();
        for (ModuleResult r : results) {
            Map<String, Object> mo = new LinkedHashMap<>();
            mo.put("module", r.module);
            if (r.skipped != null) { mo.put("skipped", r.skipped); mods.add(mo); continue; }
            mo.put("sources", r.sources);
            mo.put("classpathEntries", r.classpathEntries);
            mo.put("release", r.release);
            mo.put("millis", r.millis);
            mo.put("annotationProcessors", !r.processorsOff);
            mo.put("errorCount", r.errorCount);
            mo.put("errors", diags(r.errors));
            mo.put("deprecationCount", r.deprecationCount);
            mo.put("deprecations", diags(r.deprecations));
            mo.put("typeCount", r.types.size());
            mo.put("methodCount", r.methods.size());
            mo.put("edgeCount", r.edges.size());
            mo.put("implementations", implementations(r));
            if (type != null) {
                List<Object> ts = new ArrayList<>();
                for (TypeInfo t : r.types) if (nameMatches(t.name(), type)) {
                    Map<String, Object> x = new LinkedHashMap<>();
                    x.put("name", t.name()); x.put("kind", t.kind()); x.put("location", t.file() + ":" + t.line()); x.put("supertypes", t.supertypes());
                    List<Object> ms = new ArrayList<>();
                    for (MethodInfo m : r.methods) if (m.owner().equals(t.name())) {
                        Map<String, Object> y = new LinkedHashMap<>();
                        y.put("signature", m.signature()); y.put("location", m.file() + ":" + m.line()); y.put("overrides", m.overrides()); y.put("deprecated", m.deprecated());
                        ms.add(y);
                    }
                    x.put("methods", ms);
                    ts.add(x);
                }
                mo.put("types", ts);
            }
            if (calls != null) {
                int dot = calls.lastIndexOf('.');
                String t = dot < 0 ? null : calls.substring(0, dot), name = calls.substring(dot + 1).replaceAll("\\(.*$", "");
                List<Object> in = new ArrayList<>(), outE = new ArrayList<>();
                for (Edge e : r.edges) {
                    if (matchesMethod(e.callee(), t, name)) in.add(Map.of("caller", e.caller(), "location", e.file() + ":" + e.line()));
                    if (matchesMethod(e.caller(), t, name)) outE.add(Map.of("callee", e.callee(), "location", e.file() + ":" + e.line()));
                }
                mo.put("callers", in);
                mo.put("callees", outE);
            }
            mo.put("notes", r.notes);
            mods.add(mo);
        }
        o.put("modules", mods);
        o.put("note", NOTE);
        return o;
    }

    private static List<Object> diags(List<Diag> ds) {
        List<Object> r = new ArrayList<>();
        for (Diag d : ds) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("code", d.code()); x.put("location", d.file() + ":" + d.line()); x.put("message", d.message());
            r.add(x);
        }
        return r;
    }
}
