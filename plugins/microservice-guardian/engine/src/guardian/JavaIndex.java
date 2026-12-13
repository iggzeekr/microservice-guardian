package guardian;

import com.sun.source.tree.AnnotationTree;
import com.sun.source.tree.ArrayTypeTree;
import com.sun.source.tree.AssignmentTree;
import com.sun.source.tree.BinaryTree;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.CompilationUnitTree;
import com.sun.source.tree.EnhancedForLoopTree;
import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.ImportTree;
import com.sun.source.tree.LambdaExpressionTree;
import com.sun.source.tree.LiteralTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.ModifiersTree;
import com.sun.source.tree.NewArrayTree;
import com.sun.source.tree.NewClassTree;
import com.sun.source.tree.ParameterizedTypeTree;
import com.sun.source.tree.ParenthesizedTree;
import com.sun.source.tree.PrimitiveTypeTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.VariableTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.SourcePositions;
import com.sun.source.util.TreeScanner;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.lang.model.element.Modifier;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Syntax-level index of the Java sources under a folder, built with javac's parser only (no attribution, no classpath,
 * no annotation processing, nothing written). Types, annotations with their arguments, fields, methods and the calls in
 * method bodies are kept with file and line, plus each module's Spring configuration. Names are simple names: a check
 * that needs certainty about a type says so in its finding.
 */
final class JavaIndex {
    static final int MAX_FILES = 20_000;

    /** An annotation with its arguments as source text (a value without a name is stored under "value"). */
    record Ann(String name, Map<String, ExpressionTree> args, long line) {
        boolean has(String key) { return args.containsKey(key); }
    }

    static final class Field {
        String name, type, elementType;
        long line;
        boolean isStatic, isFinal, isTransient;
        final Map<String, Ann> anns = new LinkedHashMap<>();
        ExpressionTree init;
        Ann ann(String n) { return anns.get(n); }
    }

    static final class Param {
        String name, type, elementType;
        final Map<String, Ann> anns = new LinkedHashMap<>();
    }

    static final class Call {
        String receiver;          // source text of the receiver expression, null for an unqualified call
        String receiverRoot;      // first identifier of the receiver chain (`this` kept), null when none
        String name;
        List<? extends ExpressionTree> args;
        long line;
        int loopDepth;
        String loopVar;           // innermost loop variable visible at the call, if any
        MethodInvocationTree tree;
    }

    static final class Method {
        String name, returnType, returnElementType;
        long line;
        Type owner;
        final Map<String, Ann> anns = new LinkedHashMap<>();
        final Set<Modifier> mods = new java.util.HashSet<>();
        final List<Param> params = new ArrayList<>();
        final List<String> throwsTypes = new ArrayList<>();
        final List<Call> calls = new ArrayList<>();
        final List<String[]> assignments = new ArrayList<>();   // {target text, value kind, line}
        final Map<String, String> locals = new HashMap<>();     // local variable -> declared type (generics kept)
        final Map<String, String> loopVars = new HashMap<>();   // loop variable -> element type
        final Map<String, ExpressionTree> pendingLoopVars = new HashMap<>();   // resolved after all types are indexed
        final List<String> newTypes = new ArrayList<>();        // types instantiated with `new`
        final List<String> identifiers = new ArrayList<>();     // every identifier and member name in the body
        MethodTree tree;
        boolean constructor;
        Ann ann(String n) { return anns.get(n); }
        boolean isPublic() { return mods.contains(Modifier.PUBLIC); }
        String loc() { return owner.file + ":" + line; }
    }

    static final class Type {
        String name, pkg, kind, file, superclass;
        Path module;
        long line;
        boolean test;
        Type outer;
        final List<String> interfaces = new ArrayList<>();
        final Map<String, Ann> anns = new LinkedHashMap<>();
        final List<Field> fields = new ArrayList<>();
        final List<Method> methods = new ArrayList<>();
        final List<String> imports = new ArrayList<>();
        Ann ann(String n) { return anns.get(n); }
        String fqn() { return pkg.isEmpty() ? name : pkg + "." + name; }
        Field field(String n) { for (Field f : fields) if (f.name.equals(n)) return f; return null; }
        List<Method> methods(String n) { List<Method> r = new ArrayList<>(); for (Method m : methods) if (m.name.equals(n)) r.add(m); return r; }
        String loc() { return file + ":" + line; }
        /** The import that brings a simple name into this file, or null. */
        String imported(String simple) { for (String i : imports) if (i.endsWith("." + simple)) return i; return null; }
    }

    static final class ModuleConfig {
        final Map<String, String> props = new LinkedHashMap<>();   // default profile wins; other profiles only fill gaps
        final Map<String, String> where = new HashMap<>();         // canonical key -> file:line
        final List<Path> sqlFiles = new ArrayList<>();
        final List<String> buildText = new ArrayList<>();
        String get(String key) {
            String c = Claims.canonicalKey(key);
            for (Map.Entry<String, String> e : props.entrySet()) if (Claims.canonicalKey(e.getKey()).equals(c)) return e.getValue();
            return null;
        }
        boolean hasPrefix(String prefix) {
            String c = Claims.canonicalKey(prefix);
            for (String k : props.keySet()) if (Claims.canonicalKey(k).startsWith(c)) return true;
            return false;
        }
    }

    final Path root;
    final List<Type> types = new ArrayList<>();
    final Map<String, List<Type>> bySimple = new HashMap<>();
    final Map<String, String> constants = new HashMap<>();   // NAME and Type.NAME -> string value
    final Map<Path, ModuleConfig> configs = new LinkedHashMap<>();
    final List<String> parseErrors = new ArrayList<>();
    boolean capped;
    int files;
    long millis;

    private JavaIndex(Path root) { this.root = root; }

    static boolean available() { return Semantic.available(); }

    static JavaIndex load(Path root, Charset charset) throws IOException {
        long t0 = System.nanoTime();
        JavaIndex ix = new JavaIndex(root);
        TextFiles.Scan scan = TextFiles.scan(root, n -> n.endsWith(".java"), true, MAX_FILES);
        ix.capped = scan.capped();
        ix.files = scan.files().size();
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diags = new DiagnosticCollector<>();
        if (!scan.files().isEmpty()) try (StandardJavaFileManager fm = compiler.getStandardFileManager(diags, Locale.ROOT, charset == null ? StandardCharsets.UTF_8 : charset)) {
            // Sources are read here (BOM/UTF-8 detection with the caller's fallback, as every other command does) and handed to
            // javac from memory: StandardJavaFileManager.getJavaFileObjectsFromPaths costs seconds on large trees on Windows.
            List<JavaFileObject> sources = new ArrayList<>(scan.files().size());
            for (Path p : scan.files()) sources.add(new MemorySource(p, TextFiles.readAll(p, charset == null ? StandardCharsets.UTF_8 : charset)));
            JavacTask task = (JavacTask) compiler.getTask(new StringWriter(), fm, diags, List.of("-proc:none"), null, sources);
            SourcePositions pos = com.sun.source.util.Trees.instance(task).getSourcePositions();
            for (CompilationUnitTree cu : task.parse()) ix.unit(cu, pos);
        }
        for (var d : diags.getDiagnostics()) if (d.getKind() == javax.tools.Diagnostic.Kind.ERROR && ix.parseErrors.size() < 20)
            ix.parseErrors.add((d.getSource() == null ? "" : TextFiles.rel(root, Path.of(d.getSource().toUri()))) + ":" + d.getLineNumber() + " " + d.getMessage(Locale.ROOT));
        for (Type t : ix.types) ix.bySimple.computeIfAbsent(t.name, k -> new ArrayList<>()).add(t);
        ix.collectConstants();
        for (Type t : ix.types) for (Method m : t.methods) for (Map.Entry<String, ExpressionTree> e : m.pendingLoopVars.entrySet()) {
            String el = ix.returnElement(m, e.getValue(), 0);
            if (el != null) m.loopVars.putIfAbsent(e.getKey(), el);
        }
        ix.loadConfigs();
        ix.millis = (System.nanoTime() - t0) / 1_000_000;
        return ix;
    }

    // ------------------------------------------------------------------ building

    private void unit(CompilationUnitTree cu, SourcePositions pos) {
        Path file = Path.of(cu.getSourceFile().toUri());
        String rel = TextFiles.rel(root, file);
        String pkg = cu.getPackageName() == null ? "" : cu.getPackageName().toString();
        List<String> imports = new ArrayList<>();
        for (ImportTree it : cu.getImports()) if (!it.isStatic()) imports.add(it.getQualifiedIdentifier().toString());
        Path module = moduleOf(file);
        boolean test = rel.contains("/src/test/") || rel.startsWith("src/test/");
        for (Tree t : cu.getTypeDecls()) if (t instanceof ClassTree) type((ClassTree) t, null, cu, pos, rel, pkg, imports, module, test);
    }

    private long line(CompilationUnitTree cu, SourcePositions pos, Tree t) {
        long p = pos.getStartPosition(cu, t);
        return p < 0 ? 0 : cu.getLineMap().getLineNumber(p);
    }

    private void type(ClassTree ct, Type outer, CompilationUnitTree cu, SourcePositions pos, String rel, String pkg, List<String> imports, Path module, boolean test) {
        Type t = new Type();
        t.name = ct.getSimpleName().toString();
        t.pkg = outer == null ? pkg : outer.fqn();
        t.kind = ct.getKind().name().toLowerCase(Locale.ROOT);
        t.file = rel;
        t.line = line(cu, pos, ct);
        t.module = module;
        t.test = test;
        t.outer = outer;
        t.imports.addAll(imports);
        if (ct.getExtendsClause() != null) t.superclass = simple(ct.getExtendsClause());
        for (Tree i : ct.getImplementsClause()) t.interfaces.add(simple(i));   // for an interface: the interfaces it extends
        anns(ct.getModifiers(), t.anns, cu, pos);
        if (t.name.isEmpty()) return;
        types.add(t);
        for (Tree m : ct.getMembers()) {
            if (m instanceof VariableTree) {
                VariableTree v = (VariableTree) m;
                Field f = new Field();
                f.name = v.getName().toString();
                f.type = v.getType() == null ? "var" : v.getType().toString();
                f.elementType = element(v.getType());
                f.line = line(cu, pos, v);
                Set<Modifier> fm = v.getModifiers().getFlags();
                f.isStatic = fm.contains(Modifier.STATIC) || ct.getKind() == Tree.Kind.INTERFACE;
                f.isFinal = fm.contains(Modifier.FINAL) || ct.getKind() == Tree.Kind.INTERFACE;
                f.isTransient = fm.contains(Modifier.TRANSIENT);
                f.init = v.getInitializer();
                anns(v.getModifiers(), f.anns, cu, pos);
                t.fields.add(f);
            } else if (m instanceof MethodTree) {
                t.methods.add(method((MethodTree) m, t, cu, pos));
            } else if (m instanceof ClassTree) {
                type((ClassTree) m, t, cu, pos, rel, pkg, imports, module, test);
            }
        }
    }

    private Method method(MethodTree mt, Type owner, CompilationUnitTree cu, SourcePositions pos) {
        Method m = new Method();
        m.name = mt.getName().toString();
        m.constructor = m.name.equals("<init>");
        if (m.constructor) m.name = owner.name;
        m.owner = owner;
        m.tree = mt;
        m.line = line(cu, pos, mt);
        m.mods.addAll(mt.getModifiers().getFlags());
        if (owner.kind.equals("interface") && !m.mods.contains(Modifier.PRIVATE)) m.mods.add(Modifier.PUBLIC);
        m.returnType = mt.getReturnType() == null ? null : mt.getReturnType().toString();
        m.returnElementType = element(mt.getReturnType());
        anns(mt.getModifiers(), m.anns, cu, pos);
        for (VariableTree v : mt.getParameters()) {
            Param p = new Param();
            p.name = v.getName().toString();
            p.type = v.getType() == null ? "" : v.getType().toString();
            p.elementType = element(v.getType());
            anns(v.getModifiers(), p.anns, cu, pos);
            m.params.add(p);
        }
        for (ExpressionTree e : mt.getThrows()) m.throwsTypes.add(simple(e));
        if (mt.getBody() != null) new BodyScanner(m, cu, pos).scan(mt.getBody(), null);
        return m;
    }

    private void anns(ModifiersTree mods, Map<String, Ann> out, CompilationUnitTree cu, SourcePositions pos) {
        for (AnnotationTree a : mods.getAnnotations()) {
            Map<String, ExpressionTree> args = new LinkedHashMap<>();
            for (ExpressionTree e : a.getArguments()) {
                if (e instanceof AssignmentTree) args.put(((AssignmentTree) e).getVariable().toString(), ((AssignmentTree) e).getExpression());
                else args.put("value", e);
            }
            String n = simple(a.getAnnotationType());
            out.putIfAbsent(n, new Ann(n, args, line(cu, pos, a)));
        }
    }

    /** Collects calls with loop context, local variable types, assignments and identifiers. */
    private final class BodyScanner extends TreeScanner<Void, Void> {
        final Method m;
        final CompilationUnitTree cu;
        final SourcePositions pos;
        int loops;
        final List<String> loopStack = new ArrayList<>();

        BodyScanner(Method m, CompilationUnitTree cu, SourcePositions pos) { this.m = m; this.cu = cu; this.pos = pos; }

        @Override public Void visitVariable(VariableTree v, Void p) {
            if (v.getType() != null) m.locals.put(v.getName().toString(), v.getType().toString());
            return super.visitVariable(v, p);
        }

        @Override public Void visitEnhancedForLoop(EnhancedForLoopTree t, Void p) {
            scan(t.getExpression(), p);
            String var = t.getVariable().getName().toString();
            String type = t.getVariable().getType() == null || t.getVariable().getType().toString().equals("var") ? elementOf(t.getExpression()) : simple(t.getVariable().getType());
            if (type != null) m.loopVars.put(var, type); else m.pendingLoopVars.put(var, t.getExpression());
            loops++; loopStack.add(var);
            scan(t.getStatement(), p);
            loops--; loopStack.remove(loopStack.size() - 1);
            return null;
        }

        @Override public Void visitForLoop(com.sun.source.tree.ForLoopTree t, Void p) { loops++; super.visitForLoop(t, p); loops--; return null; }
        @Override public Void visitWhileLoop(com.sun.source.tree.WhileLoopTree t, Void p) { loops++; super.visitWhileLoop(t, p); loops--; return null; }
        @Override public Void visitDoWhileLoop(com.sun.source.tree.DoWhileLoopTree t, Void p) { loops++; super.visitDoWhileLoop(t, p); loops--; return null; }

        @Override public Void visitNewClass(NewClassTree t, Void p) {
            m.newTypes.add(simple(t.getIdentifier()));
            return super.visitNewClass(t, p);
        }

        @Override public Void visitIdentifier(IdentifierTree t, Void p) { m.identifiers.add(t.getName().toString()); return null; }

        @Override public Void visitAssignment(AssignmentTree t, Void p) {
            String kind = t.getExpression() instanceof NewClassTree ? "new" : "other";
            m.assignments.add(new String[] {t.getVariable().toString(), kind, String.valueOf(line(cu, pos, t))});
            return super.visitAssignment(t, p);
        }

        @Override public Void visitMethodInvocation(MethodInvocationTree t, Void p) {
            Call c = new Call();
            ExpressionTree sel = t.getMethodSelect();
            if (sel instanceof MemberSelectTree) {
                MemberSelectTree ms = (MemberSelectTree) sel;
                c.name = ms.getIdentifier().toString();
                c.receiver = ms.getExpression().toString();
                c.receiverRoot = rootIdent(ms.getExpression());
                m.identifiers.add(c.name);
            } else {
                c.name = sel.toString();
                m.identifiers.add(c.name);
            }
            c.args = t.getArguments();
            c.line = line(cu, pos, t);
            c.loopDepth = loops;
            c.loopVar = loopStack.isEmpty() ? null : loopStack.get(loopStack.size() - 1);
            c.tree = t;
            m.calls.add(c);
            // stream/forEach lambdas run once per element: treat their bodies as a loop over the element type
            boolean iterating = Set.of("forEach", "map", "flatMap", "filter", "peek", "anyMatch", "allMatch", "noneMatch", "mapToInt", "mapToLong",
                    "mapToDouble", "mapToObj", "sorted", "collect", "reduce", "removeIf", "computeIfAbsent").contains(c.name);
            if (sel instanceof MemberSelectTree) scan(((MemberSelectTree) sel).getExpression(), p);
            for (ExpressionTree a : t.getArguments()) {
                if (iterating && a instanceof LambdaExpressionTree) {
                    LambdaExpressionTree l = (LambdaExpressionTree) a;
                    String var = l.getParameters().isEmpty() ? null : l.getParameters().get(0).getName().toString();
                    if (var != null && sel instanceof MemberSelectTree) {
                        VariableTree pv = l.getParameters().get(0);
                        String type = pv.getType() != null && !pv.getType().toString().isEmpty() ? simple(pv.getType()) : elementOf(((MemberSelectTree) sel).getExpression());
                        if (type != null) m.loopVars.put(var, type); else m.pendingLoopVars.put(var, ((MemberSelectTree) sel).getExpression());
                    }
                    loops++; if (var != null) loopStack.add(var);
                    scan(l.getBody(), p);
                    loops--; if (var != null) loopStack.remove(loopStack.size() - 1);
                } else scan(a, p);
            }
            return null;
        }

        /** Element type of `xs`, `xs.stream()`, `repo.findAll()` when xs is a typed local, parameter or field. */
        private String elementOf(ExpressionTree e) {
            while (e instanceof MethodInvocationTree) {
                ExpressionTree s = ((MethodInvocationTree) e).getMethodSelect();
                if (!(s instanceof MemberSelectTree)) return null;
                String n = ((MemberSelectTree) s).getIdentifier().toString();
                if (n.equals("stream") || n.equals("parallelStream") || n.equals("values") || n.equals("toList")) e = ((MemberSelectTree) s).getExpression();
                else return null;
            }
            String name = e instanceof IdentifierTree ? e.toString() : e instanceof MemberSelectTree && ((MemberSelectTree) e).getExpression().toString().equals("this")
                    ? ((MemberSelectTree) e).getIdentifier().toString() : null;
            if (name == null) return null;
            String decl = m.locals.get(name);
            if (decl == null) for (Param p : m.params) if (p.name.equals(name)) decl = p.type;
            if (decl == null) { Field f = m.owner.field(name); if (f != null) decl = f.type; }
            return decl == null ? null : elementOfText(decl);
        }
    }

    // ------------------------------------------------------------------ helpers

    private static String rootIdent(ExpressionTree e) {
        while (true) {
            if (e instanceof IdentifierTree) return e.toString();
            if (e instanceof MemberSelectTree) { e = ((MemberSelectTree) e).getExpression(); continue; }
            if (e instanceof MethodInvocationTree) { e = ((MethodInvocationTree) e).getMethodSelect(); continue; }
            if (e instanceof ParenthesizedTree) { e = ((ParenthesizedTree) e).getExpression(); continue; }
            return null;
        }
    }

    /** Simple name of a type tree without generics: java.util.List<Foo> -> List. */
    static String simple(Tree t) {
        if (t == null) return null;
        if (t instanceof ParameterizedTypeTree) return simple(((ParameterizedTypeTree) t).getType());
        if (t instanceof ArrayTypeTree) return simple(((ArrayTypeTree) t).getType()) + "[]";
        if (t instanceof PrimitiveTypeTree) return t.toString();
        String s = t.toString();
        int lt = s.indexOf('<');
        if (lt >= 0) s = s.substring(0, lt);
        return s.substring(s.lastIndexOf('.') + 1).strip();
    }

    static final Set<String> CONTAINERS = Set.of("List", "Set", "Collection", "Iterable", "Optional", "Page", "Slice", "Stream", "ArrayList", "LinkedList",
            "HashSet", "LinkedHashSet", "TreeSet", "SortedSet", "Queue", "Deque", "Flux", "Mono", "ResponseEntity", "CompletableFuture", "Future", "EntityModel", "CollectionModel");

    /** For List<Foo>, Optional<Foo>, Foo[]: Foo. For ResponseEntity<List<Foo>>: Foo. Otherwise the type itself. */
    static String element(Tree t) {
        if (t == null) return null;
        if (t instanceof ArrayTypeTree) return element(((ArrayTypeTree) t).getType());
        if (t instanceof ParameterizedTypeTree) {
            ParameterizedTypeTree p = (ParameterizedTypeTree) t;
            String raw = simple(p.getType());
            if (CONTAINERS.contains(raw) && !p.getTypeArguments().isEmpty()) return element(p.getTypeArguments().get(p.getTypeArguments().size() - 1));
            return raw;
        }
        return simple(t);
    }

    /** Same as element() on the source text of a type. */
    static String elementOfText(String s) {
        s = s.strip();
        if (s.endsWith("[]")) return elementOfText(s.substring(0, s.length() - 2));
        int lt = s.indexOf('<');
        if (lt < 0) return s.substring(s.lastIndexOf('.') + 1);
        String raw = s.substring(0, lt);
        raw = raw.substring(raw.lastIndexOf('.') + 1);
        if (!CONTAINERS.contains(raw)) return raw;
        String inner = s.substring(lt + 1, s.lastIndexOf('>'));
        int depth = 0, cut = 0;
        for (int i = 0; i < inner.length(); i++) {   // last top-level type argument (Map-like containers are not in CONTAINERS)
            char c = inner.charAt(i);
            if (c == '<') depth++; else if (c == '>') depth--; else if (c == ',' && depth == 0) cut = i + 1;
        }
        return elementOfText(inner.substring(cut).replaceFirst("^\\s*\\?\\s*extends\\s+", ""));
    }

    private final Map<Path, Path> moduleOfDir = new HashMap<>();

    /** Nearest directory with a build file, memoized per directory (one lookup per folder instead of per file and level). */
    private Path moduleOf(Path file) {
        Path dir = file.getParent();
        if (dir == null || !dir.startsWith(root)) return root;
        Path known = moduleOfDir.get(dir);
        if (known != null) return known;
        Path m;
        if (Files.isRegularFile(dir.resolve("pom.xml")) || Files.isRegularFile(dir.resolve("build.gradle")) || Files.isRegularFile(dir.resolve("build.gradle.kts"))) m = dir;
        else m = dir.equals(root) ? root : moduleOf(dir);
        moduleOfDir.put(dir, m);
        return m;
    }

    /** A source file given to javac from memory; its URI is the file's own, so positions and diagnostics name the real file. */
    private static final class MemorySource extends javax.tools.SimpleJavaFileObject {
        private final String text;
        MemorySource(Path p, String text) { super(p.toUri(), JavaFileObject.Kind.SOURCE); this.text = text; }
        @Override public CharSequence getCharContent(boolean ignoreEncodingErrors) { return text; }
    }

    private void collectConstants() {
        for (int pass = 0; pass < 3; pass++) {
            for (Type t : types) for (Field f : t.fields) {
                if (!f.isStatic || !f.isFinal || f.init == null || !"String".equals(f.type)) continue;
                String v = string(f.init, t);
                if (v != null) { constants.putIfAbsent(f.name, v); constants.put(t.name + "." + f.name, v); }
            }
        }
    }

    /** The string value of an annotation argument or initializer: literals, constants, concatenation. Null if unknown. */
    String string(ExpressionTree e, Type ctx) {
        if (e == null) return null;
        if (e instanceof ParenthesizedTree) return string(((ParenthesizedTree) e).getExpression(), ctx);
        if (e instanceof LiteralTree) { Object v = ((LiteralTree) e).getValue(); return v == null ? null : String.valueOf(v); }
        if (e instanceof BinaryTree && e.getKind() == Tree.Kind.PLUS) {
            String a = string(((BinaryTree) e).getLeftOperand(), ctx), b = string(((BinaryTree) e).getRightOperand(), ctx);
            return a == null || b == null ? null : a + b;
        }
        if (e instanceof IdentifierTree) {
            String n = e.toString();
            if (ctx != null && constants.containsKey(ctx.name + "." + n)) return constants.get(ctx.name + "." + n);
            return constants.get(n);
        }
        if (e instanceof MemberSelectTree) {
            MemberSelectTree ms = (MemberSelectTree) e;
            String owner = ms.getExpression().toString();
            return constants.get(owner.substring(owner.lastIndexOf('.') + 1) + "." + ms.getIdentifier());
        }
        return null;
    }

    /** All string values of an argument that may be a single value or an array initializer. */
    List<String> strings(ExpressionTree e, Type ctx) {
        List<String> r = new ArrayList<>();
        if (e == null) return r;
        if (e instanceof NewArrayTree) {
            if (((NewArrayTree) e).getInitializers() != null) for (ExpressionTree x : ((NewArrayTree) e).getInitializers()) { String s = string(x, ctx); r.add(s == null ? "?" + x : s); }
        } else { String s = string(e, ctx); r.add(s == null ? "?" + e : s); }
        return r;
    }

    /** Source text of an argument with enum prefixes removed: `CascadeType.ALL` -> ALL, `{PERSIST, MERGE}` -> PERSIST,MERGE. */
    static String enums(ExpressionTree e) {
        if (e == null) return "";
        return e.toString().replaceAll("[{}\\s]", "").replaceAll("[\\w.]*\\.([A-Z_]+)", "$1");
    }

    /** Resolves `${key}` and `${key:default}` with the module's configuration; null when it stays unresolved. */
    String placeholders(String s, Path module) { return placeholders(s, module, 0); }

    private String placeholders(String s, Path module, int depth) {
        if (s == null || depth > 8) return null;
        ModuleConfig cfg = configs.get(module);
        StringBuilder b = new StringBuilder();
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\$\\{([^}:]+)(?::([^}]*))?}").matcher(s);
        int last = 0;
        while (m.find()) {
            b.append(s, last, m.start());
            String v = cfg == null ? null : cfg.get(m.group(1));
            if (v == null) v = m.group(2);
            if (v != null && v.contains("${")) v = placeholders(v, module, depth + 1);
            if (v == null) return null;
            b.append(v);
            last = m.end();
        }
        b.append(s.substring(last));
        return b.toString();
    }

    private void loadConfigs() throws IOException {
        Set<Path> modules = new java.util.LinkedHashSet<>();
        for (Type t : types) modules.add(t.module);
        for (Path mod : modules) {
            ModuleConfig c = new ModuleConfig();
            configs.put(mod, c);
            Path res = mod.resolve("src/main/resources");
            List<Path> files = new ArrayList<>();
            if (Files.isDirectory(res)) try (var s = Files.walk(res, 3)) {
                s.filter(Files::isRegularFile).forEach(files::add);
            }
            files.sort((a, b) -> Integer.compare(profileRank(a), profileRank(b)));
            for (Path f : files) {
                String n = f.getFileName().toString();
                boolean props = n.matches("(application|bootstrap)(-[\\w.-]+)?\\.properties"), yaml = n.matches("(application|bootstrap)(-[\\w.-]+)?\\.ya?ml");
                if (n.endsWith(".sql")) { c.sqlFiles.add(f); continue; }
                if (!props && !yaml) continue;
                if (Files.size(f) > 5_000_000) continue;
                List<String> lines = List.of(TextFiles.readAll(f, StandardCharsets.UTF_8).split("\\r?\\n", -1));
                Map<String, String> kv = new LinkedHashMap<>();
                if (props) SpringModel.loadProperties(lines, kv); else SpringModel.loadYaml(lines, kv);
                for (Map.Entry<String, String> e : kv.entrySet()) {
                    c.props.putIfAbsent(e.getKey(), e.getValue());
                    c.where.putIfAbsent(Claims.canonicalKey(e.getKey()), TextFiles.rel(root, f) + ":" + keyLine(lines, e.getKey()));
                }
                if (yaml) try {
                    // list items (gateway routes, predicates, filters) as indexed keys, which the line-based reader skips
                    for (MiniYaml.Node doc : MiniYaml.parseAll(String.join("\n", lines))) for (MiniYaml.Entry e : MiniYaml.flatten(doc)) {
                        if (!e.key().contains("[") || e.value() == null) continue;
                        c.props.putIfAbsent(e.key(), e.value());
                        c.where.putIfAbsent(Claims.canonicalKey(e.key()), TextFiles.rel(root, f) + ":" + e.line());
                    }
                } catch (RuntimeException malformed) { /* keep what the line-based reader found */ }
            }
            imports(c, mod);
            for (String b : List.of("pom.xml", "build.gradle", "build.gradle.kts")) {
                Path p = mod.resolve(b);
                if (Files.isRegularFile(p) && Files.size(p) < 5_000_000) c.buildText.add(TextFiles.readAll(p, StandardCharsets.UTF_8));
            }
        }
    }

    /**
     * spring.config.import=classpath:x.properties: the file is looked up in this module's resources, then in every other
     * module's (a library module on the classpath). Imported values override the importing file, as in Spring Boot.
     */
    private void imports(ModuleConfig c, Path mod) throws IOException {
        String imp = c.get("spring.config.import");
        if (imp == null) return;
        for (String raw : imp.split(",")) {
            String x = raw.strip().replaceFirst("^optional:", "");
            if (!x.startsWith("classpath:")) continue;
            String rel = x.substring("classpath:".length()).replaceFirst("^/", "");
            if (!rel.matches("[\\w./-]+\\.(properties|ya?ml)") || rel.contains("..")) continue;
            List<Path> candidates = new ArrayList<>();
            candidates.add(mod.resolve("src/main/resources").resolve(rel));
            for (Type t : types) { Path p = t.module.resolve("src/main/resources").resolve(rel); if (!candidates.contains(p)) candidates.add(p); }
            for (Path f : candidates) {
                if (!Files.isRegularFile(f) || Files.size(f) > 5_000_000) continue;
                List<String> lines = List.of(TextFiles.readAll(f, StandardCharsets.UTF_8).split("\\r?\\n", -1));
                Map<String, String> kv = new LinkedHashMap<>();
                if (rel.endsWith(".properties")) SpringModel.loadProperties(lines, kv); else SpringModel.loadYaml(lines, kv);
                for (Map.Entry<String, String> e : kv.entrySet()) {
                    c.props.put(e.getKey(), e.getValue());
                    c.where.put(Claims.canonicalKey(e.getKey()), TextFiles.rel(root, f) + ":" + keyLine(lines, e.getKey()));
                }
                break;
            }
        }
    }

    private static int profileRank(Path f) {
        String n = f.getFileName().toString();
        return n.matches("application\\.(properties|ya?ml)") ? 0 : n.startsWith("application-") ? 1 : 2;
    }

    private static int keyLine(List<String> lines, String key) {
        String leaf = key.substring(key.lastIndexOf('.') + 1);
        for (int i = 0; i < lines.size(); i++) {
            String t = lines.get(i).strip();
            if (t.startsWith(key + "=") || t.startsWith(key + ":") || t.startsWith(key + " ")) return i + 1;
        }
        for (int i = 0; i < lines.size(); i++) if (lines.get(i).strip().startsWith(leaf + ":")) return i + 1;
        return 1;
    }

    // ------------------------------------------------------------------ queries

    /** Element type produced by `recv.method(..)[.stream()]` when recv is typed and the method is declared in the project. */
    String returnElement(Method m, ExpressionTree e, int depth) {
        if (depth > 4) return null;
        while (e instanceof MethodInvocationTree && ((MethodInvocationTree) e).getMethodSelect() instanceof MemberSelectTree) {
            MemberSelectTree ms = (MemberSelectTree) ((MethodInvocationTree) e).getMethodSelect();
            String n = ms.getIdentifier().toString();
            if (Set.of("stream", "parallelStream", "toList", "orElseThrow", "orElse", "get", "getContent").contains(n)) { e = ms.getExpression(); continue; }
            String recv = ms.getExpression() instanceof IdentifierTree ? ms.getExpression().toString()
                    : ms.getExpression() instanceof MemberSelectTree && ((MemberSelectTree) ms.getExpression()).getExpression().toString().equals("this")
                    ? ((MemberSelectTree) ms.getExpression()).getIdentifier().toString() : null;
            String rt = recv == null ? null : typeOf(m, recv);
            Type owner = rt == null ? null : type(stripGenerics(rt), m.owner.module);
            if (owner == null) return null;
            for (Method x : owner.methods(n)) if (x.returnElementType != null) return x.returnElementType;
            return null;
        }
        if (e instanceof IdentifierTree) {
            String t = typeOf(m, e.toString());
            return t == null ? null : elementOfText(t);
        }
        return null;
    }

    Type type(String simple, Path module) {
        List<Type> l = bySimple.get(simple);
        if (l == null) return null;
        for (Type t : l) if (t.module.equals(module) && !t.test) return t;
        for (Type t : l) if (!t.test) return t;
        return null;
    }

    boolean isBean(Type t) {
        for (String a : List.of("Service", "Component", "Repository", "Controller", "RestController", "Configuration")) if (t.ann(a) != null) return true;
        return false;
    }

    /** Declared type of a name inside a method: local, parameter, loop variable, then field of the owner (outer types included). */
    static String typeOf(Method m, String name) {
        if (name == null) return null;
        if (m.loopVars.containsKey(name)) return m.loopVars.get(name);
        if (m.locals.containsKey(name)) return m.locals.get(name);
        for (Param p : m.params) if (p.name.equals(name)) return p.type;
        for (Type t = m.owner; t != null; t = t.outer) { Field f = t.field(name); if (f != null) return f.type; }
        return null;
    }

    /** Type of a call's receiver when it is a plain variable or `this.field`. */
    static String receiverType(Method m, Call c) {
        if (c.receiver == null) return null;
        String r = c.receiver.startsWith("this.") ? c.receiver.substring(5) : c.receiver;
        if (!r.matches("[A-Za-z_$][\\w$]*")) return null;
        String t = typeOf(m, r);
        return t == null ? null : stripGenerics(t);
    }

    static String stripGenerics(String t) {
        int lt = t.indexOf('<');
        String s = lt < 0 ? t : t.substring(0, lt);
        return s.substring(s.lastIndexOf('.') + 1).strip();
    }

    /** Does the type (or a project supertype) declare or inherit this annotation, or implement/extend a type with this simple name? */
    boolean extendsOrImplements(Type t, String simple, int depth) {
        if (t == null || depth > 10) return false;
        if (simple.equals(t.superclass) || t.interfaces.contains(simple)) return true;
        for (String s : t.interfaces) if (extendsOrImplements(type(s, t.module), simple, depth + 1)) return true;
        return t.superclass != null && extendsOrImplements(type(t.superclass, t.module), simple, depth + 1);
    }
}
