package guardian;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Read-only index of compiled classes: dependency jars, compiled class folders and the running JDK (jrt:/).
 * Answers "does this type exist, in which artifact, is it deprecated" and "which methods named m does it have,
 * including inherited ones". Nothing is loaded into the JVM or executed; class files are parsed by {@link ClassFile}.
 */
final class Classpath implements AutoCloseable {
    static final long MAX_CLASS_BYTES = 8L << 20;

    record Origin(String label, Path path) {}

    record MethodHit(String owner, String name, String descriptor, boolean deprecated, boolean forRemoval, boolean isStatic, String origin) {
        String signature() { return owner + "." + name + ClassFile.params(descriptor); }
    }

    /** typeFound: the start type was found. complete: every supertype on the way was found too. */
    record Lookup(boolean typeFound, String type, String origin, boolean typeDeprecated, boolean typeForRemoval,
                  List<MethodHit> hits, List<String> missingSupertypes) {
        boolean complete() { return missingSupertypes.isEmpty(); }
    }

    private record Loc(Origin origin, ZipFile zip, String entry, Path file) {}

    private final Map<String, Loc> index = new HashMap<>();
    private final Map<String, List<String>> bySimple = new HashMap<>();
    private final Map<String, ClassFile.Info> cache = new HashMap<>();
    private final List<ZipFile> open = new ArrayList<>();
    final List<String> unreadable = new ArrayList<>();
    private FileSystem jrt;
    private final Map<String, String> jrtModuleOfPackage = new HashMap<>();
    private Origin jdkOrigin;

    private Classpath() {}

    static Classpath of(List<Origin> entries, boolean jdk) {
        Classpath cp = new Classpath();
        for (Origin o : entries) cp.add(o);
        if (jdk) cp.openJdk();
        return cp;
    }

    private void add(Origin o) {
        try {
            if (Files.isDirectory(o.path())) {
                try (var s = Files.walk(o.path())) {
                    s.filter(p -> p.toString().endsWith(".class") && Files.isRegularFile(p)).forEach(p -> {
                        String rel = o.path().relativize(p).toString().replace('\\', '/');
                        put(rel.substring(0, rel.length() - 6), new Loc(o, null, null, p));
                    });
                }
            } else if (Files.isRegularFile(o.path())) {
                ZipFile z = new ZipFile(o.path().toFile());
                open.add(z);
                Enumeration<? extends ZipEntry> en = z.entries();
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    String n = e.getName();
                    if (!n.endsWith(".class") || n.startsWith("META-INF/") || n.equals("module-info.class") || n.endsWith("/package-info.class")) continue;
                    put(n.substring(0, n.length() - 6), new Loc(o, z, n, null));
                }
            } else unreadable.add(o.label() + " (missing " + o.path() + ")");
        } catch (IOException | RuntimeException e) {
            unreadable.add(o.label() + " (" + e.getClass().getSimpleName() + ")");
        }
    }

    private void put(String internal, Loc loc) {
        if (index.putIfAbsent(internal, loc) != null) return; // first on the classpath wins, as with the JVM
        String simple = internal.substring(internal.lastIndexOf('/') + 1);
        simple = simple.substring(simple.lastIndexOf('$') + 1);
        if (!simple.isEmpty() && !Character.isDigit(simple.charAt(0))) bySimple.computeIfAbsent(simple, k -> new ArrayList<>()).add(internal);
    }

    private void openJdk() {
        try {
            jrt = FileSystems.getFileSystem(URI.create("jrt:/"));
            jdkOrigin = new Origin("JDK " + Runtime.version().feature(), null);
            try (DirectoryStream<Path> pkgs = Files.newDirectoryStream(jrt.getPath("/packages"))) {
                for (Path pkg : pkgs) {
                    try (DirectoryStream<Path> mods = Files.newDirectoryStream(pkg)) {
                        for (Path mod : mods) { jrtModuleOfPackage.putIfAbsent(pkg.getFileName().toString().replace('/', ' ').strip(), mod.getFileName().toString().replace("/", "")); break; }
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            unreadable.add("JDK runtime image (" + e.getClass().getSimpleName() + ")");
            jrt = null;
        }
    }

    int size() { return index.size(); }

    String jdkLabel() { return jdkOrigin == null ? null : jdkOrigin.label(); }

    /** Does a package exist in the JDK or on the classpath? */
    boolean hasPackage(String dottedPackage) {
        if (jrtModuleOfPackage.containsKey(dottedPackage)) return true;
        String prefix = dottedPackage.replace('.', '/') + "/";
        for (String k : index.keySet()) if (k.startsWith(prefix) && k.indexOf('/', prefix.length()) < 0) return true;
        return false;
    }

    private Map<String, List<String>> jdkBySimple;

    /** Internal names of classes with this simple name: classpath first; when none, public java.* and javax.* JDK types. */
    List<String> bySimpleName(String simple) {
        List<String> r = bySimple.get(simple);
        if (r != null && !r.isEmpty()) return r;
        return jdkBySimpleName().getOrDefault(simple, List.of());
    }

    /** Top-level types of the JDK's java.* and javax.* packages, indexed lazily (only when a lookup needs it). */
    private Map<String, List<String>> jdkBySimpleName() {
        if (jdkBySimple != null) return jdkBySimple;
        jdkBySimple = new HashMap<>();
        if (jrt == null) return jdkBySimple;
        for (Map.Entry<String, String> e : jrtModuleOfPackage.entrySet()) {
            String pkg = e.getKey();
            if (!pkg.startsWith("java.") && !pkg.startsWith("javax.")) continue;
            Path dir = jrt.getPath("/modules", e.getValue(), pkg.replace('.', '/'));
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir, "*.class")) {
                for (Path f : ds) {
                    String n = f.getFileName().toString();
                    n = n.substring(0, n.length() - 6);
                    if (n.contains("$") || n.equals("package-info") || n.equals("module-info")) continue;
                    jdkBySimple.computeIfAbsent(n, k -> new ArrayList<>()).add(pkg.replace('.', '/') + "/" + n);
                }
            } catch (IOException | RuntimeException ignored) { /* package without classes in this module */ }
        }
        return jdkBySimple;
    }

    /** Accepts a.b.C, a/b/C, a.b.C.Inner or a.b.C$Inner. Returns the internal name of the class found, or null. */
    String resolve(String name) {
        String internal = name.replace('.', '/');
        if (exists(internal)) return internal;
        // nested classes: turn trailing '/' separators into '$' one at a time
        String cand = internal;
        for (int i = cand.lastIndexOf('/'); i > 0; i = cand.lastIndexOf('/', i - 1)) {
            cand = cand.substring(0, i) + "$" + cand.substring(i + 1);
            if (exists(cand)) return cand;
        }
        return null;
    }

    private boolean exists(String internal) {
        if (index.containsKey(internal)) return true;
        return jdkPath(internal) != null && Files.exists(jdkPath(internal));
    }

    private Path jdkPath(String internal) {
        if (jrt == null) return null;
        int slash = internal.lastIndexOf('/');
        if (slash < 0) return null;
        String module = jrtModuleOfPackage.get(internal.substring(0, slash).replace('/', '.'));
        return module == null ? null : jrt.getPath("/modules", module, internal + ".class");
    }

    String originOf(String internal) {
        Loc l = index.get(internal);
        if (l != null) return l.origin().label();
        return jdkPath(internal) != null ? jdkLabel() : null;
    }

    ClassFile.Info info(String internal) {
        if (cache.containsKey(internal)) return cache.get(internal);
        ClassFile.Info info = null;
        try {
            byte[] bytes = null;
            Loc l = index.get(internal);
            if (l != null && l.zip() != null) {
                ZipEntry e = l.zip().getEntry(l.entry());
                if (e != null && e.getSize() <= MAX_CLASS_BYTES) try (InputStream in = l.zip().getInputStream(e)) { bytes = in.readNBytes((int) MAX_CLASS_BYTES); }
            } else if (l != null) {
                if (Files.size(l.file()) <= MAX_CLASS_BYTES) bytes = Files.readAllBytes(l.file());
            } else {
                Path p = jdkPath(internal);
                if (p != null && Files.exists(p)) bytes = Files.readAllBytes(p);
            }
            if (bytes != null) info = ClassFile.parse(bytes);
        } catch (IOException | RuntimeException e) {
            unreadable.add(internal + " (" + e.getClass().getSimpleName() + ")");
        }
        cache.put(internal, info);
        return info;
    }

    /** Methods named {@code method} visible on the type: declared, inherited from superclasses and interfaces (Object included). */
    Lookup methods(String typeName, String method) {
        String start = resolve(typeName);
        if (start == null) return new Lookup(false, typeName, null, false, false, List.of(), List.of());
        ClassFile.Info first = info(start);
        List<MethodHit> hits = new ArrayList<>();
        Set<String> missing = new LinkedHashSet<>();
        Set<String> seen = new LinkedHashSet<>();
        Set<String> sigs = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(start);
        boolean sawObject = false;
        while (!queue.isEmpty()) {
            String t = queue.poll();
            if (!seen.add(t)) continue;
            if (t.equals("java/lang/Object")) sawObject = true;
            ClassFile.Info ci = info(t);
            if (ci == null) { missing.add(t.replace('/', '.')); continue; }
            for (ClassFile.Member m : ci.methods()) {
                if (!m.name().equals(method) || m.isSynthetic() || (m.isPrivate() && !t.equals(start))) continue;
                if (sigs.add(m.name() + m.descriptor())) {
                    hits.add(new MethodHit(ci.dotted(), m.name(), m.descriptor(), m.deprecated() || ci.deprecated(), m.forRemoval() || ci.forRemoval(),
                            (m.access() & ClassFile.ACC_STATIC) != 0, originOf(t)));
                }
            }
            if (ci.superName() != null) queue.add(ci.superName());
            queue.addAll(ci.interfaces());
        }
        if (!sawObject && first != null && first.isInterface() && !seen.contains("java/lang/Object")) {
            ClassFile.Info obj = info("java/lang/Object");
            if (obj != null) for (ClassFile.Member m : obj.methods()) {
                if (m.name().equals(method) && (m.access() & ClassFile.ACC_PUBLIC) != 0 && sigs.add(m.name() + m.descriptor()))
                    hits.add(new MethodHit("java.lang.Object", m.name(), m.descriptor(), m.deprecated(), m.forRemoval(), false, originOf("java/lang/Object")));
            }
        }
        return new Lookup(true, start.replace('/', '.').replace('$', '.'), originOf(start), first != null && first.deprecated(), first != null && first.forRemoval(),
                hits, new ArrayList<>(missing));
    }

    @Override
    public void close() {
        for (ZipFile z : open) try { z.close(); } catch (IOException ignored) { /* best effort */ }
        open.clear();
    }
}
