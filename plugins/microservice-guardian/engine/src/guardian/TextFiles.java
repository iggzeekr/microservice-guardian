package guardian;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitOption;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Predicate;

/** Deterministic file discovery and encoding-tolerant reading. */
final class TextFiles {
    static final Set<String> SKIP_ALWAYS = Set.of(".git", ".svn", ".hg", ".idea", ".vscode", "node_modules", ".gradle", ".mvn", ".claude", ".guardian");
    static final Set<String> SKIP_BUILD = Set.of("target", "build", "out", "dist", "bin", "generated", "generated-sources");

    record Scan(List<Path> files, boolean capped) {}

    private TextFiles() {}

    static Scan scan(Path root, Predicate<String> lowerNameFilter, boolean skipBuildDirs, int maxFiles) throws IOException {
        List<Path> found = new ArrayList<>();
        int hardCap = maxFiles * 20;
        boolean[] capped = {false};
        Files.walkFileTree(root, EnumSet.noneOf(FileVisitOption.class), 24, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes a) {
                if (!d.equals(root) && d.getFileName() != null) {
                    String n = d.getFileName().toString();
                    if (SKIP_ALWAYS.contains(n) || (skipBuildDirs && SKIP_BUILD.contains(n))) return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) {
                if (a.isRegularFile() && lowerNameFilter.test(f.getFileName().toString().toLowerCase(Locale.ROOT))) {
                    found.add(f);
                    if (found.size() >= hardCap) { capped[0] = true; return FileVisitResult.TERMINATE; }
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path f, IOException e) { return FileVisitResult.CONTINUE; }
        });
        found.sort(Comparator.naturalOrder());
        if (found.size() > maxFiles) return new Scan(new ArrayList<>(found.subList(0, maxFiles)), true);
        return new Scan(found, capped[0]);
    }

    /** Fallback for non-UTF-8 files: the OS code page (e.g. windows-1254 on Turkish Windows), else windows-1252. */
    static Charset defaultFallback() {
        String n = System.getProperty("native.encoding");
        try {
            if (n != null) {
                Charset c = Charset.forName(n);
                if (!c.equals(StandardCharsets.UTF_8)) return c;
            }
        } catch (RuntimeException ignored) { /* use default below */ }
        return Charset.forName("windows-1252");
    }

    /** UTF-16 when a BOM says so, UTF-8 when the whole file decodes strictly, otherwise the fallback. */
    static Charset detect(Path p, Charset fallback) throws IOException {
        try (InputStream in = Files.newInputStream(p)) {
            byte[] head = in.readNBytes(2);
            if (head.length == 2 && ((head[0] == (byte) 0xFF && head[1] == (byte) 0xFE) || (head[0] == (byte) 0xFE && head[1] == (byte) 0xFF))) {
                return StandardCharsets.UTF_16;
            }
        }
        CharsetDecoder dec = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try (Reader r = new InputStreamReader(Files.newInputStream(p), dec)) {
            char[] buf = new char[65536];
            while (r.read(buf) != -1) { /* validate only */ }
            return StandardCharsets.UTF_8;
        } catch (CharacterCodingException e) {
            return fallback;
        }
    }

    static BufferedReader open(Path p, Charset cs) throws IOException {
        CharsetDecoder dec = cs.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        return new BufferedReader(new InputStreamReader(Files.newInputStream(p), dec), 1 << 16);
    }

    static String stripBom(String line) {
        return line != null && !line.isEmpty() && line.charAt(0) == (char) 0xFEFF ? line.substring(1) : line;
    }

    static String readAll(Path p, Charset fallback) throws IOException {
        Charset cs = detect(p, fallback);
        try (BufferedReader r = open(p, cs)) {
            StringBuilder sb = new StringBuilder();
            char[] b = new char[8192];
            int n;
            while ((n = r.read(b)) != -1) sb.append(b, 0, n);
            return stripBom(sb.toString());
        }
    }

    static String rel(Path root, Path p) {
        String r = root.relativize(p).toString().replace('\\', '/');
        return r.isEmpty() ? "." : r;
    }
}
