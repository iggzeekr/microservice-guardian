package guardian;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * File hashes for change-based reports. {@code hashes <dir>} prints a SHA-256 manifest of the files Guardian reads; the
 * engine does not write it anywhere: the caller redirects it to a file. {@code --since <manifest>} compares the current
 * tree with that manifest and keeps only the report items that reference a changed, new or deleted file (see
 * {@link Budget#since}). The analysis still reads every file: whole-repository checks such as contracts and the service
 * graph need both sides of a call, so skipping unchanged files would hide findings.
 */
final class Manifest {
    private Manifest() {}

    static final String HEADER = "# guardian manifest v1 sha256";
    static final int MAX_FILES = 50_000;
    static final long MAX_MANIFEST_BYTES = 32L * 1024 * 1024;

    static boolean relevant(String lowerName) {
        return lowerName.endsWith(".java") || lowerName.endsWith(".kt") || lowerName.endsWith(".properties") || lowerName.endsWith(".yml")
                || lowerName.endsWith(".yaml") || lowerName.endsWith(".xml") || lowerName.endsWith(".gradle") || lowerName.endsWith(".kts")
                || lowerName.endsWith(".sql") || lowerName.endsWith(".json") || lowerName.endsWith(".env") || lowerName.endsWith(".log")
                || lowerName.startsWith("dockerfile") || lowerName.startsWith("containerfile");
    }

    /** relative path -> hex SHA-256, sorted by path. */
    static Map<String, String> hash(Path root) throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, Manifest::relevant, true, MAX_FILES);
        Map<String, String> out = new LinkedHashMap<>();
        MessageDigest md = sha256();
        byte[] buf = new byte[1 << 16];
        for (Path p : scan.files()) {
            md.reset();
            try (InputStream in = Files.newInputStream(p)) {
                for (int n; (n = in.read(buf)) > 0; ) md.update(buf, 0, n);
            } catch (IOException e) {
                continue;   // unreadable: absent from the manifest, so it counts as changed next time
            }
            out.put(TextFiles.rel(root, p), HexFormat.of().formatHex(md.digest()));
        }
        if (scan.capped()) out.put("#capped", "");
        return out;
    }

    static int print(Path root, PrintStream out) throws IOException {
        Map<String, String> h = hash(root);
        out.println(HEADER);
        if (h.remove("#capped") != null) out.println("# capped at " + MAX_FILES + " files: files past the cap always count as changed");
        for (Map.Entry<String, String> e : h.entrySet()) out.println(e.getValue() + "  " + e.getKey());
        return 0;
    }

    record Diff(Set<String> changed, int unchanged, List<String> deleted) {}

    static Diff diff(Path root, Path manifest) throws IOException {
        if (!Files.isRegularFile(manifest)) throw new IllegalArgumentException("manifest not found: " + manifest);
        if (Files.size(manifest) > MAX_MANIFEST_BYTES) throw new IllegalArgumentException("manifest is larger than 32 MiB: " + manifest);
        List<String> lines = Files.readAllLines(manifest, StandardCharsets.UTF_8);
        if (lines.isEmpty() || !TextFiles.stripBom(lines.get(0)).strip().equals(HEADER))
            throw new IllegalArgumentException("not a guardian manifest (create one with: hashes <dir> > file): " + manifest);
        Map<String, String> old = new LinkedHashMap<>();
        for (String l : lines) {
            if (l.startsWith("#") || l.isBlank()) continue;
            int sp = l.indexOf("  ");
            if (sp != 64 || !l.substring(0, 64).matches("[0-9a-f]{64}")) continue;   // malformed line: ignored, so its file counts as new
            old.put(l.substring(66), l.substring(0, 64));
        }
        Map<String, String> now = hash(root);
        now.remove("#capped");
        Set<String> changed = new LinkedHashSet<>();
        int same = 0;
        for (Map.Entry<String, String> e : now.entrySet()) {
            if (e.getValue().equals(old.get(e.getKey()))) same++;
            else changed.add(e.getKey());
        }
        List<String> deleted = new ArrayList<>();
        for (String k : old.keySet()) if (!now.containsKey(k)) deleted.add(k);
        changed.addAll(deleted);
        return new Diff(changed, same, deleted);
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
