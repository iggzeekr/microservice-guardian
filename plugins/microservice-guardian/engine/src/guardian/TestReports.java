package guardian;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import javax.xml.XMLConstants;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Reads JUnit XML reports written by Maven Surefire/Failsafe and Gradle, per module, and decides whether they can be
 * trusted as evidence for the current sources: failures, skipped tests, empty runs and reports older than the sources.
 * Parsing is hardened (no DTDs, no external entities). Report time is file modification time, so a checkout or copy
 * that rewrites timestamps can hide staleness; the git revision is read from .git without running git.
 */
final class TestReports {
    static final int MAX_REPORTS = 5000;
    static final long MAX_REPORT_BYTES = 32L << 20;
    static final int MAX_FAILED_LISTED = 20;

    enum Status { FAILED, NO_TESTS_RUN, STALE, PASSED_AT_REPORT_TIME, NO_REPORTS }

    static final class Module {
        final String name;
        final Path dir;
        int reports, tests, failures, errors, skipped, unreadable;
        long newestReport = Long.MIN_VALUE, oldestReport = Long.MAX_VALUE, newestSource = Long.MIN_VALUE;
        String newestSourceFile;
        final List<String> failed = new ArrayList<>();
        final List<String> kinds = new ArrayList<>();
        Status status;

        Module(String name, Path dir) { this.name = name; this.dir = dir; }
    }

    record Report(List<Module> modules, String revision, boolean capped) {
        Status overall() {
            if (modules.isEmpty()) return Status.NO_REPORTS;
            for (Status s : List.of(Status.FAILED, Status.STALE, Status.NO_TESTS_RUN)) for (Module m : modules) if (m.status == s) return s;
            return Status.PASSED_AT_REPORT_TIME;
        }
    }

    private TestReports() {}

    static Report scan(Path root) throws IOException {
        Map<Path, Module> byDir = new TreeMap<>();
        List<Path> files = new ArrayList<>();
        boolean[] capped = {false};
        Files.walkFileTree(root, java.util.EnumSet.noneOf(java.nio.file.FileVisitOption.class), 24, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes a) {
                if (!d.equals(root) && d.getFileName() != null && TextFiles.SKIP_ALWAYS.contains(d.getFileName().toString())) return FileVisitResult.SKIP_SUBTREE;
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path f, BasicFileAttributes a) {
                String n = f.getFileName().toString();
                if (a.isRegularFile() && n.startsWith("TEST-") && n.endsWith(".xml") && reportDir(f.getParent()) != null) {
                    files.add(f);
                    if (files.size() >= MAX_REPORTS) { capped[0] = true; return FileVisitResult.TERMINATE; }
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path f, IOException e) { return FileVisitResult.CONTINUE; }
        });
        for (Path f : files) {
            Path moduleDir = moduleDir(f.getParent());
            Module m = byDir.computeIfAbsent(moduleDir, d -> new Module(TextFiles.rel(root, d), d));
            String kind = reportDir(f.getParent());
            if (!m.kinds.contains(kind)) m.kinds.add(kind);
            m.reports++;
            long mt = Files.getLastModifiedTime(f).toMillis();
            m.newestReport = Math.max(m.newestReport, mt);
            m.oldestReport = Math.min(m.oldestReport, mt);
            if (Files.size(f) > MAX_REPORT_BYTES) { m.unreadable++; continue; }
            try { parse(f, m); } catch (Exception e) { m.unreadable++; }
        }
        for (Module m : byDir.values()) {
            newestSource(m);
            if (m.failures + m.errors > 0) m.status = Status.FAILED;
            else if (m.newestSource > m.oldestReport) m.status = Status.STALE;
            else if (m.tests - m.skipped <= 0) m.status = Status.NO_TESTS_RUN;
            else m.status = Status.PASSED_AT_REPORT_TIME;
        }
        return new Report(new ArrayList<>(byDir.values()), gitRevision(root), capped[0]);
    }

    /** surefire-reports, failsafe-reports or Gradle's test-results/<task>; null for any other folder. */
    static String reportDir(Path dir) {
        if (dir == null || dir.getFileName() == null) return null;
        String n = dir.getFileName().toString();
        if (n.equals("surefire-reports") || n.equals("failsafe-reports")) return n;
        Path parent = dir.getParent();
        if (parent != null && parent.getFileName() != null && parent.getFileName().toString().equals("test-results")) return "gradle:" + n;
        return null;
    }

    /** The module folder: the parent of target/ or build/. */
    static Path moduleDir(Path reportDir) {
        for (Path p = reportDir; p != null; p = p.getParent()) {
            if (p.getFileName() != null && (p.getFileName().toString().equals("target") || p.getFileName().toString().equals("build"))) {
                return p.getParent() == null ? p : p.getParent();
            }
        }
        return reportDir;
    }

    private static void parse(Path f, Module m) throws Exception {
        SAXParserFactory spf = SAXParserFactory.newInstance();
        spf.setNamespaceAware(false);
        spf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        spf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        spf.setXIncludeAware(false);
        SAXParser parser = spf.newSAXParser();
        int[] suiteCounts = new int[4];
        boolean[] sawSuite = {false};
        int[] caseCounts = new int[4];
        try (InputStream in = Files.newInputStream(f)) {
            parser.parse(new InputSource(in), new DefaultHandler() {
                String currentCase;
                int depth;
                int suiteDepth = -1;

                @Override
                public void startElement(String uri, String local, String qName, Attributes a) {
                    depth++;
                    String n = qName.toLowerCase(Locale.ROOT);
                    if (n.equals("testsuite") && suiteDepth < 0) {
                        suiteDepth = depth;
                        sawSuite[0] = true;
                        suiteCounts[0] += num(a.getValue("tests"));
                        suiteCounts[1] += num(a.getValue("failures"));
                        suiteCounts[2] += num(a.getValue("errors"));
                        suiteCounts[3] += num(a.getValue("skipped"));
                    } else if (n.equals("testcase")) {
                        caseCounts[0]++;
                        String cls = a.getValue("classname");
                        currentCase = (cls == null ? "" : cls + ".") + a.getValue("name");
                    } else if (currentCase != null && (n.equals("failure") || n.equals("error"))) {
                        caseCounts[n.equals("failure") ? 1 : 2]++;
                        if (m.failed.size() < MAX_FAILED_LISTED) {
                            String msg = a.getValue("message");
                            String type = a.getValue("type");
                            m.failed.add(currentCase + " [" + n.toUpperCase(Locale.ROOT) + (type == null ? "" : " " + simple(type)) + "]"
                                    + (msg == null ? "" : ": " + Redactor.shorten(msg.strip(), 160)));
                        }
                    } else if (currentCase != null && n.equals("skipped")) caseCounts[3]++;
                }

                @Override
                public void endElement(String uri, String local, String qName) {
                    if (qName.equalsIgnoreCase("testcase")) currentCase = null;
                    if (depth == suiteDepth) suiteDepth = -1;
                    depth--;
                }
            });
        }
        int[] use = sawSuite[0] && suiteCounts[0] >= caseCounts[0] ? suiteCounts : caseCounts;
        m.tests += use[0];
        m.failures += use[1];
        m.errors += use[2];
        m.skipped += use[3];
    }

    private static int num(String s) {
        if (s == null) return 0;
        try { return Integer.parseInt(s.strip()); } catch (NumberFormatException e) { return 0; }
    }

    private static String simple(String t) { return t.substring(t.lastIndexOf('.') + 1); }

    private static void newestSource(Module m) throws IOException {
        List<Path> roots = new ArrayList<>();
        for (String s : List.of("src", "pom.xml", "build.gradle", "build.gradle.kts")) {
            Path p = m.dir.resolve(s);
            if (Files.exists(p)) roots.add(p);
        }
        for (Path r : roots) {
            if (Files.isRegularFile(r)) { consider(m, r, Files.getLastModifiedTime(r).toMillis()); continue; }
            TextFiles.Scan scan = TextFiles.scan(r, n -> !n.endsWith(".class"), true, 20000);
            for (Path p : scan.files()) consider(m, p, Files.getLastModifiedTime(p).toMillis());
        }
    }

    private static void consider(Module m, Path p, long t) {
        if (t > m.newestSource) { m.newestSource = t; m.newestSourceFile = TextFiles.rel(m.dir, p); }
    }

    /** HEAD commit read from .git (no process is started); null when there is no repository or it cannot be read. */
    static String gitRevision(Path start) {
        try {
            for (Path p = start; p != null; p = p.getParent()) {
                Path git = p.resolve(".git");
                if (Files.isRegularFile(git)) { // worktree or submodule: "gitdir: <path>"
                    String s = Files.readString(git, StandardCharsets.UTF_8).strip();
                    if (!s.startsWith("gitdir:")) return null;
                    git = p.resolve(s.substring(7).strip()).normalize();
                }
                if (!Files.isDirectory(git)) continue;
                String head = Files.readString(git.resolve("HEAD"), StandardCharsets.UTF_8).strip();
                if (!head.startsWith("ref:")) return shortSha(head);
                String ref = head.substring(4).strip();
                Path refFile = git.resolve(ref);
                Path common = git.resolve("commondir");
                Path base = Files.isRegularFile(common) ? git.resolve(Files.readString(common, StandardCharsets.UTF_8).strip()).normalize() : git;
                if (!Files.isRegularFile(refFile)) refFile = base.resolve(ref);
                if (Files.isRegularFile(refFile)) return ref.replace("refs/heads/", "") + "@" + shortSha(Files.readString(refFile, StandardCharsets.UTF_8).strip());
                Path packed = base.resolve("packed-refs");
                if (Files.isRegularFile(packed)) {
                    for (String l : Files.readAllLines(packed, StandardCharsets.UTF_8)) {
                        if (l.endsWith(" " + ref)) return ref.replace("refs/heads/", "") + "@" + shortSha(l.substring(0, l.indexOf(' ')));
                    }
                }
                return ref.replace("refs/heads/", "") + "@(no commits)";
            }
        } catch (IOException | RuntimeException e) {
            return null;
        }
        return null;
    }

    private static String shortSha(String s) { return s.length() > 12 ? s.substring(0, 12) : s; }

    static String time(long millis) { return millis == Long.MIN_VALUE || millis == Long.MAX_VALUE ? null : Instant.ofEpochMilli(millis).toString(); }

    static int command(Path root, boolean json, boolean failOnStale, PrintStream out) throws IOException {
        Report r = scan(root);
        Status overall = r.overall();
        int code = overall == Status.FAILED || (failOnStale && (overall == Status.STALE || overall == Status.NO_REPORTS || overall == Status.NO_TESTS_RUN)) ? 1 : 0;
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "test-report-verification");
            o.put("overall", overall.name());
            o.put("revision", r.revision());
            o.put("capped", r.capped());
            List<Object> mods = new ArrayList<>();
            for (Module m : r.modules()) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("module", m.name);
                x.put("status", m.status.name());
                x.put("reportKinds", m.kinds);
                x.put("reports", m.reports);
                x.put("unreadable", m.unreadable);
                x.put("tests", m.tests);
                x.put("failures", m.failures);
                x.put("errors", m.errors);
                x.put("skipped", m.skipped);
                x.put("oldestReport", time(m.oldestReport));
                x.put("newestReport", time(m.newestReport));
                x.put("newestSource", time(m.newestSource));
                x.put("newestSourceFile", m.newestSourceFile);
                x.put("failed", m.failed);
                mods.add(x);
            }
            o.put("modules", mods);
            o.put("note", NOTE);
            out.println(Json.write(o));
            return code;
        }
        out.printf("GUARDIAN TEST REPORTS v%s | overall=%s modules=%d revision=%s capped=%s%n", Guardian.VERSION, overall, r.modules().size(),
                r.revision() == null ? "unknown" : r.revision(), r.capped());
        if (r.modules().isEmpty()) out.println("No Surefire/Failsafe/Gradle JUnit XML reports were found: there is no recorded test result to rely on (NOT RUN).");
        for (Module m : r.modules()) {
            out.printf("%n[%s] %s  tests=%d failures=%d errors=%d skipped=%d reports=%d%s (%s)%n", m.status, m.name.isEmpty() ? "." : m.name, m.tests,
                    m.failures, m.errors, m.skipped, m.reports, m.unreadable > 0 ? " unreadable=" + m.unreadable : "", String.join(", ", m.kinds));
            out.printf("    reports written %s .. %s; newest source change %s (%s)%n", time(m.oldestReport), time(m.newestReport), time(m.newestSource),
                    m.newestSourceFile == null ? "-" : m.newestSourceFile);
            if (m.status == Status.STALE) out.println("    STALE: sources changed after the reports were written; re-run the tests before citing these results");
            if (m.status == Status.NO_TESTS_RUN) out.println("    no test was executed (all skipped or none selected)");
            for (String f : m.failed) out.println("    - " + f);
            if (m.failures + m.errors > m.failed.size() && m.failed.size() == MAX_FAILED_LISTED) out.println("    … more failures not listed");
        }
        out.println(NOTE);
        return code;
    }

    static final String NOTE = "Reports show what ran when they were written; they are not a fresh run. Staleness uses file modification times "
            + "(a checkout or copy can reset them) and the working tree state is not checked. Passing tests do not prove the system correct.";
}
