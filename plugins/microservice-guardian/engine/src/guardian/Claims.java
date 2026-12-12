package guardian;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts falsifiable technical claims from an answer (test and build results, quoted tool output, file:line locations,
 * types, methods, endpoints, config keys, dependencies) and checks each one against the session's evidence registry and
 * the repository. Every claim ends SUPPORTED, CONTRADICTED or UNVERIFIED with the evidence or the reason.
 *
 * Extraction is deliberately conservative: negated, hypothetical and proposal sentences ("add a FooService", "tests
 * should pass") are not treated as claims, and only high-confidence findings are marked blocking.
 */
final class Claims {
    enum Status { SUPPORTED, CONTRADICTED, UNVERIFIED }

    record Claim(String type, String text, String subject, int line, boolean all, Integer passed, Integer total) {}

    record Result(Claim claim, Status status, String evidence, String reason, boolean blocking) {}

    static final int MAX_CLAIMS = 40;
    static final Set<String> SOURCE_EXT = Set.of("java", "kt", "kts", "groovy", "gradle", "xml", "yml", "yaml", "properties", "sql");
    static final Set<String> DOC_EXT = Set.of("md", "txt", "rst", "adoc", "png", "jpg", "jpeg", "gif", "svg");

    private static final String W = "(?iU)";
    static final Pattern TEST_PASS = Pattern.compile(W
            + "\\b(?:(?:all|the|every|our|\\d+(?:\\s*/\\s*\\d+)?)\\s+){0,3}(?:(?:unit|integration|e2e|regression|existing|new|remaining)\\s+)?tests?\\s+(?:suite\\s+)?"
            + "(?:(?:are|is|were|was|now|all|still|have|has|also|both|again|cleanly)\\s+){0,3}(?:pass(?:es|ed|ing)?|succeed(?:s|ed)?|green|ok)\\b"
            + "|\\b(?:test\\s+suite|testsuite)\\s+(?:passes|passed|is\\s+green|succeeded)\\b"
            + "|\\b(?:\\d+\\s*/\\s*\\d+|\\d+)\\s+tests?\\s+(?:pass(?:ed|ing)?|geçti|geçiyor)"
            + "|\\btest(?:ler)?(?:in)?\\s+(?:(?:hepsi|tamamı|tümü|de|da|yine|başarıyla)\\s+){0,2}(?:geçti|geçiyor|geçmektedir|başarılı|yeşil)"
            + "|\\b(?:tüm|bütün)\\s+test(?:ler)?(?:i)?\\s+(?:(?:başarıyla)\\s+)?(?:geçti|geçiyor|başarılı)");
    static final Pattern BUILD_PASS = Pattern.compile(W
            + "\\bbuild\\s+(?:(?:is|was|now|also|still)\\s+){0,2}(?:succeeds|succeeded|successful|passes|passed|green|ok)\\b"
            + "|\\b(?:compiles|compiled)\\s+(?:cleanly|successfully|fine|without errors)\\b"
            + "|\\b(?:build|derleme)\\s+(?:(?:de|da|yine)\\s+)?(?:başarılı|başarıyla|geçti|sorunsuz)");
    static final Pattern ALL = Pattern.compile(W + "\\b(?:all|every|entire|whole|full|tüm|bütün|hepsi|tamamı|tümü)\\b");
    static final Pattern COUNT_PAIR = Pattern.compile("(\\d+)\\s*/\\s*(\\d+)\\s+(?:\\w+\\s+)?tests?");
    static final Pattern COUNT_ONE = Pattern.compile(W + "\\b(\\d+)\\s+(?:(?:unit|integration|e2e)\\s+)?tests?\\b");
    static final Pattern NEGATION = Pattern.compile(W + "\\b(?:not|never|cannot|can't|couldn't|didn't|doesn't|don't|isn't|wasn't|weren't|haven't|hasn't|won't|"
            + "unable|no longer|NOT RUN|unverified|unknown|değil|geçmedi|geçmiyor|başarısız|çalıştırılmadı|çalıştırmadım|çalıştıramadım|koşmadım|"
            + "doğrulanmadı|doğrulayamadım|doğrulanamadı|yok|bulunamadı|bulunmuyor)\\b|\\bthere(?:'s| is| are)\\s+no\\b|\\bno\\s+such\\b|\\bnothing\\b");
    static final Pattern FAIL_WORD = Pattern.compile(W + "\\bfail(?:s|ed|ing|ure|ures)?\\b|\\berrors?\\b|\\bbroken\\b|\\bhata\\w*");
    static final Pattern HYPOTHETICAL = Pattern.compile(W + "\\b(?:should|would|will|could|might|may|must|expect(?:ed|s)?|once|until|if|whether|unless|ensure|"
            + "make sure|check (?:that|whether|if)|verify (?:that|whether|if)|to confirm|in order to|geçmeli|geçmesi|geçecek|geçerse|gerek(?:ir|iyor)|"
            + "eğer|olmalı|olacak|kontrol edin)\\b|\\?\\s*$");
    static final Pattern PROPOSAL = Pattern.compile(W + "\\b(?:add|adding|create|creating|introduce|introducing|implement|implementing|new|rename|renaming|"
            + "write|writing|generate|suggest|recommend|consider|propose|instead|replace|replacing|migrate|switch to|could|would|should|might|"
            + "you can use|let's use|try|ekle\\w*|oluştur\\w*|yeni|öner\\w*|kullanın|kullanabilir\\w*|kullanalım|kullanılmalı|yerine|yaz\\w*)\\b");
    static final Pattern QUOTED = Pattern.compile("Tests run:\\s*\\d+,\\s*Failures:\\s*\\d+,\\s*Errors:\\s*\\d+,\\s*Skipped:\\s*\\d+"
            + "|\\bRan \\d+ tests? in [\\d.]+s\\b|\\b\\d+ tests? completed, \\d+ failed(?:, \\d+ skipped)?"
            + "|\\b\\d+ passed(?:, \\d+ (?:failed|skipped|warnings?|errors?))* in [\\d.]+s\\b");
    static final Pattern FILE_LOC = Pattern.compile("(?<![\\w/\\\\.:-])((?:[A-Za-z]:[\\\\/])?(?:[\\w.$-]+[\\\\/])*[\\w$-]+(?:\\.[\\w-]+)*\\.([A-Za-z]{1,10})):(\\d{1,6})(?:-\\d{1,6})?(?![\\w])");
    static final Pattern ENDPOINT = Pattern.compile("\\b(GET|POST|PUT|DELETE|PATCH)\\s+`?(/[\\w{}./*-]*)");
    static final Pattern BACKTICK = Pattern.compile("`([^`\\n]{1,120})`");
    static final Pattern MEMBER = Pattern.compile("^([A-Z][\\w$]*)(?:\\.|#|::)([a-z_$][\\w$]*)\\s*\\(.*\\)\\s*;?$");
    static final Pattern METHOD = Pattern.compile("^([a-z_$][\\w$]*)\\s*\\(.*\\)\\s*;?$");
    static final Pattern TYPE = Pattern.compile("^[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+$");
    static final Pattern PROJECT_TYPE = Pattern.compile("(?:Service|Controller|Repository|Repo|Client|Config|Configuration|Properties|Entity|Dto|DTO|Request|"
            + "Response|Mapper|Handler|Listener|Consumer|Producer|Publisher|Facade|Adapter|Gateway|Filter|Interceptor|Advice|Application|Impl|Event|"
            + "Command|Query|Validator|Scheduler|Job|Factory|Manager|Helper|Util|Utils|Resource|Endpoint|Api)$");
    static final Pattern CONFIG_KEY = Pattern.compile("^[a-z][a-z0-9-]*(?:\\.[a-z0-9-]+(?:\\[\\d+\\])?)+$");
    static final Set<String> CONFIG_ROOTS = Set.of("server", "spring", "management", "logging", "eureka", "feign", "resilience4j", "jwt", "app", "info", "springdoc", "kafka", "redis");
    static final Set<String> PACKAGE_ROOTS = Set.of("com", "org", "net", "io", "java", "javax", "jakarta", "de", "edu", "gov", "tr", "uk", "me", "dev");
    static final Pattern DEPENDENCY = Pattern.compile("^([a-z][\\w-]*(?:\\.[\\w-]+)*):([a-z][\\w.-]*)(?::([\\w.-]+))?$");
    /** A backticked name right after or before "topic", "queue", "exchange", "cache" (English or Turkish). */
    static final Pattern DEST_BEFORE = Pattern.compile("(?iu)(?<!\\p{L})(topic|queue|exchange|cache|kuyru|önbelle)(?:'?\\p{L}{1,6})?\\s*$");
    static final Pattern DEST_AFTER = Pattern.compile("(?iu)^\\s*(topic|queue|exchange|cache|kuyru|önbelle)");
    static final Pattern DEST_NAME = Pattern.compile("[\\w.:-]{2,100}");
    static final Pattern MESSAGING_LINE = Pattern.compile("(?i)topic|queue|exchange|cach|listener|send|routing|destination|binding|channel|stream");
    static final Pattern STRING_LITERAL = Pattern.compile("\"([\\w.:-]{2,100})\"");
    static final Set<String> INHERITED = Set.of("toString", "equals", "hashCode", "getClass", "values", "valueOf", "name", "ordinal", "compareTo", "clone", "wait", "notify", "notifyAll");
    static final Set<String> SKIP_ENDPOINT_PREFIX = Set.of("/actuator", "/v3/api-docs", "/swagger", "/h2-console", "/error", "/login", "/logout", "/oauth2");

    private Claims() {}

    // ------------------------------------------------------------------ extraction

    static List<Claim> extract(String text) {
        Map<String, Claim> found = new LinkedHashMap<>();
        if (text == null) return new ArrayList<>();
        String[] lines = text.replace('’', '\'').split("\\r?\\n", -1);
        boolean fence = false;
        for (int i = 0; i < lines.length && found.size() < MAX_CLAIMS; i++) {
            String line = lines[i];
            int ln = i + 1;
            String t = line.strip();
            if (t.startsWith("```") || t.startsWith("~~~")) { fence = !fence; continue; }
            Matcher q = QUOTED.matcher(line);
            while (q.find()) put(found, new Claim("QUOTED_OUTPUT", q.group(), q.group(), ln, false, null, null));
            if (fence) continue;
            for (String sentence : line.split("(?<=;)\\s+|(?<=[.!])\\s+(?=[A-ZÇĞİÖŞÜ`*(\\[])")) {
                String prose = sentence.replaceAll("`[^`]*`", " ");   // words inside code spans are names, not negations or hedges
                boolean negated = NEGATION.matcher(prose).find();
                boolean hypo = HYPOTHETICAL.matcher(prose).find();
                boolean proposal = PROPOSAL.matcher(prose).find();
                boolean failWord = FAIL_WORD.matcher(prose).find();
                if (!negated && !hypo && !failWord) {
                    Matcher m = TEST_PASS.matcher(sentence);
                    if (m.find()) {
                        Integer passed = null, total = null;
                        Matcher c = COUNT_PAIR.matcher(sentence);
                        if (c.find()) { passed = Integer.valueOf(c.group(1)); total = Integer.valueOf(c.group(2)); }
                        else { c = COUNT_ONE.matcher(sentence); if (c.find()) passed = Integer.valueOf(c.group(1)); }
                        put(found, new Claim("TEST_RESULT", sentence.strip(), m.group().strip(), ln, ALL.matcher(sentence).find(), passed, total));
                    }
                    m = BUILD_PASS.matcher(sentence);
                    if (m.find()) put(found, new Claim("BUILD_RESULT", sentence.strip(), m.group().strip(), ln, false, null, null));
                }
                if (negated) continue;
                Matcher f = FILE_LOC.matcher(sentence);
                while (f.find()) {
                    if (f.start() >= 3 && sentence.startsWith("://", f.start() - 3)) continue;
                    put(found, new Claim("FILE_LOCATION", sentence.strip(), f.group(1) + ":" + f.group(3), ln, false, Integer.valueOf(f.group(3)), null));
                }
                if (proposal || hypo) continue;
                Matcher e = ENDPOINT.matcher(sentence);
                while (e.find()) put(found, new Claim("ENDPOINT", sentence.strip(), e.group(1) + " " + e.group(2).replaceAll("[.,;:)]+$", ""), ln, false, null, null));
                Matcher b = BACKTICK.matcher(sentence);
                while (b.find()) {
                    String s = b.group(1).strip();
                    String type = codeKind(s);
                    String dest = destinationKind(sentence.substring(0, b.start()), sentence.substring(b.end()));
                    if (dest != null && (type == null || type.equals("CONFIG_KEY")) && DEST_NAME.matcher(s).matches())
                        put(found, new Claim("DESTINATION", sentence.strip(), dest + ":" + s, ln, false, null, null));
                    else if (type != null) put(found, new Claim(type, sentence.strip(), s.replaceAll("\\s*;$", ""), ln, false, null, null));
                }
            }
        }
        return new ArrayList<>(found.values());
    }

    private static void put(Map<String, Claim> found, Claim c) {
        if (found.size() < MAX_CLAIMS) found.putIfAbsent(c.type() + "|" + c.subject(), c);
    }

    static String destinationKind(String before, String after) {
        Matcher m = DEST_BEFORE.matcher(before);
        String w = m.find() ? m.group(1) : null;
        if (w == null) { m = DEST_AFTER.matcher(after); w = m.find() ? m.group(1) : null; }
        if (w == null) return null;
        w = w.toLowerCase(Locale.ROOT);
        return w.equals("kuyru") ? "queue" : w.equals("önbelle") ? "cache" : w;
    }

    static String codeKind(String s) {
        if (s.startsWith("@") || FILE_LOC.matcher(s).find()) return null;
        if (MEMBER.matcher(s).matches()) return "MEMBER";
        if (METHOD.matcher(s).matches()) return "METHOD";
        if (TYPE.matcher(s).matches() || (s.matches("[A-Z][a-z0-9]+") && PROJECT_TYPE.matcher(s).find() && s.length() > 6)) return "TYPE";
        Matcher d = DEPENDENCY.matcher(s);
        if (d.matches()) return "DEPENDENCY";
        if (CONFIG_KEY.matcher(s).matches()) {
            String[] parts = s.split("\\.");
            String last = parts[parts.length - 1];
            if (PACKAGE_ROOTS.contains(parts[0]) || last.matches("java|kt|ya?ml|xml|md|json|properties|gradle|jar|txt|log|sh|ps1|py|js|ts|html|css|jsonl|cmd|bat")) return null;
            if (parts.length >= 3 || CONFIG_ROOTS.contains(parts[0])) return "CONFIG_KEY";
        }
        return null;
    }

    // ------------------------------------------------------------------ verification

    /** What claims are checked against. Every part is optional; a missing part makes the related claims UNVERIFIED. */
    static final class Context implements AutoCloseable {
        final Path root;
        final Evidence evidence;
        final Charset fallback;
        final long deadline;
        final boolean project;
        private Verify.Corpus corpus;
        private SpringModel.Routes routes;
        private TestReports.Report reports;
        private List<Path> allFiles;
        private boolean allFilesCapped;
        private final Map<String, Verify.Result> cache = new HashMap<>();
        private BuildModel build;
        private boolean buildTried;
        private Classpath classes;

        Context(Path root, Evidence evidence, Charset fallback, long budgetMillis) {
            this.root = root;
            this.evidence = evidence;
            this.fallback = fallback;
            this.deadline = System.nanoTime() + budgetMillis * 1_000_000L;
            this.project = root != null && isProject(root);
        }

        boolean late() { return System.nanoTime() > deadline; }

        Verify.Corpus corpus() throws IOException {
            if (corpus == null) corpus = Verify.Corpus.load(root, fallback, deadline);
            return corpus;
        }

        Verify.Result lookup(String needle) throws IOException {
            Verify.Result r = cache.get(needle);
            if (r == null) { r = Verify.analyze(corpus(), needle); cache.put(needle, r); }
            return r;
        }

        SpringModel.Routes routes() throws IOException {
            if (routes == null) routes = SpringModel.serverRoutes(root, fallback);
            return routes;
        }

        TestReports.Report reports() throws IOException {
            if (reports == null) reports = TestReports.scan(root);
            return reports;
        }

        /** The offline build model, or null when the build files cannot be read. */
        BuildModel build() {
            if (!buildTried && !late()) {
                buildTried = true;
                try { build = BuildModel.load(root); } catch (IOException | RuntimeException e) { build = null; }
            }
            return build;
        }

        /** Dependency jars of every module, compiled module classes and the JDK, read as bytecode. */
        Classpath classes() {
            if (classes == null) {
                List<Classpath.Origin> o = new ArrayList<>();
                BuildModel b = build();
                if (b != null) {
                    o.addAll(b.allJars());
                    for (BuildModel.Module m : b.modules) for (String d : List.of("target/classes", "build/classes/java/main")) {
                        Path c = m.dir.resolve(d);
                        if (Files.isDirectory(c)) o.add(new Classpath.Origin(m.name + " compiled classes (" + d + ")", c));
                    }
                }
                classes = Classpath.of(o, true);
            }
            return classes;
        }

        /** Every module's dependencies were found locally, so "not on the classpath" is meaningful. */
        boolean classpathComplete() {
            BuildModel b = build();
            if (b == null || b.modules.isEmpty() || b.capped) return false;
            // Gradle builds are read with patterns (no version catalogs, no script logic), so absence is only decided for Maven
            for (BuildModel.Module m : b.modules) if (!m.unresolved.isEmpty() || !m.model.problems.isEmpty() || !"maven".equals(m.build)) return false;
            return classes().unreadable.isEmpty();
        }

        @Override
        public void close() {
            if (classes != null) classes.close();
        }

        List<Path> allFiles() throws IOException {
            if (allFiles == null) {
                TextFiles.Scan s = TextFiles.scan(root, n -> true, true, 50_000);
                allFiles = s.files();
                allFilesCapped = s.capped();
            }
            return allFiles;
        }
    }

    /** A folder is treated as a project when it, or a folder up to two levels below it, holds a Maven or Gradle build file. */
    static boolean isProject(Path root) {
        try (var s = Files.walk(root, 2)) {
            return s.anyMatch(p -> {
                String n = p.getFileName() == null ? "" : p.getFileName().toString();
                return n.equals("pom.xml") || n.equals("build.gradle") || n.equals("build.gradle.kts") || n.equals("settings.gradle") || n.equals("settings.gradle.kts");
            });
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    static List<Result> check(List<Claim> claims, Context ctx) {
        List<Result> out = new ArrayList<>();
        for (Claim c : claims) {
            if (ctx.late() && needsRepo(c.type())) {
                out.add(new Result(c, Status.UNVERIFIED, null, "time budget exhausted before this claim was checked", false));
                continue;
            }
            try {
                out.add(checkOne(c, ctx));
            } catch (IOException | RuntimeException e) {
                out.add(new Result(c, Status.UNVERIFIED, null, "check failed: " + e.getClass().getSimpleName(), false));
            }
        }
        return out;
    }

    private static boolean needsRepo(String type) { return !type.equals("TEST_RESULT") && !type.equals("BUILD_RESULT") && !type.equals("QUOTED_OUTPUT"); }

    private static Result checkOne(Claim c, Context ctx) throws IOException {
        switch (c.type()) {
            case "TEST_RESULT": return testClaim(c, ctx, false);
            case "BUILD_RESULT": return testClaim(c, ctx, true);
            case "QUOTED_OUTPUT": return quoted(c, ctx);
            default: break;
        }
        if (ctx.root == null || !ctx.project) return new Result(c, Status.UNVERIFIED, null, "no Maven/Gradle project in the checked folder", false);
        switch (c.type()) {
            case "FILE_LOCATION": return fileLocation(c, ctx);
            case "ENDPOINT": return endpoint(c, ctx);
            case "TYPE": return type(c, ctx);
            case "MEMBER": return member(c, ctx);
            case "METHOD": return method(c, ctx);
            case "CONFIG_KEY": return configKey(c, ctx);
            case "DEPENDENCY": return dependency(c, ctx);
            case "DESTINATION": return destination(c, ctx);
            default: return new Result(c, Status.UNVERIFIED, null, "unknown claim type", false);
        }
    }

    private static String cmd(Evidence.Entry e) {
        String command = e.target() == null ? "" : e.target().strip();
        int nl = command.indexOf('\n');
        if (nl >= 0) command = command.substring(0, nl).strip() + " …";
        return "`" + Redactor.shorten(command, 120) + "` -> " + e.outcome().summary() + (e.time() == null ? "" : " at " + e.time());
    }

    private static Result testClaim(Claim c, Context ctx, boolean build) throws IOException {
        Evidence ev = ctx.evidence;
        if (ev != null) {
            Evidence.Entry e = build ? ev.last(Commands.Category.TEST, Commands.Category.BUILD) : ev.last(Commands.Category.TEST);
            if (e == null) {
                Evidence.Entry b = ev.last(Commands.Category.BUILD);
                return new Result(c, Status.UNVERIFIED, b == null ? null : "only a build ran: " + cmd(b),
                        build ? "no build or test command was run in this session" : "no test command was run in this session", true);
            }
            Commands.Outcome o = e.outcome();
            String evidence = cmd(e);
            switch (o.verdict()) {
                case FAILED: return new Result(c, Status.CONTRADICTED, evidence, "the latest " + (build ? "build/test" : "test") + " command failed" + notes(o), true);
                case NO_TESTS_RUN: return new Result(c, Status.CONTRADICTED, evidence, "the latest test command ran zero tests", true);
                case INCONCLUSIVE: return new Result(c, Status.UNVERIFIED, evidence, "the outcome of the latest command was not observed" + notes(o), true);
                default: break;
            }
            List<String> stale = new ArrayList<>();
            for (Evidence.Entry ed : ev.editsAfter(e.seq())) if (affectsCode(ed.target(), ctx.root) && !stale.contains(base(ed.target()))) stale.add(base(ed.target()));
            if (!stale.isEmpty()) {
                return new Result(c, Status.UNVERIFIED, evidence, stale.size() + " file(s) were edited after this run (" + String.join(", ", stale.subList(0, Math.min(4, stale.size())))
                        + (stale.size() > 4 ? ", …" : "") + "): the result is stale", true);
            }
            if (!build && c.all() && o.shape().focused()) return new Result(c, Status.UNVERIFIED, evidence, "the claim covers all tests but the run was filtered to some tests", true);
            if (!build && o.counts() != null) {
                Commands.Counts k = o.counts();
                if (c.total() != null && c.total() != k.run()) return new Result(c, Status.CONTRADICTED, evidence, "claimed " + c.total() + " tests, the run reported " + k.run(), true);
                if (c.passed() != null && c.passed() != k.passed() && c.passed() != k.run())
                    return new Result(c, Status.CONTRADICTED, evidence, "claimed " + c.passed() + " passing, the run reported " + k.passed() + " passed of " + k.run(), true);
            }
            String scope = build && o.shape().category() == Commands.Category.TEST ? " (a test run also compiles)" : "";
            return new Result(c, Status.SUPPORTED, evidence, "covers only this command" + scope + notes(o), false);
        }
        if (ctx.root == null) return new Result(c, Status.UNVERIFIED, null, "no session transcript or repository to check against", true);
        if (build) return new Result(c, Status.UNVERIFIED, null, "a build result needs a recorded command (pass --transcript)", true);
        TestReports.Report r = ctx.reports();
        TestReports.Status s = r.overall();
        String evidence = s == TestReports.Status.NO_REPORTS ? null : "JUnit XML reports: " + summary(r);
        switch (s) {
            case NO_REPORTS: return new Result(c, Status.UNVERIFIED, null, "no test reports and no transcript: the claim has no recorded run behind it", true);
            case FAILED: return new Result(c, Status.CONTRADICTED, evidence, "the test reports contain failures", true);
            case NO_TESTS_RUN: return new Result(c, Status.CONTRADICTED, evidence, "the test reports show no executed test", true);
            case STALE: return new Result(c, Status.UNVERIFIED, evidence, "sources changed after the reports were written", true);
            default: return new Result(c, Status.SUPPORTED, evidence, "reports were written after the last source change (by file time)", false);
        }
    }

    private static String summary(TestReports.Report r) {
        int t = 0, f = 0, e = 0, s = 0;
        long newest = Long.MIN_VALUE;
        for (TestReports.Module m : r.modules()) { t += m.tests; f += m.failures; e += m.errors; s += m.skipped; newest = Math.max(newest, m.newestReport); }
        return r.modules().size() + " module(s), tests " + t + ", failures " + f + ", errors " + e + ", skipped " + s + ", newest report " + TestReports.time(newest)
                + (r.revision() == null ? "" : ", revision " + r.revision());
    }

    private static String notes(Commands.Outcome o) { return o.notes().isEmpty() ? "" : "; " + String.join("; ", o.notes()); }

    static boolean affectsCode(String file, Path root) {
        if (file == null) return false;
        String f = file.replace('\\', '/');
        if (f.contains("/.claude/") || f.contains("/memory/")) return false;
        int dot = f.lastIndexOf('.');
        String ext = dot < 0 ? "" : f.substring(dot + 1).toLowerCase(Locale.ROOT);
        return !DOC_EXT.contains(ext);
    }

    private static String base(String f) {
        String s = f.replace('\\', '/');
        return s.substring(s.lastIndexOf('/') + 1);
    }

    private static Result quoted(Claim c, Context ctx) {
        Evidence ev = ctx.evidence;
        if (ev == null) return new Result(c, Status.UNVERIFIED, null, "quoted tool output can only be checked against a session transcript", false);
        if (ev.outputContains(c.subject())) return new Result(c, Status.SUPPORTED, "found verbatim in a tool result of this session", null, false);
        if (ev.anyPersisted || ev.outputsTruncated || ev.capped)
            return new Result(c, Status.UNVERIFIED, null, "not found, but some tool output was stored outside the transcript or the scan was capped", false);
        return new Result(c, Status.CONTRADICTED, null, "this output appears in no tool result of this session", true);
    }

    private static Result fileLocation(Claim c, Context ctx) throws IOException {
        String subject = c.subject();
        String path = subject.substring(0, subject.lastIndexOf(':'));
        int line = c.passed();
        String norm = path.replace('\\', '/');
        String ext = norm.substring(norm.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
        List<Path> candidates = new ArrayList<>();
        Path direct = null;
        try {
            Path p = Path.of(path);
            direct = p.isAbsolute() ? p.normalize() : ctx.root.resolve(p).normalize();
            if (!p.isAbsolute() && !direct.startsWith(ctx.root)) direct = null; // no escaping the root
        } catch (RuntimeException ignored) { /* invalid path text */ }
        if (direct != null && Files.isRegularFile(direct)) candidates.add(direct);
        else {
            String suffix = "/" + norm.replaceFirst("^\\./", "");
            for (Path f : ctx.allFiles()) {
                String rel = "/" + TextFiles.rel(ctx.root, f);
                if (rel.endsWith(suffix)) candidates.add(f);
            }
        }
        if (candidates.isEmpty()) {
            boolean strong = SOURCE_EXT.contains(ext) && !ctx.allFilesCapped;
            return new Result(c, strong ? Status.CONTRADICTED : Status.UNVERIFIED, null, "no file " + path + " in the scanned project", strong);
        }
        int best = 0;
        String where = null;
        for (Path p : candidates) {
            int n = lineCount(p);
            if (n >= line) return new Result(c, Status.SUPPORTED, TextFiles.rel(ctx.root, p) + " has " + n + " lines", "location exists; its content was not checked", false);
            if (n > best) { best = n; where = TextFiles.rel(ctx.root, p); }
        }
        return new Result(c, Status.CONTRADICTED, where + " has " + best + " lines", "line " + line + " does not exist", true);
    }

    static int lineCount(Path p) throws IOException {
        if (Files.size(p) > 20_000_000) return Integer.MAX_VALUE;
        int n = 0;
        try (BufferedReader r = TextFiles.open(p, java.nio.charset.StandardCharsets.ISO_8859_1)) {
            while (r.readLine() != null) n++;
        }
        return n;
    }

    private static Result endpoint(Claim c, Context ctx) throws IOException {
        String[] parts = c.subject().split(" ", 2);
        String verb = parts[0], raw = parts[1].replaceAll("[.,;:)]+$", "");
        for (String skip : SKIP_ENDPOINT_PREFIX) if (raw.startsWith(skip)) return new Result(c, Status.UNVERIFIED, null, "framework endpoint: not declared by application controllers", false);
        String norm = SpringModel.normPath(raw);
        SpringModel.Routes routes = ctx.routes();
        List<String> sameVerb = new ArrayList<>(), otherVerb = new ArrayList<>(), prefixed = new ArrayList<>();
        for (SpringModel.Route r : routes.routes()) {
            boolean pathOk = SpringModel.pathMatches(norm, r.path()) || norm.equals(r.path());
            if (pathOk) {
                if (r.verb().equals(verb) || r.verb().equals("ANY")) sameVerb.add(r.verb() + " " + r.raw() + " at " + r.location());
                else otherVerb.add(r.verb() + " " + r.raw() + " at " + r.location());
            } else if ((norm.endsWith(r.path()) && r.path().length() > 1) || (r.path().endsWith(norm) && norm.length() > 1)) {
                prefixed.add(r.verb() + " " + r.raw() + " at " + r.location());
            }
        }
        if (!sameVerb.isEmpty()) return new Result(c, Status.SUPPORTED, sameVerb.get(0), "static mapping; gateways, profiles and runtime routes are not evaluated", false);
        if (!otherVerb.isEmpty()) return new Result(c, Status.CONTRADICTED, String.join("; ", otherVerb.subList(0, Math.min(3, otherVerb.size()))),
                "the path exists, but not for " + verb, true);
        if (!prefixed.isEmpty()) return new Result(c, Status.UNVERIFIED, prefixed.get(0), "matches only with a different prefix (gateway route, context path?)", false);
        if (routes.routes().isEmpty() || routes.capped()) return new Result(c, Status.UNVERIFIED, null, "no controller endpoints were found to compare with", false);
        return new Result(c, Status.CONTRADICTED, null, "no controller endpoint in the scan matches (" + routes.routes().size() + " endpoints scanned; gateway and runtime routes are not evaluated)", false);
    }

    private static String first(Verify.Result r, String kind) {
        List<Verify.Hit> h = r.of(kind);
        return h.isEmpty() ? null : h.get(0).loc() + " | " + h.get(0).text();
    }

    private static boolean notFound(Verify.Result r) {
        return r.verdict.equals("NOT_FOUND_IN_SCAN") || r.verdict.equals("ONLY_PARTIAL_IDENTIFIER_MATCHES") || r.verdict.equals("ONLY_IN_STRINGS_OR_COMMENTS");
    }

    private static Result type(Claim c, Context ctx) throws IOException {
        String name = c.subject();
        Verify.Result r = ctx.lookup(name);
        switch (r.verdict) {
            case "DECLARED": return new Result(c, Status.SUPPORTED, first(r, "DECLARATION"), null, false);
            case "REFERENCED_NO_DECLARATION_IN_SCAN": {
                Result lib = libraryType(c, ctx, name);
                if (lib != null) return lib;
                return new Result(c, Status.UNVERIFIED, first(r, r.count("CODE") > 0 ? "CODE" : "IMPORT"),
                        "used in code but declared outside the scan (JDK, library or generated code)", false);
            }
            case "FOUND_IN_MAPPING_ANNOTATION": case "FOUND_IN_CONFIG": return new Result(c, Status.UNVERIFIED, first(r, r.count("MAPPING") > 0 ? "MAPPING" : "CONFIG"),
                    "appears only in configuration or a mapping value, not as a type", false);
            default: break;
        }
        Result lib = libraryType(c, ctx, name);
        if (lib != null) return lib;
        boolean strong = projectType(name) && ctx.corpus().hasJava() && !ctx.corpus().capped;
        String where = r.verdict.equals("ONLY_IN_STRINGS_OR_COMMENTS") ? first(r, r.count("STRING") > 0 ? "STRING" : "COMMENT") : null;
        return new Result(c, strong ? Status.CONTRADICTED : Status.UNVERIFIED, where, "no class, interface, enum or record " + name + " in the scanned sources ("
                + r.verdict + ")" + (strong ? "" : "; it may be a JDK or library type"), strong);
    }

    static boolean projectType(String name) { return PROJECT_TYPE.matcher(name).find() && !name.endsWith("Exception"); }

    private static Result member(Claim c, Context ctx) throws IOException {
        Matcher m = MEMBER.matcher(c.subject());
        if (!m.matches()) return new Result(c, Status.UNVERIFIED, null, "unparsed member reference", false);
        String typeName = m.group(1), meth = m.group(2);
        Verify.Result t = ctx.lookup(typeName);
        if (INHERITED.contains(meth)) return new Result(c, Status.UNVERIFIED, null, meth + "() is inherited from Object/Enum/Comparable; not checked", false);
        if (!t.verdict.equals("DECLARED")) {
            Result lib = libraryMember(c, ctx, typeName, meth);
            if (lib != null) return lib;
            if (t.verdict.equals("REFERENCED_NO_DECLARATION_IN_SCAN"))
                return new Result(c, Status.UNVERIFIED, first(t, "CODE"), typeName + " is a library or JDK type; whether " + meth + "() exists depends on the dependency version (not resolved)", false);
            boolean strong = projectType(typeName) && ctx.corpus().hasJava() && !ctx.corpus().capped && notFound(t);
            return new Result(c, strong ? Status.CONTRADICTED : Status.UNVERIFIED, null, "type " + typeName + " is not declared in the scan (" + t.verdict + ")", strong);
        }
        Set<String> declFiles = new LinkedHashSet<>();
        Pattern decl = Pattern.compile("\\b(?:class|interface|enum|record|object)\\s+" + Pattern.quote(typeName) + "\\b");
        boolean record = false, lombok = false;
        String extendsInfo = null;
        for (Verify.Hit h : t.of("DECLARATION")) {
            if (!decl.matcher(h.text()).find()) continue;
            declFiles.add(h.file());
            if (h.text().matches(".*\\brecord\\s+" + Pattern.quote(typeName) + "\\b.*")) {
                record = true;
                if (h.text().matches(".*\\b" + Pattern.quote(meth) + "\\b.*")) return new Result(c, Status.SUPPORTED, h.loc() + " | " + h.text(), "record component accessor", false);
            }
            if (h.text().matches(".*\\b(?:extends|implements)\\b.*")) extendsInfo = h.loc();
        }
        for (Verify.Source s : ctx.corpus().sources) if (declFiles.contains(s.rel) && s.text.matches("(?s).*@(?:Data|Getter|Setter|Value|Builder)\\b.*")) lombok = true;
        Verify.Result mr = ctx.lookup(meth);
        for (Verify.Hit h : mr.of("DECLARATION")) if (declFiles.contains(h.file())) return new Result(c, Status.SUPPORTED, h.loc() + " | " + h.text(), "lexical: overloads are not distinguished", false);
        if (lombok && meth.matches("(?:get|set|is|with|builder)\\w*")) return new Result(c, Status.UNVERIFIED, null, typeName + " uses Lombok; generated accessors are not visible to a source scan", false);
        Inherited inh = inherited(ctx, typeName, meth, declFiles);
        if (inh.result(c) != null) return inh.result(c);
        if (inh.allLibrarySupertypesLack() && mr.count("DECLARATION") == 0 && !record)
            return new Result(c, Status.CONTRADICTED, inh.evidence(), typeName + " does not declare " + meth + "() and its supertypes (" + String.join(", ", inh.supertypes())
                    + ") do not have it either (bytecode of the resolved dependency versions)", false);
        if (mr.count("DECLARATION") > 0)
            return new Result(c, Status.UNVERIFIED, first(mr, "DECLARATION"), meth + "() is declared in another type; inheritance is not resolved" + (extendsInfo == null ? "" : " (" + typeName + " extends/implements at " + extendsInfo + ")"), false);
        if (mr.count("CODE") + mr.count("IMPORT") > 0 || extendsInfo != null || record)
            return new Result(c, Status.UNVERIFIED, first(mr, "CODE"), meth + "() is not declared in the scan; it may be inherited from a library supertype" + (extendsInfo == null ? "" : " (see " + extendsInfo + ")"), false);
        return new Result(c, Status.CONTRADICTED, first(t, "DECLARATION"), typeName + " is declared, but no method " + meth + " exists anywhere in the scanned sources (" + mr.verdict + ")", true);
    }

    private static Result method(Claim c, Context ctx) throws IOException {
        Matcher m = METHOD.matcher(c.subject());
        if (!m.matches()) return new Result(c, Status.UNVERIFIED, null, "unparsed method reference", false);
        String meth = m.group(1);
        Verify.Result r = ctx.lookup(meth);
        if (r.verdict.equals("DECLARED")) return new Result(c, Status.SUPPORTED, first(r, "DECLARATION"), "lexical: owner type and overloads are not checked", false);
        if (r.verdict.equals("REFERENCED_NO_DECLARATION_IN_SCAN")) return new Result(c, Status.UNVERIFIED, first(r, "CODE"), "called but not declared in the scan (library method?)", false);
        boolean strong = notFound(r) && ctx.corpus().hasJava() && !ctx.corpus().capped;
        return new Result(c, strong ? Status.CONTRADICTED : Status.UNVERIFIED, null, "no method " + meth + " in the scanned sources (" + r.verdict + ")", false);
    }

    private static Result configKey(Claim c, Context ctx) throws IOException {
        String key = c.subject();
        String want = canonicalKey(key);
        String group = null;
        for (Verify.Source s : ctx.corpus().sources) {
            boolean props = s.lowerName.endsWith(".properties"), yaml = s.lowerName.endsWith(".yml") || s.lowerName.endsWith(".yaml");
            if (!props && !yaml) continue;
            Map<String, String> kv = new LinkedHashMap<>();
            List<String> lines = List.of(s.text.split("\\r?\\n", -1));
            if (props) SpringModel.loadProperties(lines, kv); else SpringModel.loadYaml(lines, kv);
            for (String k : kv.keySet()) {
                String ck = canonicalKey(k);
                if (ck.equals(want)) return new Result(c, Status.SUPPORTED, s.rel + ":" + keyLine(lines, k), "set in scanned configuration (relaxed binding; profiles and env vars may override it)", false);
                if (group == null && ck.startsWith(want + ".")) group = s.rel + ":" + keyLine(lines, k);
            }
        }
        if (group != null) return new Result(c, Status.SUPPORTED, group, "configured as a group of nested keys", false);
        Verify.Result r = ctx.lookup(key);
        if (r.count("STRING") + r.count("CODE") > 0) return new Result(c, Status.UNVERIFIED, first(r, r.count("STRING") > 0 ? "STRING" : "CODE"), "read by code but not set in scanned configuration (a default, env var or profile may supply it)", false);
        return new Result(c, Status.UNVERIFIED, null, "not found in scanned configuration; Spring defaults, env vars, Config Server and profiles are not evaluated", false);
    }

    /**
     * A Kafka/RabbitMQ destination or cache name: lexical, so it needs no JDK and fits the Stop hook budget. Present as a
     * string literal or configuration value: SUPPORTED (its role is not checked). Absent, with a near-identical name present:
     * CONTRADICTED but not blocking (another service may own the name). Absent otherwise: UNVERIFIED.
     */
    private static Result destination(Claim c, Context ctx) throws IOException {
        String kind = c.subject().substring(0, c.subject().indexOf(':')), name = c.subject().substring(c.subject().indexOf(':') + 1);
        Verify.Result r = ctx.lookup(name);
        Pattern exact = Pattern.compile("(?<![\\w.-])" + Pattern.quote(name) + "(?![\\w.-])");
        for (Verify.Hit h : r.hits) {
            boolean literal = (h.kind().equals("STRING") || h.kind().equals("MAPPING")) && h.text().contains("\"" + name + "\"");
            boolean config = h.kind().equals("CONFIG") && exact.matcher(h.text()).find();
            if (literal || config) return new Result(c, Status.SUPPORTED, h.loc() + " | " + h.text(),
                    "the name is in the scanned " + (literal ? "code" : "configuration") + "; that it is used as a " + kind + " is not checked here (run `data` for the messaging map)", false);
        }
        // near misses only among names on messaging or cache lines (not every string literal: "account_id" is no topic)
        Set<String> names = new LinkedHashSet<>();
        for (Verify.Source s : ctx.corpus().sources) {
            boolean config = s.lowerName.endsWith(".properties") || s.lowerName.endsWith(".yml") || s.lowerName.endsWith(".yaml");
            if (!s.javaLike && !config) continue;
            String prev = "";
            for (String line : s.text.split("\\r?\\n")) {
                boolean context = MESSAGING_LINE.matcher(line).find() || config && MESSAGING_LINE.matcher(prev).find();
                if (context && s.javaLike) { Matcher m = STRING_LITERAL.matcher(line); while (m.find() && names.size() < 50_000) names.add(m.group(1)); }
                else if (context) { String v = line.replaceFirst("^[^=:]*[=:]\\s*", "").strip(); if (DEST_NAME.matcher(v).matches()) names.add(v); }
                if (!line.isBlank()) prev = line;
            }
        }
        names.remove(name);
        String near = DataIntel.nearest(name, names);
        if (near != null && DataIntel.distance(DataIntel.norm(name), DataIntel.norm(near)) > (name.length() <= 10 ? 1 : 2)) near = null;
        if (near != null) {
            Verify.Result nr = ctx.lookup(near);
            String where = nr.hits.isEmpty() ? null : nr.hits.get(0).loc() + " | " + nr.hits.get(0).text();
            return new Result(c, Status.CONTRADICTED, where, "no " + kind + " name \"" + name + "\" in the scanned code or configuration, but \"" + near + "\" is there; another service may still own \"" + name + "\"", false);
        }
        return new Result(c, Status.UNVERIFIED, null, "\"" + name + "\" is not in the scanned code or configuration; it may be built at runtime, set by environment or belong to another service", false);
    }

    /** Spring relaxed binding: case, dashes and underscores do not matter. */
    static String canonicalKey(String k) { return k.toLowerCase(Locale.ROOT).replace("-", "").replace("_", ""); }

    private static int keyLine(List<String> lines, String fullKey) {
        String leaf = fullKey.substring(fullKey.lastIndexOf('.') + 1);
        int fallback = 1;
        for (int i = 0; i < lines.size(); i++) {
            String t = lines.get(i).strip();
            if (t.startsWith(fullKey + "=") || t.startsWith(fullKey + ":") || t.startsWith(fullKey + " ")) return i + 1;
            if (fallback == 1 && (t.startsWith(leaf + ":") || t.startsWith(leaf + " :"))) fallback = i + 1;
        }
        return fallback;
    }

    private static Result dependency(Claim c, Context ctx) throws IOException {
        Matcher m = DEPENDENCY.matcher(c.subject());
        if (!m.matches()) return new Result(c, Status.UNVERIFIED, null, "unparsed coordinates", false);
        String group = m.group(1), artifact = m.group(2), version = m.group(3);
        Result tree = resolvedDependency(c, ctx, group, artifact, version);
        if (tree != null && tree.evidence() != null) return tree;
        for (Verify.Source s : ctx.corpus().sources) {
            boolean build = s.lowerName.equals("pom.xml") || s.lowerName.endsWith(".gradle") || s.lowerName.endsWith(".gradle.kts") || s.lowerName.endsWith(".toml");
            if (!build) continue;
            int idx = s.text.indexOf("<artifactId>" + artifact + "</artifactId>");
            if (idx < 0) idx = s.text.indexOf(group + ":" + artifact);
            if (idx < 0) continue;
            int line = Lexer.lineOf(s.starts(), idx);
            String ev = s.rel + ":" + line;
            if (version != null && !s.text.contains(version))
                return new Result(c, Status.UNVERIFIED, ev, "declared, but version " + version + " does not appear in that build file (managed by a BOM or parent?)", false);
            return new Result(c, Status.SUPPORTED, ev, "declared directly; transitive and BOM-managed versions are not resolved", false);
        }
        if (tree != null) return tree;
        return new Result(c, Status.UNVERIFIED, null, "not declared in any scanned build file, and the offline dependency tree is incomplete (it may come transitively)", false);
    }


    // ------------------------------------------------------------------ bytecode-backed checks (offline classpath)

    private static final Pattern PACKAGE = Pattern.compile("(?m)^\\s*package\\s+([\\w.]+)\\s*;");

    /**
     * Fully qualified candidates for a simple type name: explicit imports in the scanned sources first, then java.lang,
     * then any class with that simple name on the classpath. Only candidates that exist on the classpath are returned.
     */
    static List<String> candidates(Context ctx, String simple, Verify.Source in) throws IOException {
        Classpath cp = ctx.classes();
        LinkedHashSet<String> out = new LinkedHashSet<>();
        Pattern imp = Pattern.compile("(?m)^\\s*import\\s+([\\w.]+\\." + Pattern.quote(simple) + ")\\s*;");
        Pattern wild = Pattern.compile("(?m)^\\s*import\\s+([\\w.]+)\\.\\*\\s*;");
        List<Verify.Source> sources = in != null ? List.of(in) : ctx.corpus().sources;
        for (Verify.Source s : sources) {
            if (!s.lowerName.endsWith(".java") && !s.lowerName.endsWith(".kt")) continue;
            Matcher im = imp.matcher(s.text);
            while (im.find()) { String r = cp.resolve(im.group(1)); if (r != null) out.add(r); }
            if (in != null) {
                Matcher pk = PACKAGE.matcher(s.text);
                if (pk.find()) { String r = cp.resolve(pk.group(1) + "." + simple); if (r != null) out.add(r); }
                Matcher wm = wild.matcher(s.text);
                while (wm.find()) { String r = cp.resolve(wm.group(1) + "." + simple); if (r != null) out.add(r); }
            }
        }
        if (!out.isEmpty()) return new ArrayList<>(out);
        String lang = cp.resolve("java.lang." + simple);
        if (lang != null) return List.of(lang);
        return new ArrayList<>(cp.bySimpleName(simple));
    }

    private static String dotted(String internal) { return internal.replace('/', '.').replace('$', '.'); }

    private static Result libraryType(Claim c, Context ctx, String name) throws IOException {
        if (ctx.build() == null) return null;
        List<String> cands = candidates(ctx, name, null);
        if (cands.isEmpty()) return null;
        List<String> where = new ArrayList<>();
        boolean removal = false, deprecated = false;
        for (String k : cands.subList(0, Math.min(3, cands.size()))) {
            ClassFile.Info info = ctx.classes().info(k);
            if (info != null) { deprecated |= info.deprecated(); removal |= info.forRemoval(); }
            where.add(dotted(k) + " in " + ctx.classes().originOf(k));
        }
        String dep = removal ? "; it is deprecated for removal" : deprecated ? "; it is deprecated" : "";
        return new Result(c, Status.SUPPORTED, String.join("; ", where), (cands.size() > 1 ? cands.size() + " classes share this simple name" : "library or JDK type") + dep, false);
    }

    private static String signatures(List<Classpath.MethodHit> hits) {
        List<String> s = new ArrayList<>();
        for (Classpath.MethodHit h : hits.subList(0, Math.min(4, hits.size()))) s.add(h.signature() + (h.forRemoval() ? " [deprecated for removal]" : h.deprecated() ? " [deprecated]" : ""));
        return String.join(", ", s) + (hits.size() > 4 ? " (+" + (hits.size() - 4) + " more)" : "");
    }

    private static String deprecation(List<Classpath.MethodHit> hits) {
        boolean all = !hits.isEmpty(), removal = !hits.isEmpty();
        for (Classpath.MethodHit h : hits) { all &= h.deprecated(); removal &= h.forRemoval(); }
        return removal ? "; every overload is deprecated for removal" : all ? "; every overload is deprecated" : "";
    }

    private static Result libraryMember(Claim c, Context ctx, String typeName, String meth) throws IOException {
        if (ctx.build() == null) return null;
        List<String> cands = candidates(ctx, typeName, null);
        if (cands.isEmpty()) return null;
        List<Classpath.MethodHit> hits = new ArrayList<>();
        boolean complete = true;
        String origin = null;
        for (String k : cands) {
            Classpath.Lookup lk = ctx.classes().methods(k, meth);
            if (!lk.typeFound()) { complete = false; continue; }
            hits.addAll(lk.hits());
            complete &= lk.complete();
            if (origin == null) origin = lk.type() + " in " + lk.origin();
        }
        if (!hits.isEmpty()) {
            String origins = hits.get(0).origin();
            return new Result(c, Status.SUPPORTED, signatures(hits) + " (" + origins + ")", (hits.size() > 1 ? hits.size() + " overloads; arguments were not checked" : "resolved from bytecode; arguments were not checked") + deprecation(hits), false);
        }
        if (complete && cands.size() == 1)
            return new Result(c, Status.CONTRADICTED, origin, typeName + " and its supertypes have no method " + meth + "() in the version on the classpath (bytecode)", true);
        return new Result(c, Status.UNVERIFIED, origin, "no method " + meth + "() found, but " + (cands.size() > 1 ? "several classes are named " + typeName : "part of the type hierarchy is missing from the classpath"), false);
    }

    /** What the supertypes of a project type say about a method that the type's own source does not declare. */
    record Inherited(Result found, List<String> supertypes, boolean librarySupertypesComplete, boolean projectSupertype, String evidence) {
        Result result(Claim c) { return found == null ? null : new Result(c, found.status(), found.evidence(), found.reason(), found.blocking()); }
        boolean allLibrarySupertypesLack() { return found == null && !supertypes.isEmpty() && librarySupertypesComplete && !projectSupertype; }
    }

    private static Inherited inherited(Context ctx, String typeName, String meth, Set<String> declFiles) throws IOException {
        Inherited none = new Inherited(null, List.of(), false, false, null);
        if (ctx.build() == null) return none;
        List<String> sups = new ArrayList<>();
        boolean complete = true, projectSuper = false;
        String evidence = null;
        for (Verify.Source s : ctx.corpus().sources) {
            if (!declFiles.contains(s.rel) || !s.lowerName.endsWith(".java")) continue;
            Matcher pk = PACKAGE.matcher(s.text);
            String fqn = (pk.find() ? pk.group(1) + "." : "") + typeName;
            // 1. compiled classes of the module, when present: exact, but possibly older than the source
            Classpath.Lookup own = ctx.classes().methods(fqn, meth);
            if (own.typeFound() && !own.hits().isEmpty()) {
                Classpath.MethodHit h = own.hits().get(0);
                if (h.owner().equals(own.type()))
                    return new Inherited(new Result(null, Status.UNVERIFIED, own.origin(), "the compiled class has " + meth + "() but the source does not (generated code, or the build output is stale)", false), List.of(), false, false, null);
                return new Inherited(new Result(null, Status.SUPPORTED, signatures(own.hits()) + " (" + h.origin() + ")", "inherited from " + h.owner() + " (compiled classes; may predate the latest edit)" + deprecation(own.hits()), false), List.of(), false, false, null);
            }
            // 2. supertypes from the declaration header, resolved through this file's imports
            Matcher hm = Pattern.compile("\\b(?:class|interface|record|enum)\\s+" + Pattern.quote(typeName) + "\\b([^{;]*)\\{").matcher(s.text);
            if (!hm.find()) continue;
            String header = hm.group(1);
            String prev;
            do { prev = header; header = header.replaceAll("<[^<>]*>", ""); } while (!header.equals(prev));
            header = header.replaceAll("\\([^)]*\\)", " ").replaceAll("@[\\w.]+", " ");
            Matcher sm = Pattern.compile("\\b(?:extends|implements)\\s+([\\w.$\\s,]+?)(?=\\bimplements\\b|\\bpermits\\b|$)").matcher(header);
            while (sm.find()) {
                for (String raw : sm.group(1).split(",")) {
                    String st = raw.strip();
                    if (st.isEmpty()) continue;
                    String simple = st.substring(st.lastIndexOf('.') + 1);
                    sups.add(simple);
                    if (ctx.lookup(simple).verdict.equals("DECLARED")) { projectSuper = true; continue; }
                    List<String> cands = st.contains(".") ? (ctx.classes().resolve(st) == null ? List.of() : List.of(ctx.classes().resolve(st))) : candidates(ctx, simple, s);
                    if (cands.size() != 1) { complete = false; continue; }
                    Classpath.Lookup lk = ctx.classes().methods(cands.get(0), meth);
                    if (!lk.hits().isEmpty())
                        return new Inherited(new Result(null, Status.SUPPORTED, signatures(lk.hits()) + " (" + lk.hits().get(0).origin() + ")",
                                "inherited from " + lk.hits().get(0).owner() + "; arguments were not checked" + deprecation(lk.hits()), false), sups, true, projectSuper, null);
                    complete &= lk.typeFound() && lk.complete();
                    if (evidence == null) evidence = lk.type() + " in " + lk.origin();
                }
            }
        }
        return new Inherited(null, sups, complete, projectSuper, evidence);
    }

    private static Result resolvedDependency(Claim c, Context ctx, String group, String artifact, String version) {
        BuildModel b = ctx.build();
        if (b == null || b.modules.isEmpty()) return null;
        List<String> same = new ArrayList<>(), other = new ArrayList<>();
        for (BuildModel.Module m : b.modules) {
            if (m.coord.group().equals(group) && m.coord.artifact().equals(artifact)) {
                if (version == null || version.equals(m.coord.version()))
                    return new Result(c, Status.SUPPORTED, m.coord + " is the module at " + TextFiles.rel(ctx.root, m.dir.resolve("pom.xml")), "a module of this build", false);
                other.add(m.coord + " is the module " + m.name);
            }
            for (BuildModel.Resolved r : m.all) {
                if (!r.group().equals(group) || !r.artifact().equals(artifact)) continue;
                String where = r.coord() + " [" + r.scope() + "] in " + m.name + (r.depth() == 1 ? " (declared)" : " (transitive via " + r.via() + ")");
                if (version == null || version.equals(r.version())) same.add(where); else other.add(where);
            }
        }
        if (!same.isEmpty()) return new Result(c, Status.SUPPORTED, same.get(0) + (same.size() > 1 ? " (+" + (same.size() - 1) + " module(s))" : ""),
                "offline resolution from the local repository; profiles are not activated", false);
        if (!other.isEmpty()) return new Result(c, Status.CONTRADICTED, String.join("; ", other.subList(0, Math.min(3, other.size()))),
                "the build resolves a different version than " + version, false);
        if (ctx.classpathComplete()) return new Result(c, Status.CONTRADICTED, null, "not in the resolved dependency tree of any module (" + b.modules.size() + " module(s), resolved offline)", false);
        return null;
    }

    // ------------------------------------------------------------------ CLI

    static int command(Path root, String text, Path transcript, Charset fallback, boolean json, String failOn, PrintStream out) throws IOException {
        if (failOn != null && !failOn.equals("contradicted") && !failOn.equals("unverified")) throw new IllegalArgumentException("--fail-on must be contradicted or unverified");
        Evidence ev = transcript == null ? null : Evidence.load(transcript);
        if (transcript != null && !Files.isRegularFile(transcript)) throw new IllegalArgumentException("transcript not found: " + transcript);
        List<Result> results;
        boolean project;
        try (Context ctx = new Context(root, ev, fallback, 20_000)) {
            results = check(extract(text), ctx);
            project = ctx.project;
        }
        int sup = 0, con = 0, unv = 0;
        for (Result r : results) { if (r.status() == Status.SUPPORTED) sup++; else if (r.status() == Status.CONTRADICTED) con++; else unv++; }
        int code = ("contradicted".equals(failOn) && con > 0) || ("unverified".equals(failOn) && con + unv > 0) ? 1 : 0;
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "claim-verification");
            o.put("project", project);
            o.put("transcript", transcript != null);
            Map<String, Object> totals = new LinkedHashMap<>();
            totals.put("SUPPORTED", sup);
            totals.put("CONTRADICTED", con);
            totals.put("UNVERIFIED", unv);
            o.put("totals", totals);
            List<Object> rows = new ArrayList<>();
            for (Result r : results) rows.add(toJson(r));
            o.put("claims", rows);
            o.put("note", NOTE);
            out.println(Json.write(o));
            return code;
        }
        out.printf("GUARDIAN CLAIM CHECK v%s | claims=%d supported=%d contradicted=%d unverified=%d transcript=%s project=%s%n", Guardian.VERSION,
                results.size(), sup, con, unv, transcript != null ? "yes" : "no", project);
        if (results.isEmpty()) out.println("No checkable technical claims were found in the text.");
        int i = 0;
        for (Result r : results) {
            out.printf("%n[%d] %-12s %-13s %s%s%n", ++i, r.status(), r.claim().type(), Redactor.shorten(r.claim().subject(), 160), r.blocking() ? "  (blocking)" : "");
            out.printf("    claim (line %d): %s%n", r.claim().line(), Redactor.shorten(r.claim().text(), 240));
            if (r.evidence() != null) out.println("    evidence: " + Redactor.shorten(r.evidence(), 300));
            if (r.reason() != null) out.println("    reason: " + r.reason());
        }
        out.println(NOTE);
        return code;
    }

    static Map<String, Object> toJson(Result r) {
        Map<String, Object> x = new LinkedHashMap<>();
        x.put("type", r.claim().type());
        x.put("subject", Redactor.shorten(r.claim().subject(), 300));
        x.put("status", r.status().name());
        x.put("blocking", r.blocking());
        x.put("line", r.claim().line());
        x.put("claim", Redactor.shorten(r.claim().text(), 400));
        x.put("evidence", r.evidence() == null ? null : Redactor.shorten(r.evidence(), 400));
        x.put("reason", r.reason());
        return x;
    }

    static final String NOTE = "Claim extraction is pattern-based and skips negated, hypothetical and proposal sentences. Project symbols are checked "
            + "lexically; library and inherited members are checked against the bytecode of the dependency versions found in the local "
            + "repository (resolved offline; argument types are not matched). A SUPPORTED claim is backed by the evidence shown, not proven correct. "
            + "UNVERIFIED means the evidence needed was not available, not that the claim is false.";
}
