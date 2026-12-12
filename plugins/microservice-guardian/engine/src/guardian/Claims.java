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
                boolean negated = NEGATION.matcher(sentence).find();
                boolean hypo = HYPOTHETICAL.matcher(sentence).find();
                boolean proposal = PROPOSAL.matcher(sentence).find();
                boolean failWord = FAIL_WORD.matcher(sentence).find();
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
                    if (type != null) put(found, new Claim(type, sentence.strip(), s.replaceAll("\\s*;$", ""), ln, false, null, null));
                }
            }
        }
        return new ArrayList<>(found.values());
    }

    private static void put(Map<String, Claim> found, Claim c) {
        if (found.size() < MAX_CLAIMS) found.putIfAbsent(c.type() + "|" + c.subject(), c);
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
    static final class Context {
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
            case "REFERENCED_NO_DECLARATION_IN_SCAN": return new Result(c, Status.UNVERIFIED, first(r, r.count("CODE") > 0 ? "CODE" : "IMPORT"),
                    "used in code but declared outside the scan (JDK, library or generated code)", false);
            case "FOUND_IN_MAPPING_ANNOTATION": case "FOUND_IN_CONFIG": return new Result(c, Status.UNVERIFIED, first(r, r.count("MAPPING") > 0 ? "MAPPING" : "CONFIG"),
                    "appears only in configuration or a mapping value, not as a type", false);
            default: break;
        }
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
        return new Result(c, Status.UNVERIFIED, null, "not declared in any scanned build file (it may come transitively; the classpath is not resolved)", false);
    }

    // ------------------------------------------------------------------ CLI

    static int command(Path root, String text, Path transcript, Charset fallback, boolean json, String failOn, PrintStream out) throws IOException {
        if (failOn != null && !failOn.equals("contradicted") && !failOn.equals("unverified")) throw new IllegalArgumentException("--fail-on must be contradicted or unverified");
        Evidence ev = transcript == null ? null : Evidence.load(transcript);
        if (transcript != null && !Files.isRegularFile(transcript)) throw new IllegalArgumentException("transcript not found: " + transcript);
        Context ctx = new Context(root, ev, fallback, 20_000);
        List<Result> results = check(extract(text), ctx);
        int sup = 0, con = 0, unv = 0;
        for (Result r : results) { if (r.status() == Status.SUPPORTED) sup++; else if (r.status() == Status.CONTRADICTED) con++; else unv++; }
        int code = ("contradicted".equals(failOn) && con > 0) || ("unverified".equals(failOn) && con + unv > 0) ? 1 : 0;
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "claim-verification");
            o.put("project", ctx.project);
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
                results.size(), sup, con, unv, transcript != null ? "yes" : "no", ctx.project);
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

    static final String NOTE = "Claim extraction is pattern-based and skips negated, hypothetical and proposal sentences. Symbol checks are lexical "
            + "(no type resolution, overloads or classpath); a SUPPORTED claim is backed by the evidence shown, not proven correct. "
            + "UNVERIFIED means the evidence needed was not available, not that the claim is false.";
}
