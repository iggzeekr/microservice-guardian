package guardian;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Recognises test and build commands and reads their outcome from the exit code and the tool output.
 * Deterministic and conservative: anything it cannot establish is INCONCLUSIVE, never PASSED.
 */
final class Commands {
    enum Category { TEST, BUILD, OTHER }

    /** PASSED is only ever about the command that ran, never about the whole system. */
    enum Verdict { PASSED, FAILED, NO_TESTS_RUN, INCONCLUSIVE }

    record Shape(Category category, boolean focused, boolean exitMasked, String runner) {}

    record Counts(int run, int failures, int errors, int skipped) {
        int passed() { return Math.max(0, run - failures - errors - skipped); }
        String text() { return "tests run " + run + ", failures " + failures + ", errors " + errors + ", skipped " + skipped; }
    }

    record Outcome(String command, Shape shape, Integer exitCode, boolean background, Counts counts, Boolean buildOk,
                   Verdict verdict, List<String> notes) {
        String summary() {
            StringBuilder b = new StringBuilder();
            b.append(verdict).append(" (exit ").append(background ? "not observed: background" : exitCode == null ? "unknown" : exitCode.toString());
            if (counts != null) b.append("; ").append(counts.text());
            if (buildOk != null) b.append("; build ").append(buildOk ? "success marker" : "failure marker");
            b.append(')');
            return b.toString();
        }
    }

    private static final Pattern MAVEN = Pattern.compile("^(?:mvnw?|mvnd)$");
    private static final Pattern MAVEN_TEST_GOAL = Pattern.compile("(?i)(?:^|\\s)(?:test|verify|install|package|deploy|integration-test|surefire:test|failsafe:integration-test)(?=\\s|$)");
    private static final Pattern MAVEN_BUILD_GOAL = Pattern.compile("(?i)(?:^|\\s)(?:compile|test-compile|spring-boot:repackage)(?=\\s|$)");
    private static final Pattern MAVEN_SKIP = Pattern.compile("(?i)-DskipTests(?:=true)?\\b|-Dmaven\\.test\\.skip(?:=true)?\\b");
    private static final Pattern GRADLE = Pattern.compile("^(?:gradlew|gradle)$");
    private static final Pattern GRADLE_TEST_TASK = Pattern.compile("(?i)(?:^|\\s|:)(?:test|check|build|integrationTest|\\w+Test)(?=\\s|$)");
    private static final Pattern GRADLE_BUILD_TASK = Pattern.compile("(?i)(?:^|\\s|:)(?:assemble|compileJava|compileTestJava|classes|jar|bootJar|compileKotlin)(?=\\s|$)");
    private static final Pattern GRADLE_SKIP = Pattern.compile("(?i)(?:-x|--exclude-task)\\s+:?test\\b");
    private static final Pattern OTHER_TEST = Pattern.compile("(?i)^(?:npm|yarn|pnpm|bun)\\s+(?:run\\s+)?test\\b|^(?:jest|vitest|mocha|pytest|ctest)\\b"
            + "|^(?:python[0-9.]*|py)\\s+(?:-\\w+\\s+)*-m\\s+(?:pytest|unittest)\\b|^(?:python[0-9.]*|py)\\s+(?:-\\w+\\s+)*\\S*test\\S*\\.py\\b"
            + "|^(?:go|cargo|dotnet)\\s+test\\b");
    private static final Pattern OTHER_BUILD = Pattern.compile("(?i)^javac\\b|^(?:npm|yarn|pnpm)\\s+(?:run\\s+)?build\\b|^(?:cargo|go|dotnet)\\s+build\\b"
            + "|^build\\.(?:sh|ps1)\\b|^make\\b|^tsc\\b");
    private static final Pattern FOCUSED = Pattern.compile("(?i)-Dtest=|-Dit\\.test=|--tests\\b|(?:^|\\s)-k\\s|\\S::\\S|(?:^|\\s)-run\\s|--testNamePattern|(?:^|\\s)-t\\s"
            + "|\\.py\\s+\\w+\\.\\w+");

    private static final Pattern EXIT_PREFIX = Pattern.compile("^\\s*(?:Error:\\s*)?Exit code (-?\\d+)\\b");
    private static final Pattern MAVEN_COUNTS = Pattern.compile("Tests run:\\s*(\\d+),\\s*Failures:\\s*(\\d+),\\s*Errors:\\s*(\\d+),\\s*Skipped:\\s*(\\d+)([^\\n]*)");
    private static final Pattern GRADLE_COUNTS = Pattern.compile("(\\d+) tests? completed(?:,\\s*(\\d+) failed)?(?:,\\s*(\\d+) skipped)?");
    private static final Pattern UNITTEST_RAN = Pattern.compile("(?m)^Ran (\\d+) tests? in ");
    private static final Pattern UNITTEST_FAILED = Pattern.compile("(?m)^FAILED \\(([^)]*)\\)");
    private static final Pattern UNITTEST_OK = Pattern.compile("(?m)^OK(?: \\(([^)]*)\\))?\\s*$");
    private static final Pattern PYTEST_SUMMARY = Pattern.compile("(?m)^=+ (.*?\\b(?:passed|failed|error|errors|skipped|no tests ran)\\b.*?) in [\\d.]+s");
    private static final Pattern JEST_SUMMARY = Pattern.compile("(?m)^Tests:\\s+(.*?\\d+ total)");
    private static final Pattern NUM_WORD = Pattern.compile("(\\d+) (passed|failed|failures|errors?|skipped|total|deselected)");
    private static final Pattern KEY_NUM = Pattern.compile("(failures|errors|skipped|expected failures|unexpected successes)=(\\d+)");
    private static final Pattern BUILD_OK = Pattern.compile("(?m)\\bBUILD SUCCESS(?:FUL)?\\b");
    private static final Pattern BUILD_FAIL = Pattern.compile("(?m)\\bBUILD FAIL(?:URE|ED)\\b|\\bFAILURE: Build failed\\b|\\bCOMPILATION ERROR\\b|\\.(?:java|kt):\\[?\\d+[\\],:]\\d*\\]?:? error:");

    private Commands() {}

    /** Splits a shell command into simple commands and reports how each joins the next. */
    static Shape shape(String command) {
        if (command == null || command.isBlank()) return new Shape(Category.OTHER, false, false, null);
        List<String> segs = new ArrayList<>();
        List<String> joins = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        char quote = 0;
        for (int i = 0; i < command.length(); i++) {
            char c = command.charAt(i);
            if (quote != 0) { if (c == quote) quote = 0; cur.append(c); continue; }
            if (c == '"' || c == '\'') { quote = c; cur.append(c); continue; }
            String join = null;
            if (command.startsWith("&&", i) || command.startsWith("||", i)) join = command.substring(i, i + 2);
            else if (c == '&' && ((i > 0 && command.charAt(i - 1) == '>') || (i + 1 < command.length() && command.charAt(i + 1) == '>'))) join = null; // 2>&1, &>
            else if (c == '|' || c == ';' || c == '\n' || c == '&') join = String.valueOf(c);
            if (join != null) {
                segs.add(cur.toString().strip());
                joins.add(join);
                cur.setLength(0);
                i += join.length() - 1;
            } else cur.append(c);
        }
        segs.add(cur.toString().strip());
        boolean pipefail = command.contains("pipefail");
        Category best = Category.OTHER;
        int at = -1;
        String runner = null;
        for (int s = 0; s < segs.size(); s++) {
            String[] er = executable(segs.get(s));
            if (er == null) continue;
            String exe = er[0], rest = er[1];
            Category c = Category.OTHER;
            String r = null;
            if (MAVEN.matcher(exe).find()) {
                r = "maven";
                if (MAVEN_TEST_GOAL.matcher(rest).find()) c = MAVEN_SKIP.matcher(rest).find() ? Category.BUILD : Category.TEST;
                else if (MAVEN_BUILD_GOAL.matcher(rest).find()) c = Category.BUILD;
            } else if (GRADLE.matcher(exe).find()) {
                r = "gradle";
                if (GRADLE_TEST_TASK.matcher(rest).find()) c = GRADLE_SKIP.matcher(rest).find() ? Category.BUILD : Category.TEST;
                else if (GRADLE_BUILD_TASK.matcher(rest).find()) c = Category.BUILD;
            } else {
                String line = exe + (rest.isEmpty() ? "" : " " + rest);
                if (OTHER_TEST.matcher(line).find()) { c = Category.TEST; r = "other"; }
                else if (OTHER_BUILD.matcher(line).find()) { c = Category.BUILD; r = "other"; }
            }
            if (rank(c) > rank(best)) { best = c; at = s; runner = r; }
        }
        if (best == Category.OTHER) return new Shape(Category.OTHER, false, false, null);
        boolean masked = false;
        for (int j = at; j < joins.size(); j++) {
            String join = joins.get(j);
            if (join.equals("|") && !pipefail) masked = true;
            if (join.equals(";") || join.equals("\n") || join.equals("||") || join.equals("&")) masked = true;
        }
        return new Shape(best, FOCUSED.matcher(segs.get(at)).find(), masked, runner);
    }

    private static int rank(Category c) { return c == Category.TEST ? 2 : c == Category.BUILD ? 1 : 0; }

    private static final java.util.Set<String> WRAPPERS = java.util.Set.of("time", "sudo", "env", "nohup", "&", "call", "exec", "command", "npx", "uv", "poetry", "pipenv");
    private static final java.util.Set<String> SCRIPT_HOSTS = java.util.Set.of("sh", "bash", "zsh", "powershell", "pwsh", "cmd");

    /**
     * The program a simple command runs (base name, lower case, without .exe/.cmd/.bat) and its arguments, skipping
     * wrappers (time, sudo, env VAR=x, the PowerShell call operator) and resolving "sh build.sh" / "powershell -File x.ps1"
     * to the script. A file that is only an argument (cat build.sh) is never the program.
     */
    static String[] executable(String seg) {
        List<String> tok = new ArrayList<>();
        Matcher m = Pattern.compile("\"[^\"]*\"|'[^']*'|\\S+").matcher(seg.strip());
        while (m.find()) tok.add(m.group().replaceAll("^[\"']|[\"']$", ""));
        int i = 0;
        while (i < tok.size() && (WRAPPERS.contains(tok.get(i).toLowerCase(java.util.Locale.ROOT)) || tok.get(i).matches("[A-Za-z_][\\w]*=.*")
                || (i > 0 && tok.get(i - 1).equalsIgnoreCase("cmd") && tok.get(i).equalsIgnoreCase("/c")) || tok.get(i).equalsIgnoreCase("/c")
                || tok.get(i).equalsIgnoreCase("run") && i > 0 && tok.get(i - 1).matches("(?i)uv|poetry|pipenv"))) i++;
        if (i >= tok.size()) return null;
        String exe = base(tok.get(i));
        int argStart = i + 1;
        if (SCRIPT_HOSTS.contains(exe)) { // sh build.sh, powershell -ExecutionPolicy Bypass -File build.ps1
            int j = i + 1;
            while (j < tok.size() && tok.get(j).startsWith("-")) {
                if (tok.get(j).equalsIgnoreCase("-File")) { j++; break; }
                if (tok.get(j).matches("(?i)-ExecutionPolicy|-Command|-c")) j++;
                j++;
            }
            if (j < tok.size() && tok.get(j).matches("(?i).*\\.(?:sh|ps1|cmd|bat)")) { exe = base(tok.get(j)); argStart = j + 1; }
        }
        return new String[] {exe, String.join(" ", tok.subList(Math.min(argStart, tok.size()), tok.size()))};
    }

    private static String base(String t) {
        String s = t.replace('\\', '/');
        s = s.substring(s.lastIndexOf('/') + 1).toLowerCase(java.util.Locale.ROOT);
        return s.replaceAll("\\.(?:exe|cmd|bat)$", "");
    }

    /** Exit code from a failed tool result ("Exit code 1 ..."), or null when the text carries none. */
    static Integer exitFromError(String text) {
        if (text == null) return null;
        Matcher m = EXIT_PREFIX.matcher(text);
        return m.find() ? Integer.valueOf(m.group(1)) : null;
    }

    /** Test counts found in tool output, or null when no known summary is present. */
    static Counts counts(String out) {
        if (out == null || out.isEmpty()) return null;
        int run = 0, fail = 0, err = 0, skip = 0;
        boolean found = false;
        List<int[]> perClass = new ArrayList<>();
        Matcher m = MAVEN_COUNTS.matcher(out);
        while (m.find()) {
            int[] v = {Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3)), Integer.parseInt(m.group(4))};
            if (m.group(5).contains("Time elapsed") || m.group(5).contains(" - in ")) { perClass.add(v); continue; }
            run += v[0]; fail += v[1]; err += v[2]; skip += v[3];
            found = true;
        }
        if (!found && !perClass.isEmpty()) { // truncated output: only per-class lines survived
            for (int[] v : perClass) { run += v[0]; fail += v[1]; err += v[2]; skip += v[3]; }
            found = true;
        }
        m = GRADLE_COUNTS.matcher(out);
        while (m.find()) {
            run += Integer.parseInt(m.group(1));
            if (m.group(2) != null) fail += Integer.parseInt(m.group(2));
            if (m.group(3) != null) skip += Integer.parseInt(m.group(3));
            found = true;
        }
        m = UNITTEST_RAN.matcher(out);
        while (m.find()) { run += Integer.parseInt(m.group(1)); found = true; }
        m = UNITTEST_FAILED.matcher(out);
        while (m.find()) {
            Matcher k = KEY_NUM.matcher(m.group(1));
            while (k.find()) {
                int n = Integer.parseInt(k.group(2));
                if (k.group(1).equals("failures")) fail += n;
                else if (k.group(1).equals("errors")) err += n;
                else if (k.group(1).equals("skipped")) skip += n;
            }
        }
        m = UNITTEST_OK.matcher(out);
        while (m.find()) if (m.group(1) != null) { Matcher k = KEY_NUM.matcher(m.group(1)); while (k.find()) if (k.group(1).equals("skipped")) skip += Integer.parseInt(k.group(2)); }
        for (Pattern p : List.of(PYTEST_SUMMARY, JEST_SUMMARY)) {
            m = p.matcher(out);
            while (m.find()) {
                Matcher w = NUM_WORD.matcher(m.group(1));
                int total = -1, passed = 0;
                int f = 0, e = 0, s = 0;
                while (w.find()) {
                    int n = Integer.parseInt(w.group(1));
                    switch (w.group(2)) {
                        case "passed": passed += n; break;
                        case "failed": case "failures": f += n; break;
                        case "error": case "errors": e += n; break;
                        case "skipped": s += n; break;
                        case "total": total = n; break;
                        default: break;
                    }
                }
                run += total >= 0 ? total : passed + f + e + s;
                fail += f; err += e; skip += s;
                found = true;
            }
        }
        if (!found && out.contains("no tests ran")) found = true;
        return found ? new Counts(run, fail, err, skip) : null;
    }

    /** Build success/failure markers in the output, or null when there are none. */
    static Boolean buildMarker(String out) {
        if (out == null) return null;
        if (BUILD_FAIL.matcher(out).find()) return Boolean.FALSE;
        if (BUILD_OK.matcher(out).find()) return Boolean.TRUE;
        return null;
    }

    /** A runner's own end-of-run summary that also states success (unittest "OK", pytest/jest summary lines). */
    static boolean completeSummary(String out) {
        if (out == null) return false;
        return (UNITTEST_RAN.matcher(out).find() && UNITTEST_OK.matcher(out).find()) || PYTEST_SUMMARY.matcher(out).find() || JEST_SUMMARY.matcher(out).find();
    }

    static Outcome evaluate(String command, Integer exitCode, String output, boolean background) {
        Shape sh = shape(command);
        Counts c = counts(output);
        Boolean build = buildMarker(output);
        List<String> notes = new ArrayList<>();
        Verdict v;
        if (background) {
            v = Verdict.INCONCLUSIVE;
            notes.add("started in the background; its result was not part of this tool call");
        } else if (exitCode == null) {
            v = Verdict.INCONCLUSIVE;
            notes.add("no exit code was observed (interrupted, timed out or denied)");
        } else if ((c != null && c.failures() + c.errors() > 0) || Boolean.FALSE.equals(build)) {
            v = Verdict.FAILED;
            if (exitCode == 0) notes.add("exit code 0 but the output reports failures: the exit status was masked");
        } else if (exitCode != 0) {
            v = Verdict.FAILED;
            if (c != null) notes.add("the test summary shows no failures; the non-zero exit came from another step (compilation, another module, a later command)");
        } else if (sh.exitMasked() && !(c != null && c.run() > 0 && (Boolean.TRUE.equals(build) || completeSummary(output)))) {
            v = Verdict.INCONCLUSIVE;
            notes.add("exit code 0 belongs to a later command in a pipe or sequence, and the output has no complete test summary");
        } else if (sh.category() == Category.TEST && c != null && c.run() == 0) {
            v = Verdict.NO_TESTS_RUN;
            notes.add("the runner reported zero tests");
        } else {
            v = Verdict.PASSED;
            if (sh.exitMasked()) notes.add("exit status is masked by a pipe or sequence; PASSED rests on the test summary and build marker in the output");
            if (sh.category() == Category.TEST && c == null) notes.add("no test summary was found in the output (it may have been trimmed)");
        }
        if (sh.focused()) notes.add("focused run (a test filter was given): it says nothing about the other tests");
        if (sh.category() == Category.BUILD && v == Verdict.PASSED) notes.add("build only: tests were not run by this command");
        return new Outcome(command, sh, exitCode, background, c, build, v, notes);
    }

    static Map<String, Object> toJson(Outcome o) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("command", Redactor.shorten(o.command(), 300));
        m.put("category", o.shape().category().name());
        m.put("verdict", o.verdict().name());
        m.put("exitCode", o.exitCode());
        m.put("background", o.background());
        m.put("exitMasked", o.shape().exitMasked());
        m.put("focused", o.shape().focused());
        if (o.counts() != null) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("run", o.counts().run());
            c.put("failures", o.counts().failures());
            c.put("errors", o.counts().errors());
            c.put("skipped", o.counts().skipped());
            m.put("counts", c);
        }
        m.put("buildMarker", o.buildOk() == null ? null : o.buildOk() ? "SUCCESS" : "FAILURE");
        m.put("notes", o.notes());
        return m;
    }
}
