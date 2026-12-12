package guardian;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * PostToolUse hook for Bash/PowerShell: when the command was a test or build run, it puts a short, deterministic
 * verdict (exit code, test counts, masked exit codes, focused runs, failing tests) next to the tool result, so the
 * answer is written from the evidence rather than from a skim of the output. Silent for every other command.
 * GUARDIAN_POST_MODE=off disables it.
 */
final class PostHook {
    static final int MAX_CONTEXT = 1200;
    private static final Pattern FAILED_TEST = Pattern.compile("(?m)^\\[ERROR\\]\\s{2,}([\\w.$]+[.#][\\w$]+)(?::\\d+)?[\\s»:]|^(?:FAIL|ERROR): (\\w+) \\(([\\w.]+)\\)|^FAILED ([\\w/.\\-]+::[\\w\\[\\]-]+)"
            + "|^\\s*([\\w.$]+) > ([\\w$ ()\\[\\]-]+) FAILED");

    private PostHook() {}

    static int run(Map<?, ?> m, PrintStream out) {
        if ("off".equalsIgnoreCase(System.getenv("GUARDIAN_POST_MODE"))) return 0;
        String tool = String.valueOf(m.get("tool_name"));
        if (!tool.equals("Bash") && !tool.equals("PowerShell")) return 0;
        Object ti = m.get("tool_input");
        if (!(ti instanceof Map)) return 0;
        Map<?, ?> input = (Map<?, ?>) ti;
        String command = input.get("command") == null ? null : String.valueOf(input.get("command"));
        if (Commands.shape(command).category() == Commands.Category.OTHER) return 0;
        boolean background = Boolean.TRUE.equals(input.get("run_in_background"));
        Object resp = m.get("tool_response");
        Integer exit = null;
        String output = "";
        if (resp instanceof Map) {
            Map<?, ?> r = (Map<?, ?>) resp;
            output = text(r.get("stdout")) + "\n" + text(r.get("stderr"));
            Object code = r.containsKey("exitCode") ? r.get("exitCode") : r.containsKey("returnCode") ? r.get("returnCode") : r.get("exit_code");
            if (code instanceof Number) exit = ((Number) code).intValue();
            else if (!Boolean.TRUE.equals(r.get("interrupted"))) exit = 0;
        } else if (resp != null) {
            output = String.valueOf(resp);
            exit = Commands.exitFromError(output);
        }
        Commands.Outcome o = Commands.evaluate(command, exit, output, background);
        String context = describe(o, failedTests(output));
        Map<String, Object> hso = new LinkedHashMap<>();
        hso.put("hookEventName", "PostToolUse");
        hso.put("additionalContext", context);
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("hookSpecificOutput", hso);
        out.println(Json.write(res));
        return 0;
    }

    private static String text(Object o) { return o == null ? "" : String.valueOf(o); }

    static List<String> failedTests(String output) {
        List<String> r = new ArrayList<>();
        Matcher f = FAILED_TEST.matcher(output);
        while (f.find() && r.size() < 5) {
            String name = f.group(1) != null ? f.group(1) : f.group(2) != null ? f.group(3) + "." + f.group(2) : f.group(4) != null ? f.group(4) : f.group(5) + " > " + f.group(6);
            if (!r.contains(name)) r.add(name);
        }
        return r;
    }

    static String describe(Commands.Outcome o, List<String> failed) {
        StringBuilder b = new StringBuilder("Microservice Guardian ").append(o.shape().category() == Commands.Category.TEST ? "test" : "build")
                .append(" evidence: `").append(Redactor.shorten(o.command(), 160)).append("` -> ").append(o.summary()).append('.');
        for (String n : o.notes()) b.append(' ').append(Character.toUpperCase(n.charAt(0))).append(n.substring(1)).append('.');
        if (!failed.isEmpty()) b.append(" Failing: ").append(Redactor.shorten(String.join(", ", failed), 400)).append('.');
        switch (o.verdict()) {
            case PASSED: b.append(" Report this result as it is: it covers only this command, not the whole system."); break;
            case FAILED: b.append(" Do not describe the tests or the build as passing."); break;
            case NO_TESTS_RUN: b.append(" No test ran: do not report tests as passing."); break;
            default: b.append(" The outcome is not established: report it as NOT VERIFIED, not as a success."); break;
        }
        String s = b.toString();
        return s.length() > MAX_CONTEXT ? s.substring(0, MAX_CONTEXT) + " …" : s;
    }
}
