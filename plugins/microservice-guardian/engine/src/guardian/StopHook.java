package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Stop hook: before an answer is final, the claims in it are checked against the session transcript and the project.
 * Claims the evidence contradicts, and test/build claims with no fresh passing run behind them, send the answer back once
 * with the reasons. It never blocks twice in a row: when Claude Code is already continuing because of a stop hook
 * (stop_hook_active), remaining problems are only shown to the user. GUARDIAN_STOP_MODE=block (default) | warn | off.
 */
final class StopHook {
    static final long BUDGET_MILLIS = 8000;
    static final int MAX_LISTED = 8;

    private StopHook() {}

    static int run(Map<?, ?> m, PrintStream out) throws IOException {
        String mode = System.getenv("GUARDIAN_STOP_MODE") == null ? "block" : System.getenv("GUARDIAN_STOP_MODE").strip().toLowerCase(Locale.ROOT);
        if (mode.equals("off")) return 0;
        Object msg = m.get("last_assistant_message");
        if (msg == null || String.valueOf(msg).isBlank()) return 0;
        List<Claims.Claim> claims = Claims.extract(String.valueOf(msg));
        if (claims.isEmpty()) return 0;
        Path transcript = path(m.get("transcript_path"));
        Path cwd = path(m.get("cwd"));
        Evidence ev = transcript != null && Files.isRegularFile(transcript) ? Evidence.load(transcript) : null;
        List<Claims.Result> problems = new ArrayList<>();
        try (Claims.Context ctx = new Claims.Context(cwd != null && Files.isDirectory(cwd) ? cwd : null, ev, TextFiles.defaultFallback(), BUDGET_MILLIS)) {
            for (Claims.Result r : Claims.check(claims, ctx)) if (r.blocking() && r.status() != Claims.Status.SUPPORTED) problems.add(r);
        }
        if (problems.isEmpty()) return 0;
        boolean active = Boolean.TRUE.equals(m.get("stop_hook_active"));
        Map<String, Object> res = new LinkedHashMap<>();
        if (active || mode.equals("warn")) {
            res.put("systemMessage", "Microservice Guardian: " + problems.size() + " claim(s) in the last answer are not backed by the session's evidence:\n" + list(problems));
        } else {
            res.put("decision", "block");
            res.put("reason", "Microservice Guardian checked the technical claims in your answer against this session's tool results and the project, "
                    + "and found claims the evidence does not back:\n" + list(problems)
                    + "\nRevise the answer before finishing: run the missing check if the user has allowed it, or state these claims as NOT RUN / "
                    + "UNVERIFIED together with what was actually observed. Do not repeat a claim the evidence contradicts. "
                    + "(This check runs once per answer.)");
        }
        out.println(Json.write(res));
        return 0;
    }

    static String list(List<Claims.Result> problems) {
        StringBuilder b = new StringBuilder();
        int n = 0;
        for (Claims.Result r : problems) {
            if (++n > MAX_LISTED) { b.append("- … ").append(problems.size() - MAX_LISTED).append(" more\n"); break; }
            b.append("- ").append(r.status()).append(' ').append(r.claim().type()).append(": \"").append(Redactor.shorten(r.claim().subject(), 120)).append("\" — ")
                    .append(r.reason() == null ? "" : r.reason());
            if (r.evidence() != null) b.append(" [evidence: ").append(Redactor.shorten(r.evidence(), 220)).append(']');
            b.append('\n');
        }
        return b.toString().stripTrailing();
    }

    private static Path path(Object o) {
        if (o == null) return null;
        try {
            String s = String.valueOf(o);
            if (s.startsWith("~/") || s.startsWith("~\\")) s = System.getProperty("user.home") + s.substring(1);
            return Path.of(s).toAbsolutePath().normalize();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
