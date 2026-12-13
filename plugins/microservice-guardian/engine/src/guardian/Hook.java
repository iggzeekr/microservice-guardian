package guardian;

import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Claude Code hook entry point. Dispatches on hook_event_name: PostToolUse and Stop go to {@link PostHook} and
 * {@link StopHook}; anything else (PreToolUse, or no event name, as in v0.3) is the raw-log guard, which denies raw reads
 * of log files (Read, Grep, shell readers) so unredacted secrets and personal data stay out of the conversation and
 * suggests the redacting engine instead. Fails open on malformed input. GUARDIAN_ALLOW_RAW_LOGS=1 disables the guard.
 */
final class Hook {
    static final Pattern LOG_NAME = Pattern.compile("(?i).*\\.(?:log|jsonl|ndjson|out)(?:\\.\\d+)?(?:\\.gz)?$");
    static final Pattern READER = Pattern.compile("(?i)(?:^|[\\s|;&(`])(?:cat|type|more|less|head|tail|get-content|gc|sed|awk|gawk|grep|egrep|fgrep|zgrep|zcat|rg|ag|"
            + "findstr|select-string|sls|cut|sort|uniq|strings|jq|bat|nl|od|xxd|python|python3|py|node|perl|ruby)(?=$|[\\s|;&)])");

    /** Commands that print container or system logs: their output reaches the conversation unredacted. */
    static final Pattern CONTAINER_LOGS = Pattern.compile("(?i)(?:^|[\\s|;&(`])(?:(?:kubectl|oc|docker|podman|nerdctl|crictl|docker-compose)(?:\\s+(?!logs\\b)[^\\s|]+){0,5}?\\s+logs"
            + "|journalctl|stern|az\\s+webapp\\s+log\\s+tail|aws\\s+logs\\s+(?:tail|get-log-events|filter-log-events))(?=$|[\\s|;&)])");
    /** Output written to a file instead of the terminal: > file, >> file, | Out-File / Set-Content / Add-Content (not 2>&1 alone). */
    static final Pattern REDIRECTED = Pattern.compile("(?i)(?<![0-9&])>>?\\s*(?!&)[^\\s&|;]+|\\|\\s*(?:out-file|set-content|add-content)\\b");

    private Hook() {}

    /** A pipeline that runs the engine (java ... -jar .../guardian.jar ...) rather than merely mentioning it. */
    static boolean isGuardian(String pipeline) {
        return Pattern.compile("(?i)(?:^|[\\s(&])java(?:\\.exe)?[\"']?\\s+(?:-\\S+\\s+)*-jar\\s+[\"']?[^\\s\"']*guardian\\.jar").matcher(pipeline).find();
    }

    static int run(InputStream in, PrintStream out) {
        try {
            String text = TextFiles.stripBom(new String(in.readAllBytes(), StandardCharsets.UTF_8).strip()).strip();
            if (text.isEmpty()) return 0;
            Object o = Json.parse(text);
            if (!(o instanceof Map)) return 0;
            Map<?, ?> m = (Map<?, ?>) o;
            Object event = m.get("hook_event_name");
            if ("PostToolUse".equals(event)) return PostHook.run(m, out);
            if ("Stop".equals(event)) return StopHook.run(m, out);
            if ("1".equals(System.getenv("GUARDIAN_ALLOW_RAW_LOGS"))) return 0;
            Object ti = m.get("tool_input");
            if (!(ti instanceof Map)) return 0;
            String reason = check(String.valueOf(m.get("tool_name")), (Map<?, ?>) ti);
            if (reason == null) return 0;
            Map<String, Object> hso = new LinkedHashMap<>();
            hso.put("hookEventName", "PreToolUse");
            hso.put("permissionDecision", "deny");
            hso.put("permissionDecisionReason", reason);
            Map<String, Object> res = new LinkedHashMap<>();
            res.put("hookSpecificOutput", hso);
            out.println(Json.write(res));
            return 0;
        } catch (Exception e) {
            System.err.println("guardian hook ignored input: " + e.getMessage());
            return 0;
        }
    }

    static String check(String tool, Map<?, ?> in) {
        switch (tool) {
            case "Read": {
                String f = str(in.get("file_path"));
                return f != null && isLog(f) ? message("Read of " + baseName(f)) : null;
            }
            case "Grep": {
                String p = str(in.get("path")), g = str(in.get("glob"));
                boolean logPath = p != null && (isLog(p) || isLogDir(p));
                boolean logGlob = g != null && g.toLowerCase(Locale.ROOT).matches(".*\\.(log|jsonl|ndjson|out)\\b.*");
                return logPath || logGlob ? message("Grep over log files") : null;
            }
            case "Bash":
            case "PowerShell": {
                String c = str(in.get("command"));
                if (c == null) return null;
                // each pipeline on its own: "guardian.jar" in one part must not unlock a raw read in another (cat a.log; echo guardian.jar)
                for (String pipeline : c.split("\\r?\\n|;|&&|\\|\\|")) {
                    if (pipeline.isBlank() || isGuardian(pipeline)) continue;
                    if (mentionsLog(pipeline) && READER.matcher(pipeline).find()) return message("shell command reading log files");
                    if (CONTAINER_LOGS.matcher(pipeline).find() && !REDIRECTED.matcher(pipeline).find()) return containerMessage();
                }
                return null;
            }
            default:
                return null;
        }
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    static boolean isLog(String path) { return LOG_NAME.matcher(path.strip()).matches(); }

    static boolean isLogDir(String path) {
        String p = path.strip().replaceAll("[\\\\/]+$", "");
        String last = p.substring(Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\')) + 1).toLowerCase(Locale.ROOT);
        return last.equals("logs") || last.equals("log");
    }

    static boolean mentionsLog(String command) {
        for (String tok : command.split("[\\s|;&<>()`\"']+")) if (!tok.isEmpty() && isLog(tok)) return true;
        return false;
    }

    private static String baseName(String p) {
        String s = p.replace('\\', '/');
        return s.substring(s.lastIndexOf('/') + 1);
    }

    private static String jarPath() {
        try {
            return Path.of(Hook.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        } catch (Exception e) {
            return "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar";
        }
    }

    private static String containerMessage() {
        return "Microservice Guardian blocked a command that prints container or system logs straight into the conversation, unredacted. "
                + "Save them to a file instead (for example: kubectl logs <pod> > logs/<pod>.log) and read them with the redacting engine: java -jar \"" + jarPath()
                + "\" logs \"logs\" [--trace <id>]. If the user explicitly wants raw output, they can restart Claude Code with GUARDIAN_ALLOW_RAW_LOGS=1.";
    }

    private static String message(String what) {
        return "Microservice Guardian blocked a raw log read (" + what + ") so unredacted secrets and personal data stay out of the conversation. "
                + "Use the redacting engine instead: java -jar \"" + jarPath() + "\" logs \"<log-directory>\" [--trace <id>] [--json]. "
                + "If the user explicitly wants raw access, they can restart Claude Code with the environment variable GUARDIAN_ALLOW_RAW_LOGS=1.";
    }
}
