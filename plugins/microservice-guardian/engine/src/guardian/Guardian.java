package guardian;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Command-line entry point. Local and read-only: no network access, no file writes, no model calls. */
public final class Guardian {
    static final String VERSION = "0.9.0";

    static final String USAGE = String.join(System.lineSeparator(),
            "Usage:",
            "  java -jar guardian.jar logs <dir> [<trace-id>] [--trace <id>] [--charset <name>] [--json]",
            "  java -jar guardian.jar verify <dir> <literal> [--charset <name>] [--json]",
            "  java -jar guardian.jar endpoints <dir> [--json]",
            "  java -jar guardian.jar contracts <dir> [--json] [--fail-on-mismatch]",
            "  java -jar guardian.jar audit <dir> [--json] [--fail-on high|medium|low]",
            "  java -jar guardian.jar claims <dir> [--text-file <file>] [--transcript <session.jsonl|auto>] [--json] [--fail-on contradicted|unverified]",
            "                                       (reads the text from stdin when --text-file is not given)",
            "  java -jar guardian.jar tests <dir> [--json] [--fail-on-stale]",
            "  java -jar guardian.jar evidence <session.jsonl|auto> [--json]",
            "  java -jar guardian.jar deps <dir> [--tree] [--json] [--fail-on high|medium|low]",
            "  java -jar guardian.jar semantic <dir> [--module <name>] [--type <Name>] [--calls <Type.method>] [--allow-processors] [--json] [--fail-on errors|deprecations]",
            "                                       (needs a JDK; javac attribution, nothing is written)",
            "  java -jar guardian.jar data <dir> [--json] [--fail-on high|medium|low]",
            "  java -jar guardian.jar rca <logs-dir> [--project <source-dir>] [--trace <id>] [--json]",
            "  java -jar guardian.jar graph <dir> [--format text|json|mermaid] [--fail-on high|medium|low]",
            "  java -jar guardian.jar impact <dir> [--base <older checkout>] [--changed <Type.method,Type,file,GET /path,topic:x,config.key>]",
            "                                       [--format text|json|mermaid] [--fail-on breaking|potentially-breaking]",
            "                                       (JPA, transactions, cache, Kafka/RabbitMQ; needs a JDK; parse only)",
            "  java -jar guardian.jar infra <dir> [--json] [--fail-on high|medium|low]   (Kubernetes/OpenShift, Dockerfile, Compose vs Spring config)",
            "  java -jar guardian.jar security <dir> [--advisories <osv.json>] [--json] [--fail-on high|medium|low]   (lexical; offline)",
            "  java -jar guardian.jar config <dir> [--profile p1,p2] [--key spring.key] [--json]   (effective configuration per deployment)",
            "  java -jar guardian.jar hook        (Claude Code hook for PreToolUse, PostToolUse and Stop; reads the event JSON on stdin)",
            "  java -jar guardian.jar version",
            "  java -jar guardian.jar hashes <dir>   (SHA-256 manifest of the files Guardian reads, on stdout; redirect it to a file for --since)",
            "  text reports also take: [--budget <tokens>] fit into an estimated token budget, never cutting defects or mismatches;",
            "    [--since <manifest>] show only items that reference files changed since the manifest (every file is still analysed);",
            "    [--stats] wall time, JVM uptime, peak heap and output size on stderr");

    private static final Set<String> FLAGS = Set.of("--json", "--fail-on-mismatch", "--fail-on-stale", "--tree", "--allow-processors", "--stats");
    private static final Set<String> VALUED = Set.of("--trace", "--charset", "--fail-on", "--text-file", "--transcript", "--module", "--type", "--calls", "--format", "--base", "--changed", "--project", "--profile", "--key", "--advisories", "--budget", "--since");

    private Guardian() {}

    public static void main(String[] args) {
        PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);
        int code;
        try {
            code = run(args, out);
        } catch (IllegalArgumentException e) {
            System.err.println("ERROR: " + e.getMessage());
            System.err.println(USAGE);
            code = 2;
        } catch (Exception e) {
            System.err.println("ERROR: " + e);
            code = 3;
        }
        out.flush();
        System.exit(code);
    }

    static int run(String[] args, PrintStream out) throws IOException {
        if (args.length == 0) throw new IllegalArgumentException("missing command");
        String cmd = args[0];
        List<String> pos = new ArrayList<>();
        Map<String, String> opt = new HashMap<>();
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (FLAGS.contains(a)) opt.put(a, "true");
            else if (VALUED.contains(a)) {
                if (i + 1 >= args.length) throw new IllegalArgumentException(a + " needs a value");
                opt.put(a, args[++i]);
            } else if (a.startsWith("--")) throw new IllegalArgumentException("unknown option " + a);
            else pos.add(a);
        }
        boolean json = opt.containsKey("--json");
        Charset fallback = opt.containsKey("--charset") ? Charset.forName(opt.get("--charset")) : TextFiles.defaultFallback();
        boolean shaping = opt.containsKey("--budget") || opt.containsKey("--since");
        if (shaping && (json || Set.of("hook", "version", "hashes").contains(cmd)))
            throw new IllegalArgumentException("--budget and --since shape text reports; they do not apply to --json, hook, version or hashes");
        int tokens = opt.containsKey("--budget") ? Budget.parse(opt.get("--budget")) : 0;
        Manifest.Diff since = null;
        if (opt.containsKey("--since")) {
            if (pos.isEmpty()) throw new IllegalArgumentException("--since needs the command's <dir>");
            since = Manifest.diff(dir(pos.get(0)), Path.of(opt.get("--since")).toAbsolutePath().normalize());
        }
        boolean stats = opt.containsKey("--stats");
        if (!shaping && !stats) return dispatch(cmd, pos, opt, json, fallback, out);
        long t0 = System.nanoTime();
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        int code;
        try (PrintStream cap = new PrintStream(buf, true, StandardCharsets.UTF_8)) {
            code = dispatch(cmd, pos, opt, json, fallback, cap);
        }
        String text = buf.toString(StandardCharsets.UTF_8);
        String shown = since != null ? Budget.since(text, since.changed(), since.unchanged(), since.deleted()) : text;
        if (tokens > 0) shown = Budget.apply(shown, tokens);
        out.print(shown);
        if (!shown.isEmpty() && !shown.endsWith("\n")) out.println();
        if (stats) Stats.print(cmd, (System.nanoTime() - t0) / 1_000_000, text, shown, System.err);
        return code;
    }

    private static int dispatch(String cmd, List<String> pos, Map<String, String> opt, boolean json, Charset fallback, PrintStream out) throws IOException {
        switch (cmd) {
            case "version":
                out.println("microservice-guardian engine " + VERSION);
                return 0;
            case "hashes":
                if (pos.size() != 1) throw new IllegalArgumentException("hashes needs <dir>");
                return Manifest.print(dir(pos.get(0)), out);
            case "hook":
                return Hook.run(System.in, out);
            case "logs": {
                if (pos.isEmpty() || pos.size() > 2) throw new IllegalArgumentException("logs needs <dir> [trace-id]");
                String trace = opt.getOrDefault("--trace", pos.size() == 2 ? pos.get(1) : null);
                return LogScanner.run(dir(pos.get(0)), trace, fallback, json, out);
            }
            case "verify":
                if (pos.size() != 2) throw new IllegalArgumentException("verify needs <dir> <literal>");
                return Verify.run(dir(pos.get(0)), pos.get(1), fallback, json, out);
            case "endpoints":
                if (pos.size() != 1) throw new IllegalArgumentException("endpoints needs <dir>");
                return SpringModel.endpointsCommand(dir(pos.get(0)), fallback, json, out);
            case "contracts":
                if (pos.size() != 1) throw new IllegalArgumentException("contracts needs <dir>");
                return SpringModel.contractsCommand(dir(pos.get(0)), fallback, json, opt.containsKey("--fail-on-mismatch"), out);
            case "audit":
                if (pos.size() != 1) throw new IllegalArgumentException("audit needs <dir>");
                return Audit.run(dir(pos.get(0)), fallback, json, opt.get("--fail-on"), out);
            case "claims": {
                if (pos.size() != 1) throw new IllegalArgumentException("claims needs <dir>");
                String text = opt.containsKey("--text-file") ? TextFiles.readAll(file(opt.get("--text-file")), fallback)
                        : new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
                Path transcript = opt.containsKey("--transcript") ? transcript(opt.get("--transcript")) : null;
                return Claims.command(dir(pos.get(0)), text, transcript, fallback, json, opt.get("--fail-on"), out);
            }
            case "tests":
                if (pos.size() != 1) throw new IllegalArgumentException("tests needs <dir>");
                return TestReports.command(dir(pos.get(0)), json, opt.containsKey("--fail-on-stale"), out);
            case "evidence":
                if (pos.size() != 1) throw new IllegalArgumentException("evidence needs <session.jsonl>");
                return Evidence.command(transcript(pos.get(0)), json, out);
            case "deps":
                if (pos.size() != 1) throw new IllegalArgumentException("deps needs <dir>");
                return BuildModel.command(dir(pos.get(0)), json, opt.get("--fail-on"), opt.containsKey("--tree"), out);
            case "semantic":
                if (pos.size() != 1) throw new IllegalArgumentException("semantic needs <dir>");
                return Semantic.command(dir(pos.get(0)), opt.get("--module"), opt.get("--type"), opt.get("--calls"), opt.containsKey("--allow-processors"),
                        opt.containsKey("--charset") ? fallback : null, json, opt.get("--fail-on"), out);
            case "impact":
                if (pos.size() != 1) throw new IllegalArgumentException("impact needs <dir>");
                return Impact.command(dir(pos.get(0)), opt.get("--base"), opt.get("--changed"), fallback, json, opt.get("--format"), opt.get("--fail-on"), out);
            case "rca":
                if (pos.size() != 1) throw new IllegalArgumentException("rca needs <logs-dir>");
                return RootCause.command(dir(pos.get(0)), opt.get("--project"), opt.get("--trace"), fallback, json, out);
            case "graph":
                if (pos.size() != 1) throw new IllegalArgumentException("graph needs <dir>");
                return ServiceGraph.command(dir(pos.get(0)), fallback, json, opt.get("--format"), opt.get("--fail-on"), out);
            case "data":
                if (pos.size() != 1) throw new IllegalArgumentException("data needs <dir>");
                return DataIntel.command(dir(pos.get(0)), fallback, json, opt.get("--fail-on"), out);
            case "infra":
                if (pos.size() != 1) throw new IllegalArgumentException("infra needs <dir>");
                return Infra.command(dir(pos.get(0)), fallback, json, opt.get("--fail-on"), out);
            case "security":
                if (pos.size() != 1) throw new IllegalArgumentException("security needs <dir>");
                return Security.command(dir(pos.get(0)), fallback, json, opt.get("--fail-on"), opt.get("--advisories"), out);
            case "config":
                if (pos.size() != 1) throw new IllegalArgumentException("config needs <dir>");
                return ConfigModel.command(dir(pos.get(0)), fallback, json, opt.get("--profile"), opt.get("--key"), out);
            default:
                throw new IllegalArgumentException("unknown command " + cmd);
        }
    }

    /**
     * A transcript path, or "auto": the most recently written session transcript of the current folder under
     * ~/.claude/projects (or $CLAUDE_CONFIG_DIR/projects). With several sessions open in one folder "auto" may pick
     * another session, so hooks, which get the exact path, are the reliable source.
     */
    static Path transcript(String s) throws IOException {
        if (!s.equals("auto")) return file(s);
        String cfg = System.getenv("CLAUDE_CONFIG_DIR");
        Path base = (cfg != null && !cfg.isBlank() ? Path.of(cfg) : Path.of(System.getProperty("user.home"), ".claude")).resolve("projects");
        for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
            Path folder = base.resolve(dir.toString().replaceAll("[^A-Za-z0-9]", "-"));
            if (!Files.isDirectory(folder)) continue;
            try (var files = Files.list(folder)) {
                Path newest = files.filter(f -> f.toString().endsWith(".jsonl") && Files.isRegularFile(f))
                        .max(java.util.Comparator.comparingLong(f -> f.toFile().lastModified())).orElse(null);
                if (newest != null) return newest;
            }
        }
        throw new IllegalArgumentException("no Claude Code session transcript found for this folder under " + base);
    }

    private static Path file(String s) {
        Path p = Path.of(s).toAbsolutePath().normalize();
        if (!Files.isRegularFile(p)) throw new IllegalArgumentException("file not found: " + s);
        return p;
    }

    private static Path dir(String s) {
        Path p = Path.of(s).toAbsolutePath().normalize();
        if (!Files.isDirectory(p)) throw new IllegalArgumentException("directory not found: " + s);
        return p;
    }
}
