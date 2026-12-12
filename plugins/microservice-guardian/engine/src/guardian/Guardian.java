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
    static final String VERSION = "0.3.0";

    static final String USAGE = String.join(System.lineSeparator(),
            "Usage:",
            "  java -jar guardian.jar logs <dir> [<trace-id>] [--trace <id>] [--charset <name>] [--json]",
            "  java -jar guardian.jar verify <dir> <literal> [--charset <name>] [--json]",
            "  java -jar guardian.jar endpoints <dir> [--json]",
            "  java -jar guardian.jar contracts <dir> [--json] [--fail-on-mismatch]",
            "  java -jar guardian.jar audit <dir> [--json] [--fail-on high|medium|low]",
            "  java -jar guardian.jar hook        (Claude Code PreToolUse hook; reads the event JSON on stdin)",
            "  java -jar guardian.jar version");

    private static final Set<String> FLAGS = Set.of("--json", "--fail-on-mismatch");
    private static final Set<String> VALUED = Set.of("--trace", "--charset", "--fail-on");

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
        switch (cmd) {
            case "version":
                out.println("microservice-guardian engine " + VERSION);
                return 0;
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
            default:
                throw new IllegalArgumentException("unknown command " + cmd);
        }
    }

    private static Path dir(String s) {
        Path p = Path.of(s).toAbsolutePath().normalize();
        if (!Files.isDirectory(p)) throw new IllegalArgumentException("directory not found: " + s);
        return p;
    }
}
