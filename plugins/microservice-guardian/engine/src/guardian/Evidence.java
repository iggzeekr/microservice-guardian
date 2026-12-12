package guardian;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Evidence registry derived from a Claude Code session transcript (JSONL). Nothing is written: the transcript that
 * Claude Code already keeps is the ledger, so the registry cannot be edited by the model and cannot go out of sync.
 * Every tool call is paired with its result; test/build commands get a verdict, file edits are recorded with their order.
 */
final class Evidence {
    static final long MAX_TRANSCRIPT_BYTES = 256L << 20;
    static final int MAX_LINE_CHARS = 8 << 20;
    static final int MAX_OUTPUT_CHARS = 32 << 20;
    static final Set<String> EDIT_TOOLS = Set.of("Edit", "Write", "MultiEdit", "NotebookEdit");
    static final Set<String> SHELL_TOOLS = Set.of("Bash", "PowerShell");

    /** One completed tool call. seq orders entries by when their result arrived. */
    record Entry(int seq, String time, String tool, String kind, String target, Commands.Outcome outcome, boolean persisted) {}

    final List<Entry> entries = new ArrayList<>();
    final StringBuilder outputs = new StringBuilder();
    boolean outputsTruncated, anyPersisted, capped;
    int malformedLines;
    final Path transcript;

    private Evidence(Path transcript) { this.transcript = transcript; }

    private record Pending(String name, Map<?, ?> input) {}

    static Evidence load(Path transcript) throws IOException {
        Evidence ev = new Evidence(transcript);
        if (transcript == null || !Files.isRegularFile(transcript)) return ev;
        Map<String, Pending> pending = new HashMap<>();
        long read = 0;
        int seq = 0;
        try (BufferedReader r = Files.newBufferedReader(transcript, StandardCharsets.UTF_8)) {
            String line;
            while ((line = r.readLine()) != null) {
                read += line.length() + 1;
                if (read > MAX_TRANSCRIPT_BYTES) { ev.capped = true; break; }
                if (line.length() > MAX_LINE_CHARS || (!line.contains("\"tool_") && !line.contains("\"user\""))) continue;
                Object o;
                try { o = Json.parse(line); } catch (RuntimeException e) { ev.malformedLines++; continue; }
                if (!(o instanceof Map)) continue;
                Map<?, ?> rec = (Map<?, ?>) o;
                Object recType = rec.get("type");
                // only conversation records: api-request copies and other bookkeeping repeat the same messages
                if (!"assistant".equals(recType) && !"user".equals(recType)) continue;
                if (Boolean.TRUE.equals(rec.get("isSidechain"))) continue;
                Object msg = rec.get("message");
                if (!(msg instanceof Map)) continue;
                Object content = ((Map<?, ?>) msg).get("content");
                boolean user = "user".equals(rec.get("type"));
                if (user && content instanceof String) { ev.appendOutput((String) content); continue; } // text the user pasted is evidence they supplied
                if (!(content instanceof List)) continue;
                if (user) for (Object b : (List<?>) content) if (b instanceof Map && "text".equals(((Map<?, ?>) b).get("type"))) ev.appendOutput(str(((Map<?, ?>) b).get("text")));
                String time = rec.get("timestamp") == null ? null : String.valueOf(rec.get("timestamp"));
                for (Object b : (List<?>) content) {
                    if (!(b instanceof Map)) continue;
                    Map<?, ?> block = (Map<?, ?>) b;
                    Object type = block.get("type");
                    if ("tool_use".equals(type)) {
                        Object in = block.get("input");
                        pending.put(String.valueOf(block.get("id")), new Pending(String.valueOf(block.get("name")), in instanceof Map ? (Map<?, ?>) in : Map.of()));
                    } else if ("tool_result".equals(type)) {
                        Pending p = pending.remove(String.valueOf(block.get("tool_use_id")));
                        if (p == null) continue;
                        ev.add(++seq, time, p, block, rec.get("toolUseResult"));
                    }
                }
            }
        }
        return ev;
    }

    private void add(int seq, String time, Pending p, Map<?, ?> block, Object toolUseResult) {
        boolean isError = Boolean.TRUE.equals(block.get("is_error"));
        String text = contentText(block.get("content"));
        boolean persisted = text.contains("<persisted-output>") || text.contains("Output too large")
                || (toolUseResult instanceof Map && ((Map<?, ?>) toolUseResult).get("persistedOutputPath") != null);
        if (persisted) anyPersisted = true;
        appendOutput(text);
        if (SHELL_TOOLS.contains(p.name())) {
            String cmd = str(p.input().get("command"));
            boolean background = Boolean.TRUE.equals(p.input().get("run_in_background"));
            Integer exit = background ? null : isError ? Commands.exitFromError(text) : Integer.valueOf(0);
            if (!background && !isError && toolUseResult instanceof Map && Boolean.TRUE.equals(((Map<?, ?>) toolUseResult).get("interrupted"))) exit = null;
            Commands.Outcome oc = Commands.evaluate(cmd, exit, text, background);
            entries.add(new Entry(seq, time, p.name(), oc.shape().category() == Commands.Category.OTHER ? "COMMAND" : oc.shape().category().name(),
                    cmd, oc, persisted));
        } else if (!isError && editTool(p.name())) {
            String f = str(p.input().get("file_path"));
            if (f == null) f = str(p.input().get("notebook_path"));
            if (f == null) f = str(p.input().get("pathInProject"));
            entries.add(new Entry(seq, time, p.name(), "EDIT", f, null, false));
        }
    }

    static boolean editTool(String name) {
        return EDIT_TOOLS.contains(name) || name.endsWith("__replace_text_in_file") || name.endsWith("__create_new_file")
                || name.endsWith("__rename_refactoring") || name.endsWith("__reformat_file");
    }

    private void appendOutput(String text) {
        if (text == null || outputsTruncated) return;
        if (outputs.length() + text.length() > MAX_OUTPUT_CHARS) { outputsTruncated = true; return; }
        outputs.append(normalize(text)).append('\n');
    }

    /** Collapses whitespace so quoted output can be compared regardless of line breaks and indentation. */
    static String normalize(String s) { return s.replaceAll("\\s+", " "); }

    static String contentText(Object c) {
        if (c == null) return "";
        if (c instanceof String) return (String) c;
        if (c instanceof List) {
            StringBuilder b = new StringBuilder();
            for (Object x : (List<?>) c) {
                if (x instanceof Map && "text".equals(((Map<?, ?>) x).get("type"))) b.append(str(((Map<?, ?>) x).get("text"))).append('\n');
            }
            return b.toString();
        }
        return String.valueOf(c);
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    /** Latest test or build command (TEST preferred over BUILD when asked for both). */
    Entry last(Commands.Category... cats) {
        for (int i = entries.size() - 1; i >= 0; i--) {
            Entry e = entries.get(i);
            if (e.outcome() == null) continue;
            for (Commands.Category c : cats) if (e.outcome().shape().category() == c) return e;
        }
        return null;
    }

    List<Entry> editsAfter(int seq) {
        List<Entry> r = new ArrayList<>();
        for (Entry e : entries) if (e.seq() > seq && "EDIT".equals(e.kind())) r.add(e);
        return r;
    }

    boolean outputContains(String quoted) {
        String n = normalize(quoted).strip();
        return !n.isEmpty() && outputs.indexOf(n) >= 0;
    }

    int count(String kind) {
        int n = 0;
        for (Entry e : entries) if (kind.equals(e.kind())) n++;
        return n;
    }

    static int command(Path transcript, boolean json, PrintStream out) throws IOException {
        if (!Files.isRegularFile(transcript)) throw new IllegalArgumentException("transcript not found: " + transcript);
        Evidence ev = load(transcript);
        List<Object> rows = new ArrayList<>();
        for (Entry e : ev.entries) {
            if ("COMMAND".equals(e.kind())) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("seq", e.seq());
            m.put("time", e.time());
            m.put("tool", e.tool());
            m.put("kind", e.kind());
            if (e.outcome() != null) m.putAll(Commands.toJson(e.outcome()));
            else m.put("file", e.target());
            m.put("editsAfter", "EDIT".equals(e.kind()) ? null : ev.editsAfter(e.seq()).size());
            rows.add(m);
        }
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "evidence-registry");
            o.put("toolResults", ev.entries.size());
            o.put("shellCommands", ev.count("COMMAND") + ev.count("TEST") + ev.count("BUILD"));
            o.put("edits", ev.count("EDIT"));
            o.put("capped", ev.capped);
            o.put("malformedLines", ev.malformedLines);
            o.put("evidence", rows);
            o.put("note", NOTE);
            out.println(Json.write(o));
            return 0;
        }
        out.printf("GUARDIAN EVIDENCE REGISTRY v%s | test/build commands=%d edits=%d other shell commands=%d capped=%s malformed=%d%n",
                Guardian.VERSION, ev.count("TEST") + ev.count("BUILD"), ev.count("EDIT"), ev.count("COMMAND"), ev.capped, ev.malformedLines);
        for (Entry e : ev.entries) {
            if ("EDIT".equals(e.kind())) out.printf("  #%-4d %s EDIT  %s%n", e.seq(), e.time(), Redactor.shorten(e.target(), 200));
            else if (!"COMMAND".equals(e.kind())) {
                out.printf("  #%-4d %s %-5s %s | %s%n", e.seq(), e.time(), e.kind(), e.outcome().summary(), Redactor.shorten(e.target(), 200));
                for (String n : e.outcome().notes()) out.println("         note: " + n);
                int after = ev.editsAfter(e.seq()).size();
                if (after > 0) out.println("         stale: " + after + " file edit(s) happened after this command");
            }
        }
        out.println(NOTE);
        return 0;
    }

    static final String NOTE = "Evidence is read from the session transcript Claude Code keeps. A PASSED verdict covers only the command that ran "
            + "(and only the tests it selected); it does not prove the whole system correct. Edits made outside the Edit/Write tools "
            + "(for example by shell commands) are not seen.";
}
