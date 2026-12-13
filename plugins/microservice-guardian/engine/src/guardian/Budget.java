package guardian;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shrinks a text report for the context window without dropping evidence for problems.
 *
 * <p>The report is split into blocks (a line and the more-indented lines under it). Headings, the title and scope lines,
 * count lines such as {@code SUMMARY OK=290 MISSING=0} and the closing note are structural and always kept. Every other
 * block gets a priority from the verdict words it contains; {@code --budget} removes OK rows and inventories first, then
 * notes, then medium findings, last blocks first, and never removes a block that reports a defect, contradiction,
 * mismatch or breaking change. Each run of removed blocks is replaced by one notice with the count and the finding codes,
 * so nothing disappears silently. Tokens are estimated as characters / 4: an approximation, not a tokenizer.
 */
final class Budget {
    private Budget() {}

    static final Pattern P0 = Pattern.compile("\\b(CRITICAL|HIGH|DEFECT|MISMATCH|METHOD_MISMATCH|MISSING|WRONG_TARGET|CONTRADICTED|BREAKING|FATAL|SEVERE|ERROR|FAILED|FAIL|FAILURE|LEADING|deny|NOT FOUND|NOT_FOUND|NOT_FOUND_IN_SCAN)\\b(?![=:]\\s*0\\b)");
    static final Pattern P1 = Pattern.compile("\\b(MEDIUM|RISK|UNVERIFIED|POTENTIALLY_BREAKING|WARN|WARNING|UNRESOLVED|POSSIBLE|STALE|SKIPPED)\\b(?![=:]\\s*0\\b)");
    static final Pattern P2 = Pattern.compile("\\b(LOW|NOTE|NOTES|CHANGED|COMPATIBLE|UNLIKELY|INFO|DEPRECATED)\\b(?![=:]\\s*0\\b)");
    static final Pattern HEADING = Pattern.compile("[A-Z][A-Z0-9 &/()→⇢,._'-]{2,}(?:\\s*\\(.*\\))?:?");
    /** A finding code such as CALL_WITHOUT_TIMEOUT. */
    static final Pattern CODE = Pattern.compile("\\b[A-Z][A-Z0-9]+(?:_[A-Z0-9]+)+\\b");
    /** Three or more name=number pairs on a line: a summary. */
    static final Pattern COUNTS = Pattern.compile("(?:\\b[A-Za-z_-]+=\\d+\\b.*){3,}");
    /** File references such as svc/src/main/java/a/B.java:12, k8s/app.yaml or Dockerfile. */
    static final Pattern FILE_REF = Pattern.compile("(?<![\\w/.-])((?:[\\w.-]+/)*(?:[\\w.-]+\\.(?:java|kt|properties|ya?ml|xml|gradle|kts|sql|json|log|env)|Dockerfile[\\w.-]*|Containerfile[\\w.-]*))(?=[:\\s),;]|$)");

    static int estimate(String s) { return (s.length() + 3) / 4; }

    private static final class Block {
        final List<String> lines = new ArrayList<>();
        int priority;          // 0 never removed … 3 removed first
        boolean structural;    // headings, banners, counts, blank lines, closing note: kept
        String why;            // set by since(): why the block was left out
        int size() { int n = 0; for (String l : lines) n += l.length() + 1; return n; }
    }

    // ------------------------------------------------------------------ token budget

    static String apply(String text, int tokens) {
        if (tokens <= 0 || estimate(text) <= tokens) return text;
        List<Block> blocks = blocks(text);
        List<Integer> order = new ArrayList<>();   // lowest priority first, later blocks before earlier ones
        for (int p = 3; p >= 1; p--) for (int i = blocks.size() - 1; i >= 0; i--) if (!blocks.get(i).structural && blocks.get(i).priority == p) order.add(i);
        boolean[] removed = new boolean[blocks.size()];
        int removedCount = 0, k = 0;
        boolean nl = text.endsWith("\n");
        String r = rebuild(blocks, removed, nl);
        while (estimate(r) > tokens && k < order.size()) {
            int need = r.length() - tokens * 4, freed = 0;
            while (k < order.size() && freed < need) { int i = order.get(k++); removed[i] = true; removedCount++; freed += blocks.get(i).size(); }
            r = rebuild(blocks, removed, nl);
        }
        int used = estimate(r);
        String tail = "budget: ~" + used + " of " + tokens + " tokens (estimate: characters/4); " + removedCount + " lower-priority item(s) omitted"
                + (used > tokens ? "; what remains reports problems and is not cut" : "")
                + ". Full output: rerun without --budget, or with --json.";
        return r + (r.isEmpty() || r.endsWith("\n") ? "" : "\n") + tail;
    }

    // ------------------------------------------------------------------ change-based view

    /**
     * Leaves out blocks whose file references all point to files that did not change. Blocks without a file reference
     * (summaries, cross-cutting findings) are kept, so a finding is never hidden for lack of a path, and so is every
     * defect, mismatch or contradiction: a client that did not change can be broken by a server endpoint that was renamed
     * or deleted, and its finding then names only the unchanged client. The analysis itself
     * still covers every file: a change in one service can break a caller that did not change, and that caller's finding
     * names the changed file too.
     */
    static String since(String text, Set<String> changed, int unchanged, List<String> removedFiles) {
        List<Block> blocks = blocks(text);
        boolean[] removed = new boolean[blocks.size()];
        int n = 0, problems = 0;
        for (int i = 0; i < blocks.size(); i++) {
            Block b = blocks.get(i);
            if (b.structural) continue;
            if (b.priority == 0) { problems++; continue; }
            Matcher m = FILE_REF.matcher(String.join("\n", b.lines));
            boolean any = false, touched = false;
            while (m.find()) {
                any = true;
                if (changed.contains(m.group(1))) { touched = true; break; }
            }
            if (any && !touched) { removed[i] = true; b.why = "only unchanged files"; n++; }
        }
        String r = rebuild(blocks, removed, text.endsWith("\n"));
        String tail = "since: " + changed.size() + " changed or new file(s), " + unchanged + " unchanged"
                + (removedFiles.isEmpty() ? "" : ", " + removedFiles.size() + " deleted (" + Redactor.shorten(String.join(", ", removedFiles), 200) + ")")
                + "; " + n + " item(s) that reference only unchanged files omitted"
                + (problems > 0 ? ", " + problems + " problem item(s) kept wherever they are" : "") + ". The analysis covered every file. Full output: rerun without --since.";
        return r + (r.isEmpty() || r.endsWith("\n") ? "" : "\n") + tail;
    }

    // ------------------------------------------------------------------ blocks

    private static List<Block> blocks(String text) {
        String[] all = text.split("\\r?\\n", -1);
        if (all.length > 0 && all[all.length - 1].isEmpty()) all = java.util.Arrays.copyOf(all, all.length - 1);
        List<Block> blocks = new ArrayList<>();
        Block cur = null;
        int top = Integer.MAX_VALUE;
        for (String l : all) if (!l.isBlank()) top = Math.min(top, indent(l));
        for (int i = 0; i < all.length; i++) {
            String l = all[i];
            int ind = l.isBlank() ? -1 : indent(l);
            boolean heading = ind == top && HEADING.matcher(l.strip()).matches();
            boolean banner = i < 3 || l.startsWith("GUARDIAN ") || ind == top && COUNTS.matcher(l).find();
            if (l.isBlank() || heading || banner) {
                Block b = new Block();
                b.lines.add(l);
                b.structural = true;
                blocks.add(b);
                cur = b;
                continue;
            }
            if (cur == null || cur.structural || ind <= indent(cur.lines.get(0))) {
                cur = new Block();
                blocks.add(cur);
            }
            cur.lines.add(l);
        }
        for (int i = blocks.size() - 1; i >= 0; i--) {   // a closing top-level paragraph (scope note) is kept
            Block b = blocks.get(i);
            int t = top;
            if (b.structural || b.lines.stream().anyMatch(l -> indent(l) != t)) break;
            b.structural = true;
        }
        for (Block b : blocks) if (!b.structural) b.priority = priority(String.join("\n", b.lines));
        return blocks;
    }

    /** The report without the removed blocks: one notice per run of removed blocks; blank lines inside a run are absorbed. */
    private static String rebuild(List<Block> blocks, boolean[] removed, boolean trailingNewline) {
        StringBuilder out = new StringBuilder();
        Map<String, Integer> run = new LinkedHashMap<>(), codes = new LinkedHashMap<>();
        String runPad = "  ";
        for (int i = 0; i < blocks.size(); i++) {
            Block b = blocks.get(i);
            if (removed[i]) {
                if (run.isEmpty()) runPad = pad(blocks, i);
                run.merge(b.why != null ? b.why : label(b.priority), 1, Integer::sum);
                if (b.priority < 3) { Matcher m = CODE.matcher(b.lines.get(0)); if (m.find()) codes.merge(m.group(), 1, Integer::sum); }
                continue;
            }
            if (!run.isEmpty() && b.structural && b.lines.get(0).isBlank()) {
                int j = i + 1;
                while (j < blocks.size() && blocks.get(j).structural && blocks.get(j).lines.get(0).isBlank()) j++;
                if (j < blocks.size() && removed[j]) continue;   // the run goes on after the blank line
            }
            if (!run.isEmpty()) { out.append(notice(run, codes, runPad)).append('\n'); run.clear(); codes.clear(); }
            for (String l : b.lines) out.append(l).append('\n');
        }
        if (!run.isEmpty()) out.append(notice(run, codes, runPad)).append('\n');
        String r = out.toString();
        return r.endsWith("\n") && !trailingNewline ? r.substring(0, r.length() - 1) : r;
    }

    private static String pad(List<Block> blocks, int i) {
        for (String l : blocks.get(i).lines) if (!l.isBlank()) return " ".repeat(Math.max(2, Math.min(indent(l), 4)));
        return "  ";
    }

    private static String label(int p) { return switch (p) { case 1 -> "medium/unverified"; case 2 -> "low/note"; default -> "OK/inventory"; }; }

    private static String notice(Map<String, Integer> run, Map<String, Integer> codes, String pad) {
        List<String> parts = new ArrayList<>(), cs = new ArrayList<>();
        int n = 0;
        for (Map.Entry<String, Integer> e : run.entrySet()) { parts.add(e.getValue() + " " + e.getKey()); n += e.getValue(); }
        for (Map.Entry<String, Integer> e : codes.entrySet()) if (cs.size() < 12) cs.add(e.getKey() + "×" + e.getValue());
        return pad + "… " + n + " item(s) omitted (" + String.join(", ", parts) + ")"
                + (cs.isEmpty() ? "" : "; codes: " + String.join(", ", cs) + (codes.size() > 12 ? ", …" : ""));
    }

    private static int priority(String block) {
        if (P0.matcher(block).find()) return 0;
        if (P1.matcher(block).find()) return 1;
        if (P2.matcher(block).find()) return 2;
        return 3;
    }

    static int indent(String l) {
        int i = 0;
        while (i < l.length() && (l.charAt(i) == ' ' || l.charAt(i) == '\t')) i++;
        return i;
    }

    static int parse(String v) {
        String s = v.strip().toLowerCase(Locale.ROOT);
        try {
            long n = s.endsWith("k") ? Long.parseLong(s.substring(0, s.length() - 1)) * 1000 : Long.parseLong(s);
            if (n < 200 || n > 10_000_000) throw new IllegalArgumentException("--budget must be between 200 and 10000000 tokens");
            return (int) n;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("--budget needs a number of tokens, for example 4000 or 4k");
        }
    }
}
