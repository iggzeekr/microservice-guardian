package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Finds a literal in sources and config and says whether each hit is a declaration, real code, config, a string or a comment. */
final class Verify {
    static final int MAX_FILES = 3000, MAX_PRINT = 40;
    static final long MAX_BYTES = 2_000_000;
    static final List<String> KINDS = List.of("DECLARATION", "MAPPING", "CODE", "IMPORT", "CONFIG", "STRING", "COMMENT", "PARTIAL");
    static final Set<String> KEYWORDS = Set.of("return", "new", "throw", "else", "case", "yield", "assert", "if", "while", "for", "switch",
            "import", "package", "this", "super", "await", "catch", "do", "try");
    static final Pattern MAPPING_ANN = Pattern.compile("@(?:\\w+Mapping|\\w+Exchange|FeignClient)\\b");

    record Hit(String file, int line, String kind, String text) {
        String loc() { return file + ":" + line; }
    }

    /** One scanned text file; the lexical classification is computed on first use. */
    static final class Source {
        final String rel, lowerName, text;
        final boolean javaLike;
        private byte[] kinds;
        private String code;
        private int[] starts;

        Source(String rel, String lowerName, String text) {
            this.rel = rel;
            this.lowerName = lowerName;
            this.text = text;
            this.javaLike = javaLike(lowerName);
        }

        byte[] kinds() {
            if (kinds == null) kinds = javaLike ? Lexer.classify(text) : Lexer.classifyConfig(text, lowerName);
            return kinds;
        }

        String code() {
            if (code == null) code = Lexer.stripComments(text, kinds());
            return code;
        }

        int[] starts() {
            if (starts == null) starts = Lexer.lineStarts(text);
            return starts;
        }
    }

    /** Every wanted file of a scan, read once, so many literals can be checked without re-reading the tree. */
    static final class Corpus {
        final List<Source> sources = new ArrayList<>();
        int scanned, skipped;
        boolean capped;

        boolean hasJava() {
            for (Source s : sources) if (s.lowerName.endsWith(".java") || s.lowerName.endsWith(".kt")) return true;
            return false;
        }

        static Corpus load(Path root, Charset fallback, long deadlineNanos) throws IOException {
            Corpus c = new Corpus();
            TextFiles.Scan scan = TextFiles.scan(root, Verify::wanted, true, MAX_FILES);
            c.capped = scan.capped();
            for (Path p : scan.files()) {
                if (deadlineNanos > 0 && System.nanoTime() > deadlineNanos) { c.capped = true; break; }
                long size;
                try { size = Files.size(p); } catch (IOException e) { c.skipped++; continue; }
                if (size > MAX_BYTES) { c.skipped++; continue; }
                String text;
                try { text = TextFiles.readAll(p, fallback); } catch (IOException e) { c.skipped++; continue; }
                c.scanned++;
                c.sources.add(new Source(TextFiles.rel(root, p), p.getFileName().toString().toLowerCase(Locale.ROOT), text));
            }
            return c;
        }
    }

    /** The outcome of looking up one literal. */
    static final class Result {
        final String needle;
        final List<Hit> hits = new ArrayList<>();
        final Map<String, Integer> counts = new LinkedHashMap<>();
        String verdict;
        int scanned, skipped;
        boolean capped;

        Result(String needle) {
            this.needle = needle;
            for (String k : KINDS) counts.put(k, 0);
        }

        int count(String kind) { return counts.getOrDefault(kind, 0); }

        List<Hit> of(String kind) {
            List<Hit> r = new ArrayList<>();
            for (Hit h : hits) if (h.kind().equals(kind)) r.add(h);
            return r;
        }
    }

    private Verify() {}

    static boolean wanted(String n) {
        return n.endsWith(".java") || n.endsWith(".kt") || n.endsWith(".kts") || n.endsWith(".groovy") || n.endsWith(".gradle")
                || n.endsWith(".xml") || n.endsWith(".yml") || n.endsWith(".yaml") || n.endsWith(".properties") || n.endsWith(".sql")
                || (n.endsWith(".json") && !n.equals("package-lock.json"));
    }

    static boolean javaLike(String n) {
        return n.endsWith(".java") || n.endsWith(".kt") || n.endsWith(".kts") || n.endsWith(".groovy") || n.endsWith(".gradle");
    }

    static Result analyze(Corpus corpus, String needle) {
        if (needle.isBlank() || needle.length() > 300) throw new IllegalArgumentException("literal must be 1..300 characters");
        boolean ident = needle.matches("[A-Za-z_$][\\w$]*");
        String q = Pattern.quote(needle);
        Pattern typeDecl = Pattern.compile("\\b(?:class|interface|enum|record|object)\\s+" + q + "\\b|@interface\\s+" + q + "\\b");
        Pattern methodDecl = Pattern.compile("^\\s*(?:@\\w+(?:\\([^)]*\\))?\\s+)*(?:(?:public|protected|private|static|final|abstract|default|synchronized|native|override|suspend|open|internal|inline)\\s+)*"
                + "(?:<[^>]*>\\s+)?(?:fun\\s+(?:<[^>]*>\\s*)?|[\\w$.]+(?:<.*>)?(?:\\[\\])*\\s+)" + q + "\\s*\\(");
        Pattern fieldDecl = Pattern.compile("^\\s*(?:@\\w+(?:\\([^)]*\\))?\\s+)*(?:(?:public|protected|private|static|final|volatile|transient|const|lateinit|override)\\s+)*"
                + "(?:(?:val|var)\\s+|[\\w$.]+(?:<.*>)?(?:\\[\\])*\\s+)" + q + "\\s*(?:=|;|:|,|\\))");
        Result r = new Result(needle);
        r.scanned = corpus.scanned;
        r.skipped = corpus.skipped;
        for (Source src : corpus.sources) {
            String text = src.text;
            if (text.indexOf(needle) < 0) continue;
            byte[] kinds = src.kinds();
            String code = src.code();
            int[] starts = src.starts();
            int from = 0, idx;
            while ((idx = text.indexOf(needle, from)) >= 0) {
                int line = Lexer.lineOf(starts, idx);
                from = line < starts.length ? Math.max(starts[line], idx + needle.length()) : text.length();
                String lineText = Lexer.lineText(text, starts, line);
                String codeLine = Lexer.lineText(code, starts, line);
                String kind;
                boolean partial = ident && ((idx > 0 && Character.isJavaIdentifierPart(text.charAt(idx - 1)))
                        || (idx + needle.length() < text.length() && Character.isJavaIdentifierPart(text.charAt(idx + needle.length()))));
                if (kinds[idx] == Lexer.COMMENT) kind = "COMMENT";
                else if (partial) kind = "PARTIAL";
                else if (!src.javaLike) kind = "CONFIG";
                else if (kinds[idx] == Lexer.STRING) kind = MAPPING_ANN.matcher(codeLine).find() ? "MAPPING" : "STRING";
                else {
                    String t = codeLine.strip();
                    String firstWord = t.split("[^\\w]", 2)[0];
                    if (t.startsWith("import ") || t.startsWith("package ")) kind = "IMPORT";
                    else if (ident && !KEYWORDS.contains(firstWord)
                            && (typeDecl.matcher(codeLine).find() || methodDecl.matcher(codeLine).find() || fieldDecl.matcher(codeLine).find())) kind = "DECLARATION";
                    else kind = "CODE";
                }
                r.counts.merge(kind, 1, Integer::sum);
                r.hits.add(new Hit(src.rel, line, kind, Redactor.shorten(lineText.strip(), 300)));
            }
        }
        r.hits.sort(Comparator.comparingInt(h -> KINDS.indexOf(h.kind())));
        if (r.count("DECLARATION") > 0) r.verdict = "DECLARED";
        else if (r.count("MAPPING") > 0) r.verdict = "FOUND_IN_MAPPING_ANNOTATION";
        else if (r.count("CODE") + r.count("IMPORT") > 0) r.verdict = "REFERENCED_NO_DECLARATION_IN_SCAN";
        else if (r.count("CONFIG") > 0) r.verdict = "FOUND_IN_CONFIG";
        else if (r.count("STRING") + r.count("COMMENT") > 0) r.verdict = "ONLY_IN_STRINGS_OR_COMMENTS";
        else if (r.count("PARTIAL") > 0) r.verdict = "ONLY_PARTIAL_IDENTIFIER_MATCHES";
        else r.verdict = "NOT_FOUND_IN_SCAN";
        r.capped = corpus.capped || r.hits.size() > MAX_PRINT;
        return r;
    }

    static int run(Path root, String needle, Charset fallback, boolean json, PrintStream out) throws IOException {
        if (needle.isBlank() || needle.length() > 300) throw new IllegalArgumentException("literal must be 1..300 characters");
        Result r = analyze(Corpus.load(root, fallback, 0), needle);
        int total = r.hits.size();
        if (json) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("engine", "microservice-guardian " + Guardian.VERSION);
            m.put("kind", "literal-verification");
            m.put("verdict", r.verdict);
            m.put("counts", r.counts);
            m.put("scanned", r.scanned);
            m.put("skipped", r.skipped);
            m.put("capped", r.capped);
            List<Object> hl = new ArrayList<>();
            for (Hit h : r.hits.subList(0, Math.min(MAX_PRINT, total))) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("location", h.loc());
                x.put("kind", h.kind());
                x.put("line", h.text());
                hl.add(x);
            }
            m.put("hits", hl);
            m.put("note", NOTE);
            out.println(Json.write(m));
            return 0;
        }
        out.printf("%s | matches=%d declarations=%d mapping=%d code=%d imports=%d config=%d strings=%d comments=%d partial=%d scanned=%d skipped=%d capped=%s%n",
                r.verdict, total, r.count("DECLARATION"), r.count("MAPPING"), r.count("CODE"), r.count("IMPORT"), r.count("CONFIG"),
                r.count("STRING"), r.count("COMMENT"), r.count("PARTIAL"), r.scanned, r.skipped, r.capped);
        for (Hit h : r.hits.subList(0, Math.min(MAX_PRINT, total))) out.printf("  %-11s %s | %s%n", h.kind(), h.loc(), h.text());
        if (total > MAX_PRINT) out.println("  … " + (total - MAX_PRINT) + " more hits not printed");
        out.println(NOTE);
        return 0;
    }

    static final String NOTE = "Lexical check: no type resolution, overloads, inheritance or classpath. REFERENCED_NO_DECLARATION_IN_SCAN may come from a "
            + "dependency (check pom.xml / classpath or the spring-tools MCP server). NOT_FOUND_IN_SCAN is inconclusive outside the scanned files "
            + "(build output under target/, build/ and out/ is skipped).";
}
