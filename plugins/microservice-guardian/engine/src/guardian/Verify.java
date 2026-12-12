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

    record Hit(String loc, String kind, String text) {}

    private Verify() {}

    static boolean wanted(String n) {
        return n.endsWith(".java") || n.endsWith(".kt") || n.endsWith(".kts") || n.endsWith(".groovy") || n.endsWith(".gradle")
                || n.endsWith(".xml") || n.endsWith(".yml") || n.endsWith(".yaml") || n.endsWith(".properties") || n.endsWith(".sql")
                || (n.endsWith(".json") && !n.equals("package-lock.json"));
    }

    static boolean javaLike(String n) {
        return n.endsWith(".java") || n.endsWith(".kt") || n.endsWith(".kts") || n.endsWith(".groovy") || n.endsWith(".gradle");
    }

    static int run(Path root, String needle, Charset fallback, boolean json, PrintStream out) throws IOException {
        if (needle.isBlank() || needle.length() > 300) throw new IllegalArgumentException("literal must be 1..300 characters");
        boolean ident = needle.matches("[A-Za-z_$][\\w$]*");
        String q = Pattern.quote(needle);
        Pattern typeDecl = Pattern.compile("\\b(?:class|interface|enum|record|object)\\s+" + q + "\\b|@interface\\s+" + q + "\\b");
        Pattern methodDecl = Pattern.compile("^\\s*(?:@\\w+(?:\\([^)]*\\))?\\s+)*(?:(?:public|protected|private|static|final|abstract|default|synchronized|native|override|suspend|open|internal|inline)\\s+)*"
                + "(?:<[^>]*>\\s+)?(?:fun\\s+(?:<[^>]*>\\s*)?|[\\w$.]+(?:<.*>)?(?:\\[\\])*\\s+)" + q + "\\s*\\(");
        Pattern fieldDecl = Pattern.compile("^\\s*(?:@\\w+(?:\\([^)]*\\))?\\s+)*(?:(?:public|protected|private|static|final|volatile|transient|const|lateinit|override)\\s+)*"
                + "(?:(?:val|var)\\s+|[\\w$.]+(?:<.*>)?(?:\\[\\])*\\s+)" + q + "\\s*(?:=|;|:|,|\\))");

        TextFiles.Scan scan = TextFiles.scan(root, Verify::wanted, true, MAX_FILES);
        List<Hit> hits = new ArrayList<>();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String k : KINDS) counts.put(k, 0);
        int scanned = 0, skipped = 0;
        for (Path p : scan.files()) {
            if (Files.size(p) > MAX_BYTES) { skipped++; continue; }
            String text;
            try { text = TextFiles.readAll(p, fallback); } catch (IOException e) { skipped++; continue; }
            scanned++;
            String rel = TextFiles.rel(root, p);
            if (text.indexOf(needle) < 0) continue;
            String lower = p.getFileName().toString().toLowerCase(Locale.ROOT);
            boolean jl = javaLike(lower);
            byte[] kinds = jl ? Lexer.classify(text) : Lexer.classifyConfig(text, lower);
            String code = Lexer.stripComments(text, kinds);
            int[] starts = Lexer.lineStarts(text);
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
                else if (!jl) kind = "CONFIG";
                else if (kinds[idx] == Lexer.STRING) kind = MAPPING_ANN.matcher(codeLine).find() ? "MAPPING" : "STRING";
                else {
                    String t = codeLine.strip();
                    String firstWord = t.split("[^\\w]", 2)[0];
                    if (t.startsWith("import ") || t.startsWith("package ")) kind = "IMPORT";
                    else if (ident && !KEYWORDS.contains(firstWord)
                            && (typeDecl.matcher(codeLine).find() || methodDecl.matcher(codeLine).find() || fieldDecl.matcher(codeLine).find())) kind = "DECLARATION";
                    else kind = "CODE";
                }
                counts.merge(kind, 1, Integer::sum);
                hits.add(new Hit(rel + ":" + line, kind, Redactor.shorten(lineText.strip(), 300)));
            }
        }
        hits.sort(Comparator.comparingInt(h -> KINDS.indexOf(h.kind())));
        int total = hits.size();
        String verdict;
        if (counts.get("DECLARATION") > 0) verdict = "DECLARED";
        else if (counts.get("MAPPING") > 0) verdict = "FOUND_IN_MAPPING_ANNOTATION";
        else if (counts.get("CODE") + counts.get("IMPORT") > 0) verdict = "REFERENCED_NO_DECLARATION_IN_SCAN";
        else if (counts.get("CONFIG") > 0) verdict = "FOUND_IN_CONFIG";
        else if (counts.get("STRING") + counts.get("COMMENT") > 0) verdict = "ONLY_IN_STRINGS_OR_COMMENTS";
        else if (counts.get("PARTIAL") > 0) verdict = "ONLY_PARTIAL_IDENTIFIER_MATCHES";
        else verdict = "NOT_FOUND_IN_SCAN";
        boolean capped = scan.capped() || total > MAX_PRINT;

        if (json) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("engine", "microservice-guardian " + Guardian.VERSION);
            m.put("kind", "literal-verification");
            m.put("verdict", verdict);
            m.put("counts", counts);
            m.put("scanned", scanned);
            m.put("skipped", skipped);
            m.put("capped", capped);
            List<Object> hl = new ArrayList<>();
            for (Hit h : hits.subList(0, Math.min(MAX_PRINT, total))) {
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
                verdict, total, counts.get("DECLARATION"), counts.get("MAPPING"), counts.get("CODE"), counts.get("IMPORT"), counts.get("CONFIG"),
                counts.get("STRING"), counts.get("COMMENT"), counts.get("PARTIAL"), scanned, skipped, capped);
        for (Hit h : hits.subList(0, Math.min(MAX_PRINT, total))) out.printf("  %-11s %s | %s%n", h.kind(), h.loc(), h.text());
        if (total > MAX_PRINT) out.println("  … " + (total - MAX_PRINT) + " more hits not printed");
        out.println(NOTE);
        return 0;
    }

    static final String NOTE = "Lexical check: no type resolution, overloads, inheritance or classpath. REFERENCED_NO_DECLARATION_IN_SCAN may come from a "
            + "dependency (check pom.xml / classpath or the spring-tools MCP server). NOT_FOUND_IN_SCAN is inconclusive outside the scanned files "
            + "(build output under target/, build/ and out/ is skipped).";
}
