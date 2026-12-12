package guardian;

import java.util.Arrays;

/** Minimal lexical classification of source text: code, comment or string literal, per character. */
final class Lexer {
    static final byte CODE = 0, COMMENT = 1, STRING = 2;

    private Lexer() {}

    /** Java, Kotlin, Groovy and Gradle style sources. */
    static byte[] classify(String s) {
        int n = s.length();
        byte[] k = new byte[n];
        int i = 0;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '/' && i + 1 < n && s.charAt(i + 1) == '/') {
                while (i < n && s.charAt(i) != '\n') k[i++] = COMMENT;
            } else if (c == '/' && i + 1 < n && s.charAt(i + 1) == '*') {
                int e = s.indexOf("*/", i + 2);
                e = e < 0 ? n : e + 2;
                while (i < e) k[i++] = COMMENT;
            } else if (c == '"' && s.startsWith("\"\"\"", i)) {
                int e = s.indexOf("\"\"\"", i + 3);
                e = e < 0 ? n : e + 3;
                while (i < e) k[i++] = STRING;
            } else if (c == '"' || c == '\'') {
                k[i++] = STRING;
                while (i < n) {
                    char d = s.charAt(i);
                    k[i++] = STRING;
                    if (d == '\\' && i < n) { k[i++] = STRING; continue; }
                    if (d == c || d == '\n') break;
                }
            } else {
                k[i++] = CODE;
            }
        }
        return k;
    }

    /** Configuration and SQL files: only comments are distinguished. */
    static byte[] classifyConfig(String s, String lowerName) {
        int n = s.length();
        byte[] k = new byte[n];
        boolean hash = lowerName.endsWith(".properties") || lowerName.endsWith(".yml") || lowerName.endsWith(".yaml");
        boolean xml = lowerName.endsWith(".xml");
        boolean sql = lowerName.endsWith(".sql");
        int i = 0;
        boolean lineStart = true;
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\n') { lineStart = true; i++; continue; }
            if (lineStart && (c == ' ' || c == '\t')) { i++; continue; }
            boolean comment = (hash && (c == '#' || (lineStart && c == '!' && lowerName.endsWith(".properties"))))
                    || (sql && c == '-' && i + 1 < n && s.charAt(i + 1) == '-');
            if (comment && (lineStart || (hash && i > 0 && Character.isWhitespace(s.charAt(i - 1))) || sql)) {
                while (i < n && s.charAt(i) != '\n') k[i++] = COMMENT;
                continue;
            }
            if ((xml && s.startsWith("<!--", i)) || (sql && s.startsWith("/*", i))) {
                int e = s.indexOf(xml ? "-->" : "*/", i + 2);
                e = e < 0 ? n : e + (xml ? 3 : 2);
                while (i < e) k[i++] = COMMENT;
                continue;
            }
            lineStart = false;
            i++;
        }
        return k;
    }

    /** Replaces comment characters with spaces (newlines kept) so offsets and line numbers stay valid. */
    static String stripComments(String s, byte[] k) {
        char[] a = s.toCharArray();
        for (int i = 0; i < a.length; i++) if (k[i] == COMMENT && a[i] != '\n') a[i] = ' ';
        return new String(a);
    }

    static int[] lineStarts(String s) {
        int[] starts = new int[16];
        int count = 0;
        starts[count++] = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == '\n') {
                if (count == starts.length) starts = Arrays.copyOf(starts, count * 2);
                starts[count++] = i + 1;
            }
        }
        return Arrays.copyOf(starts, count);
    }

    /** 1-based line number of a character offset. */
    static int lineOf(int[] starts, int offset) {
        int r = Arrays.binarySearch(starts, offset);
        return r >= 0 ? r + 1 : -r - 1;
    }

    static String lineText(String s, int[] starts, int line) {
        int a = starts[line - 1];
        int b = line < starts.length ? starts[line] - 1 : s.length();
        if (b > a && s.charAt(b - 1) == '\r') b--;
        return s.substring(a, Math.max(a, b));
    }
}
