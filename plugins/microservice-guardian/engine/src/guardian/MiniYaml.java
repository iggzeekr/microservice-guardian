package guardian;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small, line-aware YAML reader for configuration and Compose files: block maps and lists, scalars,
 * quoted strings, simple flow lists, block scalars and comments. Anchors, tags and complex flow
 * collections are read as plain text. Only the first document of a multi-document file is read
 * unless {@link #parseAll} is used.
 */
final class MiniYaml {

    static final class Node {
        Map<String, Node> map;
        List<Node> list;
        String scalar;
        int line;

        boolean isMap() { return map != null; }
        boolean isList() { return list != null; }

        Node get(String key) { return map == null ? null : map.get(key); }

        Node path(String... keys) {
            Node n = this;
            for (String k : keys) {
                if (n == null) return null;
                n = n.get(k);
            }
            return n;
        }

        String str() { return scalar; }

        String str(String key) {
            Node n = get(key);
            return n == null ? null : n.scalar;
        }
    }

    /** One flattened leaf: dotted key (list items as [i]), value and 1-based line. */
    record Entry(String key, String value, int line) {}

    private record Line(int indent, String text, int no) {}

    private final List<Line> lines = new ArrayList<>();
    private int pos;

    private MiniYaml() {}

    static Node parse(String text) {
        List<Node> docs = parseAll(text);
        return docs.isEmpty() ? new Node() : docs.get(0);
    }

    /** Every document of a multi-document file, separated by {@code ---}. */
    static List<Node> parseAll(String text) {
        List<Node> docs = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        int startLine = 1, lineNo = 0;
        for (String raw : text.split("\r?\n", -1)) {
            lineNo++;
            if (raw.startsWith("---")) {
                docs.add(parseDoc(cur.toString(), startLine));
                cur.setLength(0);
                startLine = lineNo + 1;
                continue;
            }
            cur.append(raw).append('\n');
        }
        docs.add(parseDoc(cur.toString(), startLine));
        docs.removeIf(d -> d.map == null && d.list == null && d.scalar == null);
        return docs;
    }

    private static Node parseDoc(String text, int firstLine) {
        MiniYaml y = new MiniYaml();
        int no = firstLine - 1;
        for (String raw : text.split("\n", -1)) {
            no++;
            String noTab = raw.replace("\t", "    ");
            String t = stripComment(noTab).stripTrailing();
            if (t.isBlank() || t.strip().equals("...")) {
                y.lines.add(new Line(-1, "", no)); // kept for block scalars
                continue;
            }
            int ind = 0;
            while (ind < t.length() && t.charAt(ind) == ' ') ind++;
            y.lines.add(new Line(ind, t.substring(ind), no));
        }
        y.skipBlank();
        if (y.pos >= y.lines.size()) return new Node();
        return y.block(y.lines.get(y.pos).indent);
    }

    private void skipBlank() {
        while (pos < lines.size() && lines.get(pos).indent < 0) pos++;
    }

    private Node block(int ind) {
        skipBlank();
        Line l = lines.get(pos);
        return isItem(l.text) ? list(ind) : map(ind);
    }

    private static boolean isItem(String t) { return t.equals("-") || t.startsWith("- "); }

    private Node map(int ind) {
        Node n = new Node();
        n.map = new LinkedHashMap<>();
        n.line = lines.get(pos).no;
        while (true) {
            skipBlank();
            if (pos >= lines.size()) break;
            Line l = lines.get(pos);
            if (l.indent != ind || isItem(l.text)) break;
            int sep = keySep(l.text);
            if (sep < 0) { pos++; continue; } // not a key: tolerate and move on
            String key = unquote(l.text.substring(0, sep).strip());
            String rest = l.text.substring(Math.min(l.text.length(), sep + 1)).strip();
            pos++;
            Node child = value(rest, ind, l.no);
            n.map.putIfAbsent(key, child);
        }
        return n;
    }

    private Node list(int ind) {
        Node n = new Node();
        n.list = new ArrayList<>();
        n.line = lines.get(pos).no;
        while (true) {
            skipBlank();
            if (pos >= lines.size()) break;
            Line l = lines.get(pos);
            if (l.indent != ind || !isItem(l.text)) break;
            String content = l.text.length() > 1 ? l.text.substring(1) : "";
            int lead = 1;
            while (lead - 1 < content.length() && content.charAt(lead - 1) == ' ') lead++;
            content = content.strip();
            if (content.isEmpty()) {
                pos++;
                skipBlank();
                if (pos < lines.size() && lines.get(pos).indent > ind) n.list.add(block(lines.get(pos).indent));
                else n.list.add(scalarNode(null, l.no));
            } else if (!content.startsWith("\"") && !content.startsWith("'") && keySep(content) >= 0) {
                // "- key: value" starts a map whose keys sit at the column of "key"
                lines.set(pos, new Line(ind + lead, content, l.no));
                n.list.add(map(ind + lead));
            } else {
                pos++;
                n.list.add(value(content, ind, l.no));
            }
        }
        return n;
    }

    private Node value(String rest, int ind, int lineNo) {
        if (rest.isEmpty()) {
            skipBlank();
            if (pos < lines.size()) {
                Line next = lines.get(pos);
                if (next.indent > ind) return block(next.indent);
                if (next.indent == ind && isItem(next.text)) return list(ind); // compose style: list at key indent
            }
            return scalarNode(null, lineNo);
        }
        if (rest.startsWith("|") || rest.startsWith(">")) {
            StringBuilder b = new StringBuilder();
            while (pos < lines.size()) {
                Line x = lines.get(pos);
                if (x.indent >= 0 && x.indent <= ind) break;
                if (b.length() > 0) b.append(rest.startsWith("|") ? "\n" : " ");
                b.append(x.text);
                pos++;
            }
            return scalarNode(b.toString().strip(), lineNo);
        }
        if (rest.startsWith("[") && rest.endsWith("]")) {
            Node n = new Node();
            n.list = new ArrayList<>();
            n.line = lineNo;
            String inner = rest.substring(1, rest.length() - 1).strip();
            if (!inner.isEmpty()) for (String p : SpringModel.splitTop(inner, ',')) n.list.add(scalarNode(unquote(p.strip()), lineNo));
            return n;
        }
        if (rest.startsWith("{") && rest.endsWith("}")) {
            Node n = new Node();
            n.map = new LinkedHashMap<>();
            n.line = lineNo;
            String inner = rest.substring(1, rest.length() - 1).strip();
            if (!inner.isEmpty()) {
                for (String p : SpringModel.splitTop(inner, ',')) {
                    int c = keySep(p.strip());
                    if (c < 0) continue;
                    String s = p.strip();
                    n.map.put(unquote(s.substring(0, c).strip()), scalarNode(unquote(s.substring(c + 1).strip()), lineNo));
                }
            }
            return n;
        }
        return scalarNode(unquote(rest), lineNo);
    }

    private static Node scalarNode(String v, int line) {
        Node n = new Node();
        n.scalar = v;
        n.line = line;
        return n;
    }

    /** Index of the ':' that ends a mapping key, or -1. Respects quotes; "a:b" (no space) is not a key. */
    static int keySep(String t) {
        char q = 0;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (q != 0) {
                if (c == q) q = 0;
                continue;
            }
            if ((c == '"' || c == '\'') && i == 0) { q = c; continue; }
            if (c == ':' && (i + 1 == t.length() || t.charAt(i + 1) == ' ')) return i;
        }
        return -1;
    }

    private static String stripComment(String s) {
        char q = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (q != 0) {
                if (c == q) q = 0;
                continue;
            }
            if (c == '"' || c == '\'') {
                if (i == 0 || " :-[{,".indexOf(s.charAt(i - 1)) >= 0) q = c;
                continue;
            }
            if (c == '#' && (i == 0 || Character.isWhitespace(s.charAt(i - 1)))) return s.substring(0, i);
        }
        return s;
    }

    static String unquote(String s) {
        if (s == null) return null;
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) return s.substring(1, s.length() - 1);
        return s;
    }

    static List<Entry> flatten(Node n) {
        List<Entry> out = new ArrayList<>();
        flatten(n, "", out);
        return out;
    }

    private static void flatten(Node n, String prefix, List<Entry> out) {
        if (n == null) return;
        if (n.map != null) {
            for (Map.Entry<String, Node> e : n.map.entrySet()) flatten(e.getValue(), prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey(), out);
        } else if (n.list != null) {
            for (int i = 0; i < n.list.size(); i++) flatten(n.list.get(i), prefix + "[" + i + "]", out);
        } else if (n.scalar != null) {
            out.add(new Entry(prefix, n.scalar, n.line));
        }
    }

    /** Scalars of a list node, or the single scalar; empty when absent. */
    static List<Node> items(Node n) {
        if (n == null) return List.of();
        if (n.list != null) return n.list;
        return List.of(n);
    }
}
