package guardian;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Masks common secrets and personal data before text leaves the engine.
 * Checksums (Luhn, IBAN mod-97, TCKN) keep ordinary IDs and timestamps readable.
 * This is a safety net, not a complete DLP system.
 */
final class Redactor {
    private static final String SECRET_KEY =
            "[\\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|credentials?|cookie|session[_-]?id|access[_-]?key|account[_-]?key|shared[_-]?access[_-]?key|private[_-]?key)"
            + "|authorization|proxy-authorization|customer[_-]?(?:id|no|name|number)|musteri[_-]?(?:no|id|adi)"
            + "|iban|tckn|tc[_-]?kimlik(?:[_-]?no)?|card[_-]?(?:no|number)|cvv|cvc";
    private static final Pattern KEY_NAME = Pattern.compile("(?i)(?:" + SECRET_KEY + ")");
    private static final Pattern PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)");
    private static final Pattern URL_CRED = Pattern.compile("(?i)\\b([a-z][a-z0-9+.-]*://[^\\s:/@]+:)[^\\s@/]+@");
    private static final Pattern KEYED = Pattern.compile("(?i)(?<![\\w.-])([\"']?(?:" + SECRET_KEY + ")[\"']?\\s*[:=]\\s*)(?!\\[(?:REDACTED|EMAIL|JWT|CARD|IBAN|TCKN|PRIVATE_KEY)\\])"
            + "(?:\"[^\"]*\"|'[^']*'|(?:Bearer|Basic|Digest)\\s+[^\\s,;\"']+|[^\\s,;&\"'}\\]]+)");
    /** Well-known token formats, recognised by prefix and length even without a key name in front. */
    private static final Pattern TOKEN = Pattern.compile("\\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|xox[abprs]-[A-Za-z0-9-]{10,}"
            + "|AIza[0-9A-Za-z_-]{35}|(?:sk|rk|pk)_live_[0-9A-Za-z]{16,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})\\b");
    private static final Pattern BEARER = Pattern.compile("(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{8,}");
    private static final Pattern JWT = Pattern.compile("\\beyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]+");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern IBAN = Pattern.compile("\\b[A-Z]{2}\\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\\b");
    private static final Pattern TCKN = Pattern.compile("(?<![\\d.])[1-9]\\d{10}(?![\\d.])");
    private static final Pattern CARD = Pattern.compile("(?<![\\d.-])[2-6](?:[ -]?\\d){12,18}(?!\\d)");

    private Redactor() {}

    static String clean(String s) {
        if (s == null || s.isEmpty()) return s;
        s = PRIVATE_KEY.matcher(s).replaceAll("[PRIVATE_KEY]");
        s = URL_CRED.matcher(s).replaceAll("$1[REDACTED]@");
        s = KEYED.matcher(s).replaceAll(m -> Matcher.quoteReplacement(m.group(1)) + "[REDACTED]");
        s = TOKEN.matcher(s).replaceAll("[REDACTED]");
        s = BEARER.matcher(s).replaceAll("$1 [REDACTED]");
        s = JWT.matcher(s).replaceAll("[JWT]");
        s = EMAIL.matcher(s).replaceAll("[EMAIL]");
        s = IBAN.matcher(s).replaceAll(m -> ibanValid(m.group()) ? "[IBAN]" : Matcher.quoteReplacement(m.group()));
        s = TCKN.matcher(s).replaceAll(m -> tcknValid(m.group()) ? "[TCKN]" : m.group());
        s = CARD.matcher(s).replaceAll(m -> luhn(m.group()) ? "[CARD]" : m.group());
        return s;
    }

    static String shorten(String s, int max) {
        s = clean(s);
        if (s == null) return null;
        return s.length() > max ? s.substring(0, max) + " … [truncated]" : s;
    }

    /** True when a (flattened) JSON key names a secret or personal field. */
    static boolean isSecretKey(String key) {
        return KEY_NAME.matcher(key.substring(key.lastIndexOf('.') + 1)).matches();
    }

    static boolean luhn(String raw) {
        String d = raw.replaceAll("[ -]", "");
        if (d.length() < 13 || d.length() > 19) return false;
        int sum = 0;
        boolean dbl = false;
        for (int i = d.length() - 1; i >= 0; i--) {
            int x = d.charAt(i) - '0';
            if (dbl) { x *= 2; if (x > 9) x -= 9; }
            sum += x;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }

    static boolean tcknValid(String t) {
        int[] d = new int[11];
        for (int i = 0; i < 11; i++) d[i] = t.charAt(i) - '0';
        int odd = d[0] + d[2] + d[4] + d[6] + d[8];
        int even = d[1] + d[3] + d[5] + d[7];
        int d10 = ((odd * 7 - even) % 10 + 10) % 10;
        int sum = 0;
        for (int i = 0; i < 10; i++) sum += d[i];
        return d[9] == d10 && d[10] == sum % 10;
    }

    static boolean ibanValid(String raw) {
        String s = raw.replace(" ", "");
        if (s.length() < 15 || s.length() > 34) return false;
        String r = s.substring(4) + s.substring(0, 4);
        int mod = 0;
        for (int i = 0; i < r.length(); i++) {
            char c = r.charAt(i);
            int v;
            if (Character.isDigit(c)) v = c - '0';
            else if (c >= 'A' && c <= 'Z') v = c - 'A' + 10;
            else return false;
            mod = v >= 10 ? (mod * 100 + v) % 97 : (mod * 10 + v) % 97;
        }
        return mod == 1;
    }
}
