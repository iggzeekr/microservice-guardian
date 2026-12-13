package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lexical security review of Java/Spring sources, Spring configuration and build files: Spring Security set-ups that
 * open everything, CORS that Spring rejects or that trusts every origin with credentials, injection-prone calls fed by
 * request parameters, unsafe deserialization and TLS, hard-coded keys, secrets written to logs, identity headers trusted
 * from outside the gateway, exposed actuator endpoints, plain-HTTP repositories and (offline, opt-in) known-vulnerable
 * dependency versions. Comments are ignored; the analysis is per file and per method, not a data-flow engine, so every
 * finding names the line to check, and the absence of a finding is not proof of safety.
 */
final class Security {
    record Finding(String sev, String kind, String code, String where, String message, String evidence, String fix) {}

    /** One Java source: raw text, text without comments, and text without comments and string contents (for structure). */
    record Src(Path path, String rel, String code, String bare, int[] lines, byte[] kinds) {
        /** True when offset starts code, or opens a string literal: text inside strings, text blocks and comments is data, not code. */
        boolean isCode(int off) {
            if (off < 0 || off >= kinds.length) return false;
            if (kinds[off] != Lexer.STRING) return kinds[off] == Lexer.CODE;
            return code.charAt(off) == '"' && (off == 0 || kinds[off - 1] != Lexer.STRING) && !code.startsWith("\"\"\"", off);
        }
        int line(int off) { return Lexer.lineOf(lines, off); }
        String where(int off) { return rel + ":" + line(off); }
        String text(int off) { return Lexer.lineText(code, lines, line(off)).strip(); }
    }

    static final Pattern SECRET_IDENT = Pattern.compile("(?i)\\w*(password|passwd|pwd|secret|token|api_?key|apikey|private_?key|credential|signing_?key|jwt_?key|cvv|pin)\\w*");
    static final Pattern IDENTITY_HEADER = Pattern.compile("(?i)\"(x-(?:user|auth|authenticated|account|customer|tenant|role|roles|forwarded-user|remote-user|principal|email)[\\w-]*)\"");
    static final Pattern REQUEST_PARAM = Pattern.compile("@(RequestParam|PathVariable|RequestHeader|RequestBody|ModelAttribute)\\b(?:\\s*\\([^)]*\\))?\\s+(?:final\\s+)?[\\w.<>\\[\\],? ]+?\\s+(\\w+)\\s*[,)]");

    final Path root;
    final Charset fallback;
    final List<Src> sources = new ArrayList<>();
    final List<Finding> findings = new ArrayList<>();
    final Set<String> notes = new LinkedHashSet<>();
    Infra infra;
    int configFiles, buildFiles;

    private static final Map<String, Pattern> PATTERNS = new java.util.HashMap<>();

    /** Compiled once per regex: most patterns run once per file, and per request parameter inside every handler. */
    static Pattern re(String regex) { return PATTERNS.computeIfAbsent(regex, Pattern::compile); }

    static Pattern re(String regex, int flags) { return PATTERNS.computeIfAbsent(flags + ":" + regex, k -> Pattern.compile(regex, flags)); }

    private Security(Path root, Charset fallback) { this.root = root; this.fallback = fallback; }

    private void add(String sev, String kind, String code, String where, String message, String evidence, String fix) {
        Finding f = new Finding(sev, kind, code, where, message, evidence == null ? null : Redactor.shorten(evidence, 240), fix);
        if (!findings.contains(f)) findings.add(f);
    }

    static Security scan(Path root, Charset fallback, Path advisories) throws IOException {
        Security s = new Security(root, fallback);
        TextFiles.Scan scan = TextFiles.scan(root, n -> n.endsWith(".java"), true, SpringModel.MAX_FILES);
        if (scan.capped()) s.notes.add("file cap reached: only the first " + SpringModel.MAX_FILES + " Java files were reviewed");
        for (Path p : scan.files()) {
            String rel = TextFiles.rel(root, p);
            if (rel.contains("src/test/") || Files.size(p) > 2_000_000) continue;
            String raw = TextFiles.readAll(p, fallback);
            byte[] k = Lexer.classify(raw);
            String code = Lexer.stripComments(raw, k);
            char[] b = code.toCharArray();
            for (int i = 0; i < b.length; i++) if (k[i] == Lexer.STRING && b[i] != '"' && b[i] != '\'' && b[i] != '\n') b[i] = ' ';
            s.sources.add(new Src(p, rel, code, new String(b), Lexer.lineStarts(code), k));
        }
        s.infra = Infra.scan(root, fallback);
        for (Src src : s.sources) {
            s.springSecurity(src);
            s.cors(src);
            s.injection(src);
            s.unsafeApis(src);
            s.hardcoded(src);
            s.logging(src);
        }
        s.identityHeaders();
        s.configuration();
        s.builds(advisories);
        return s;
    }

    /** Next match of m that starts in code (offsets of m are relative to 'base' in the source). */
    static boolean find(Matcher m, Src s, int base) {
        while (m.find()) if (s.isCode(base + m.start())) return true;
        return false;
    }

    static boolean find(Matcher m, Src s) { return find(m, s, 0); }

    // ------------------------------------------------------------------ Spring Security

    private void springSecurity(Src s) {
        String c = s.code;
        Matcher m = re("(?:requestMatchers|antMatchers|mvcMatchers|pathMatchers)\\s*\\(\\s*\"/\\*\\*\"\\s*\\)\\s*\\.\\s*permitAll\\s*\\(|anyRequest\\s*\\(\\s*\\)\\s*\\.\\s*permitAll\\s*\\(|anyExchange\\s*\\(\\s*\\)\\s*\\.\\s*permitAll\\s*\\(").matcher(c);
        while (find(m, s))
            add("HIGH", "RISK", "SEC_PERMIT_ALL", s.where(m.start()), "the security filter chain permits every request (" + m.group().replaceAll("\\s+", "") + "): endpoints not matched earlier in the chain are public",
                    s.text(m.start()), "end the chain with anyRequest().authenticated() and list public paths explicitly");
        if (find(re("\\bcsrf\\s*\\(\\s*(?:\\w+\\s*->\\s*\\w+\\s*\\.\\s*disable\\s*\\(|AbstractHttpConfigurer\\s*::\\s*disable)|\\.csrf\\s*\\(\\s*\\)\\s*\\.\\s*disable\\s*\\(").matcher(c), s)) {
            Matcher d = re("csrf").matcher(c);
            find(d, s);
            boolean stateless = c.contains("SessionCreationPolicy.STATELESS") || c.contains("oauth2ResourceServer") || c.contains("NoOpServerSecurityContextRepository");
            boolean formLogin = find(re("\\bformLogin\\s*\\(").matcher(c), s);
            if (!stateless || formLogin)
                add("MEDIUM", "RISK", "SEC_CSRF_DISABLED", s.where(d.start()), "CSRF protection is disabled" + (formLogin ? " while form login (session cookies) is used" : " and the chain is not declared stateless")
                        + ": a browser that holds the session cookie can be made to send state-changing requests", s.text(d.start()),
                        "keep CSRF enabled for cookie sessions, or make the API stateless (SessionCreationPolicy.STATELESS, bearer tokens)");
        }
        m = re("\\bNoOpPasswordEncoder\\b").matcher(c);
        if (find(m, s)) add("HIGH", "DEFECT", "SEC_PLAINTEXT_PASSWORDS", s.where(m.start()), "NoOpPasswordEncoder stores and compares passwords in plain text", s.text(m.start()), "use PasswordEncoderFactories.createDelegatingPasswordEncoder() or BCryptPasswordEncoder");
        m = re("\"\\{noop}[^\"]*\"").matcher(c);
        if (find(m, s)) add("MEDIUM", "RISK", "SEC_PLAINTEXT_PASSWORDS", s.where(m.start()), "a {noop} password is hard-coded: plain-text credentials in source", "{noop} password (value hidden)", "load users from a store with hashed passwords; keep in-memory users to tests");
        m = re("(?:EndpointRequest\\s*\\.\\s*toAnyEndpoint\\s*\\(\\s*\\)|\"/actuator/\\*\\*\")\\s*\\)\\s*\\.\\s*permitAll").matcher(c);
        if (find(m, s)) add("HIGH", "RISK", "SEC_ACTUATOR_PUBLIC", s.where(m.start()), "every actuator endpoint is public: with env, heapdump, loggers or threaddump exposed this leaks secrets and allows changes", s.text(m.start()),
                "permit only health (and info) publicly: EndpointRequest.to(HealthEndpoint.class)");
        m = re("\\bweb\\s*\\(\\s*\\)\\s*\\.\\s*ignoring\\s*\\(\\s*\\)\\s*\\.\\s*(?:requestMatchers|antMatchers)\\s*\\(\\s*\"/\\*\\*\"").matcher(c);
        if (find(m, s)) add("HIGH", "RISK", "SEC_PERMIT_ALL", s.where(m.start()), "WebSecurityCustomizer ignores /**: Spring Security does not run at all", s.text(m.start()), "remove the ignoring() of /**");
    }

    // ------------------------------------------------------------------ CORS

    private void cors(Src s) {
        String c = s.code;
        Matcher co = re("@CrossOrigin\\s*\\(([^)]*)\\)").matcher(c);
        while (find(co, s)) {
            String a = co.group(1);
            boolean cred = a.matches("(?s).*allowCredentials\\s*=\\s*\"true\".*");
            boolean star = a.matches("(?s).*(?:origins|value)\\s*=\\s*(?:\\{\\s*)?\"\\*\".*") || a.strip().equals("\"*\"");
            boolean patternStar = a.matches("(?s).*originPatterns\\s*=\\s*(?:\\{\\s*)?\"\\*\".*");
            if (cred && star) corsDefect(s, co.start());
            else if (cred && patternStar) corsPatterns(s, co.start());
        }
        boolean cred = find(re("(?:allowCredentials|setAllowCredentials)\\s*\\(\\s*(?:true|Boolean\\.TRUE)\\s*\\)").matcher(c), s);
        if (!cred) return;
        Matcher star = re("(?:allowedOrigins|addAllowedOrigin|setAllowedOrigins)\\s*\\(\\s*(?:List\\.of\\s*\\(|Arrays\\.asList\\s*\\(|Collections\\.singletonList\\s*\\()?\\s*\"\\*\"").matcher(c);
        if (find(star, s)) corsDefect(s, star.start());
        Matcher pat = re("(?:allowedOriginPatterns|addAllowedOriginPattern|setAllowedOriginPatterns)\\s*\\(\\s*(?:List\\.of\\s*\\(|Arrays\\.asList\\s*\\()?\\s*\"(?:\\*|https?://\\*)\"").matcher(c);
        if (find(pat, s)) corsPatterns(s, pat.start());
    }

    private void corsDefect(Src s, int off) {
        add("HIGH", "DEFECT", "SEC_CORS_WILDCARD_CREDENTIALS", s.where(off), "CORS allows credentials with allowed origin \"*\": Spring rejects this combination with IllegalArgumentException when it processes a CORS request "
                + "(\"When allowCredentials is true, allowedOrigins cannot contain the special value \\\"*\\\"\")", s.text(off), "list the trusted origins explicitly");
    }

    private void corsPatterns(Src s, int off) {
        add("HIGH", "RISK", "SEC_CORS_ANY_ORIGIN_CREDENTIALS", s.where(off), "CORS allows credentials for every origin pattern: any web site can make authenticated requests with the user's cookies and read the responses",
                s.text(off), "allow credentials only for the application's own origins");
    }

    // ------------------------------------------------------------------ request-derived data reaching dangerous sinks

    /** Method bodies with the names of their request-bound parameters. */
    private List<Object[]> handlers(Src s) {
        List<Object[]> out = new ArrayList<>();
        Matcher m = REQUEST_PARAM.matcher(s.bare);
        Map<Integer, Object[]> byBody = new LinkedHashMap<>();
        while (m.find()) {
            int open = s.bare.indexOf('{', m.end());
            int semi = s.bare.indexOf(';', m.end());
            if (open < 0 || (semi >= 0 && semi < open)) continue;
            int close = match(s.bare, open);
            Object[] h = byBody.computeIfAbsent(open, o -> new Object[] {open, close, new LinkedHashSet<String>()});
            @SuppressWarnings("unchecked") Set<String> names = (Set<String>) h[2];
            names.add(m.group(2));
        }
        out.addAll(byBody.values());
        return out;
    }

    static int match(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '{') depth++;
            else if (c == '}' && --depth == 0) return i;
        }
        return s.length();
    }

    /** The argument list of the call whose '(' is at 'open', with balanced parentheses. */
    static int closeParen(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') depth++;
            else if (c == ')' && --depth == 0) return i;
        }
        return s.length();
    }

    private void injection(Src s) {
        // SQL built by concatenation or formatting, anywhere (also outside handlers)
        Matcher q = re("\\b(createQuery|createNativeQuery|query|queryForObject|queryForList|queryForMap|queryForRowSet|update|batchUpdate|execute|executeQuery|executeUpdate|executeLargeUpdate|prepareStatement|addBatch)\\s*\\(").matcher(s.bare);
        while (q.find()) {
            int open = q.end() - 1, close = closeParen(s.bare, open);
            if (close >= s.code.length()) continue;
            String arg = s.code.substring(open + 1, close);
            String firstArg = firstArgument(s.bare.substring(open + 1, close), arg);
            if (!re("(?i)\"\\s*(select|update|delete|insert|merge|with|call|exec)\\b|\\b(where|from|order\\s+by|values)\\b[^\"]*\"").matcher(firstArg).find()) continue;
            boolean concat = re("\"\\s*\\+\\s*(?!\")[\\w(]|[\\w)]\\s*\\+\\s*\"").matcher(firstArg).find() || firstArg.contains("String.format(") || firstArg.contains(".formatted(");
            if (!concat) continue;
            add("HIGH", "RISK", "SEC_SQL_CONCATENATION", s.where(q.start()), q.group(1) + "(...) gets SQL built by string concatenation or formatting: a value that reaches it from a request can change the query (SQL injection)",
                    s.text(q.start()), "use bind parameters (?, :name, setParameter) and whitelist identifiers such as sort columns");
        }
        for (Object[] h : handlers(s)) {
            int a = (Integer) h[0], b = Math.min((Integer) h[1], s.code.length());
            @SuppressWarnings("unchecked") Set<String> names = (Set<String>) h[2];
            String body = s.code.substring(a, b);   // with string literals: sinks such as "redirect:" + x need them
            for (String n : names) {
                String w = "\\b" + Pattern.quote(n) + "\\b";
                sink(s, a, body, "(?:new\\s+File|new\\s+FileInputStream|new\\s+FileOutputStream|new\\s+FileReader|Paths\\s*\\.\\s*get|Path\\s*\\.\\s*of|Files\\s*\\.\\s*\\w+|resolve)\\s*\\([^;]*" + w,
                        "MEDIUM", "SEC_PATH_TRAVERSAL", "request value '" + n + "' is used in a file path: \"../\" sequences can reach files outside the intended folder",
                        "normalize the path and check it stays under the base directory (resolved.normalize().startsWith(base)), or map ids to files");
                sink(s, a, body, "(?:new\\s+URL|URI\\s*\\.\\s*create|new\\s+URI|getForObject|getForEntity|postForObject|postForEntity|exchange|\\.uri|HttpRequest\\s*\\.\\s*newBuilder)\\s*\\(\\s*[^;]*?" + w,
                        "MEDIUM", "SEC_SSRF", "request value '" + n + "' is used to build the URL of an outgoing call: callers can make the service reach internal hosts (SSRF), for example cloud metadata endpoints",
                        "allow only known hosts; never pass a full URL from the request");
                sink(s, a, body, "(?:\"redirect:\"\\s*\\+\\s*" + w + "|sendRedirect\\s*\\(\\s*[^;]*" + w + "|setLocation\\s*\\([^;]*" + w + "|RedirectView\\s*\\([^;]*" + w + ")",
                        "MEDIUM", "SEC_OPEN_REDIRECT", "request value '" + n + "' decides a redirect target: attackers can send users to their own site through a trusted link (open redirect)", "redirect only to relative paths or an allow-list");
                sink(s, a, body, "(?:Runtime\\s*\\.\\s*getRuntime\\s*\\(\\s*\\)\\s*\\.\\s*exec|new\\s+ProcessBuilder|\\.command)\\s*\\([^;]*" + w,
                        "HIGH", "SEC_COMMAND_INJECTION", "request value '" + n + "' becomes part of an operating-system command", "do not run commands with request data; if unavoidable, use a fixed command with validated arguments");
                sink(s, a, body, "parseExpression\\s*\\([^;]*" + w,
                        "HIGH", "SEC_SPEL_INJECTION", "request value '" + n + "' is parsed as a SpEL expression: SpEL can call arbitrary methods (remote code execution)", "never evaluate request data as an expression; use SimpleEvaluationContext if evaluation is required");
            }
        }
    }

    private static String firstArgument(String bareArgs, String args) {
        int depth = 0;
        for (int i = 0; i < bareArgs.length(); i++) {
            char c = bareArgs.charAt(i);
            if (c == '(' || c == '{' || c == '[') depth++;
            else if (c == ')' || c == '}' || c == ']') depth--;
            else if (c == ',' && depth == 0) return args.substring(0, i);
        }
        return args;
    }

    private void sink(Src s, int base, String body, String regex, String sev, String code, String message, String fix) {
        Matcher m = re(regex).matcher(body);
        if (find(m, s, base)) add(sev, "RISK", code, s.where(base + m.start()), message, s.text(base + m.start()), fix);
    }

    // ------------------------------------------------------------------ unsafe APIs

    private void unsafeApis(Src s) {
        String c = s.code;
        once(s, "\\bnew\\s+ObjectInputStream\\s*\\(", "MEDIUM", "SEC_JAVA_DESERIALIZATION", "Java deserialization (ObjectInputStream) of data that can come from outside runs gadget chains in the classpath (remote code execution)",
                "use JSON with explicit types, or an ObjectInputFilter allow-list");
        once(s, "\\b(?:enableDefaultTyping|activateDefaultTyping|activateDefaultTypingAsProperty)\\s*\\(", "HIGH", "SEC_JACKSON_DEFAULT_TYPING", "Jackson default typing lets JSON choose the class to instantiate: with a permissive validator this is a known remote-code-execution vector",
                "remove default typing; use @JsonTypeInfo with an explicit subtype list, or a strict PolymorphicTypeValidator");
        once(s, "@JsonTypeInfo\\s*\\([^)]*use\\s*=\\s*JsonTypeInfo\\s*\\.\\s*Id\\s*\\.\\s*CLASS", "MEDIUM", "SEC_JACKSON_DEFAULT_TYPING", "@JsonTypeInfo(use = Id.CLASS) lets the JSON name any class", "use Id.NAME with @JsonSubTypes");
        if (c.contains("org.yaml.snakeyaml")) once(s, "\\bnew\\s+Yaml\\s*\\(\\s*\\)", "MEDIUM", "SEC_YAML_UNSAFE_LOAD", "SnakeYAML new Yaml() can create arbitrary types from tags in SnakeYAML before 2.0",
                "use new Yaml(new SafeConstructor(new LoaderOptions())) or SnakeYAML 2.x");
        for (String f : List.of("DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory", "TransformerFactory", "SchemaFactory")) {
            if (!find(re("\\b" + f + "\\s*\\.\\s*new(?:Default)?(?:Instance|Factory)\\s*\\(").matcher(c), s)) continue;
            if (c.contains("disallow-doctype-decl") || c.contains("FEATURE_SECURE_PROCESSING") || c.contains("SUPPORT_DTD") || c.contains("ACCESS_EXTERNAL_DTD") || c.contains("external-general-entities")) continue;
            once(s, "\\b" + f + "\\s*\\.\\s*new(?:Default)?(?:Instance|Factory)\\s*\\(", "MEDIUM", "SEC_XXE", f + " is created without disabling DTDs or external entities: XML input can read local files or reach internal hosts (XXE)",
                    "set disallow-doctype-decl (or SUPPORT_DTD=false / ACCESS_EXTERNAL_DTD=\"\") on the factory");
        }
        once(s, "\\b(?:NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAllStrategy|InsecureTrustManagerFactory|TrustSelfSignedStrategy)\\b|setHostnameVerifier\\s*\\(\\s*\\(\\s*\\w+\\s*,\\s*\\w+\\s*\\)\\s*->\\s*true",
                "HIGH", "SEC_TLS_VERIFICATION_DISABLED", "TLS certificate or host-name verification is disabled: anyone on the network path can impersonate the server", "trust only the CA you need (a trust store), keep host-name verification on");
        Matcher tm = re("void\\s+checkServerTrusted\\s*\\([^)]*\\)\\s*(?:throws\\s+[\\w.,\\s]+)?\\{\\s*}").matcher(s.bare);
        if (tm.find()) add("HIGH", "RISK", "SEC_TLS_VERIFICATION_DISABLED", s.where(tm.start()), "an X509TrustManager accepts every server certificate (empty checkServerTrusted)", s.text(tm.start()), "use the default trust manager with a trust store that holds your CA");
        Matcher r = re("\\b(\\w+)\\s*=\\s*(?:new\\s+Random\\s*\\(|\\(\\w+\\)\\s*\\(?\\s*Math\\s*\\.\\s*random\\s*\\(|Math\\s*\\.\\s*random\\s*\\(|ThreadLocalRandom\\s*\\.\\s*current\\s*\\(\\s*\\)\\s*\\.\\s*next)").matcher(c);
        while (find(r, s)) if (r.group(1).matches("(?i).*(token|otp|code|password|secret|salt|nonce|key|session|reset|verification|pin).*"))
            add("MEDIUM", "RISK", "SEC_WEAK_RANDOM", s.where(r.start()), "'" + r.group(1) + "' comes from a predictable random generator (java.util.Random/Math.random): tokens and codes can be guessed", s.text(r.start()), "use SecureRandom");
        Matcher h = re("MessageDigest\\s*\\.\\s*getInstance\\s*\\(\\s*\"(MD5|SHA-?1|MD2)\"").matcher(c);
        while (find(h, s)) {
            boolean pw = find(re("(?i)password|passwd|credential").matcher(c), s);
            add(pw ? "HIGH" : "LOW", "RISK", "SEC_WEAK_HASH", s.where(h.start()), h.group(1) + " is broken for collision resistance" + (pw ? " and, in a file that handles passwords, far too fast to store them" : ""), s.text(h.start()),
                    pw ? "hash passwords with BCrypt, SCrypt or Argon2 (Spring Security PasswordEncoder)" : "use SHA-256 or better where integrity matters");
        }
        once(s, "Cipher\\s*\\.\\s*getInstance\\s*\\(\\s*\"(?:DES|DESede|RC4|AES|AES/ECB/[^\"]*)\"", "MEDIUM", "SEC_WEAK_CIPHER", "the cipher is weak or uses ECB mode (\"AES\" alone means AES/ECB/PKCS5Padding): identical blocks stay identical",
                "use AES/GCM/NoPadding with a random IV");
    }

    private void once(Src s, String regex, String sev, String code, String message, String fix) {
        Matcher m = re(regex).matcher(s.code);
        if (find(m, s)) add(sev, "RISK", code, s.where(m.start()), message, s.text(m.start()), fix);
    }

    // ------------------------------------------------------------------ hard-coded secrets in Java

    private void hardcoded(Src s) {
        String c = s.code;
        Matcher m = re("\\b(?:String|char\\s*\\[\\s*]|var|final|static)\\s+(?:final\\s+)?(?:String\\s+)?(\\w+)\\s*=\\s*\"([^\"\\\\]{8,})\"").matcher(c);
        while (find(m, s)) {
            String name = m.group(1), v = m.group(2);
            if (!SECRET_IDENT.matcher(name).matches() || name.matches("(?i).*(header|param|field|property|prop|key_?name|prefix|path|url|uri|endpoint|label|message|msg|regex|pattern|format|attr|column|claim|type|cookie_?name)$")) continue;
            if (v.contains("${") || v.matches("[A-Z0-9_.-]+") && !v.matches(".*\\d.*[A-Z].*|.*[A-Z].*\\d.*") || v.contains(" ") || v.startsWith("/") || v.matches("(?i)(changeme|change-me|replace-?me|todo|xxx+|\\*+|<.*>)")) continue;
            add("HIGH", "DEFECT", "SEC_HARDCODED_SECRET", s.where(m.start()), "'" + name + "' is a hard-coded secret in source code: everyone with repository access (and every build artifact) has it",
                    name + " (string literal, " + v.length() + " chars, value hidden)", "read it from configuration backed by a secret store (${...}) and rotate the committed value");
        }
        Matcher v = re("@Value\\s*\\(\\s*\"\\$\\{([\\w.-]+):([^}\"]{6,})}\"\\s*\\)").matcher(c);
        while (find(v, s)) {
            String leaf = v.group(1).substring(v.group(1).lastIndexOf('.') + 1);
            if (SECRET_IDENT.matcher(leaf.replace("-", "")).matches() && !v.group(2).contains("${"))
                add("HIGH", "DEFECT", "SEC_HARDCODED_SECRET", s.where(v.start()), "@Value(\"${" + v.group(1) + ":...}\") has a secret default: when the property is missing the application silently runs with the committed value",
                        v.group(1) + " default hidden (" + v.group(2).length() + " chars)", "remove the default so startup fails without the secret");
        }
        Matcher j = re("(?:hmacShaKeyFor|HMAC256|HMAC384|HMAC512|signWith\\s*\\(\\s*SignatureAlgorithm\\s*\\.\\s*\\w+\\s*,|SecretKeySpec)\\s*\\(?\\s*\"([^\"]{6,})\"").matcher(c);
        while (find(j, s))
            add("HIGH", "DEFECT", "SEC_HARDCODED_SECRET", s.where(j.start()), "a JWT/HMAC signing key is a string literal: anyone with the source can forge tokens", "signing key hidden (" + j.group(1).length() + " chars)",
                    "load the key from a secret store and rotate it");
    }

    // ------------------------------------------------------------------ secrets in logs

    private void logging(Src s) {
        Matcher m = re("\\b(?:log|logger|LOG|LOGGER|Log)\\s*\\.\\s*(?:trace|debug|info|warn|error)\\s*\\(").matcher(s.bare);
        while (m.find()) {
            int open = m.end() - 1, close = closeParen(s.bare, open);
            if (close >= s.bare.length()) continue;
            String args = s.bare.substring(open + 1, close);   // string contents blanked: only identifiers remain
            Matcher id = re("\\b(get)?(\\w*(?:[Pp]assword|[Pp]asswd|[Ss]ecret|[Tt]oken|[Aa]pi[Kk]ey|[Cc]vv|[Pp]in[Cc]ode|[Cc]ard[Nn]umber|[Pp]an|[Ii]ban|[Tt]ckn|[Aa]uthorization))\\b(?!\\s*\\()?").matcher(args);
            while (id.find()) {
                String n = id.group(2);
                if (n.matches("(?i).*(expir|valid|length|count|type|status|id|name|header|reset|exception|error|policy|strength|encoder|holder|repository|service|endpoint|uri|url|path)$|is\\w+|has\\w+")) continue;
                add("MEDIUM", "RISK", "SEC_SECRET_LOGGED", s.where(m.start()), "the log statement passes " + (id.group(1) == null ? n : "get" + n + "()") + " to the logger; secrets and card data in logs reach every log reader and log store",
                        s.text(m.start()), "log an id or a masked form instead (last 4 digits, a hash prefix)");
                break;
            }
        }
    }

    // ------------------------------------------------------------------ identity headers trusted from outside the gateway

    private void identityHeaders() {
        Set<Path> gateways = new LinkedHashSet<>();
        Map<Path, String> gatewayFilters = new LinkedHashMap<>();
        for (ConfigModel.Module m : infra.config.modules.values()) for (ConfigModel.Doc d : m.docs) for (MiniYaml.Entry e : d.entries()) {
            if (!e.key().contains("spring.cloud.gateway")) continue;
            if (e.key().contains("routes")) gateways.add(m.dir);
            if (e.key().contains("filters")) gatewayFilters.merge(m.dir, e.value() + "\n", String::concat);
        }
        StringBuilder gatewayCode = new StringBuilder();
        for (Src s : sources) for (Path g : gateways) if (s.path.startsWith(g)) gatewayCode.append(s.code).append('\n');
        for (Src s : sources) {
            if (gateways.stream().anyMatch(s.path::startsWith)) continue;
            Matcher m = re("(?:@RequestHeader\\s*\\(\\s*(?:(?:value|name)\\s*=\\s*)?|getHeader\\s*\\(\\s*|getFirst\\s*\\(\\s*)" + IDENTITY_HEADER.pattern()).matcher(s.code);
            if (!find(m, s)) continue;
            String header = m.group(1);
            ConfigModel.Module mod = null;
            for (ConfigModel.Module x : infra.config.modules.values()) if (s.path.startsWith(x.dir)) mod = x;
            String exposed = exposedOutsideGateway(mod);
            if (gateways.isEmpty()) {
                add("HIGH", "RISK", "SEC_TRUSTED_IDENTITY_HEADER", s.where(m.start()), "the service takes the caller's identity from the " + header + " header, and no gateway in the scan sets it: any client can send that header and act as another user",
                        s.text(m.start()), "authenticate the request in the service (JWT/OAuth2 resource server), or accept the header only behind a gateway that overwrites it");
                continue;
            }
            String filters = String.join("\n", gatewayFilters.values()) + gatewayCode;
            boolean stripped = re("(?i)RemoveRequestHeader\\s*=\\s*" + Pattern.quote(header) + "|SetRequestHeader\\s*=\\s*" + Pattern.quote(header) + "|\\.(?:remove|set|setRequestHeader|removeRequestHeader)\\s*\\(\\s*\"" + Pattern.quote(header) + "\"|headers\\s*\\(\\s*\\w+\\s*->\\s*\\w+\\s*\\.\\s*(?:set|remove)\\s*\\(\\s*\"" + Pattern.quote(header) + "\"").matcher(filters).find();
            if (!stripped)
                add("HIGH", "RISK", "SEC_GATEWAY_FORWARDS_IDENTITY_HEADER", s.where(m.start()), "the service trusts the " + header + " header, but the gateway does not remove or overwrite an incoming " + header
                        + ": a client can send its own value through the gateway and act as another user", s.text(m.start()),
                        "in the gateway, RemoveRequestHeader=" + header + " (or SetRequestHeader from the authenticated principal) on every route");
            if (exposed != null)
                add("HIGH", "RISK", "SEC_IDENTITY_HEADER_BYPASS", s.where(m.start()), "the service trusts the " + header + " header and is reachable without the gateway (" + exposed + "): a client can call it directly with any identity",
                        s.text(m.start()), "do not publish the service port; restrict ingress to the gateway (NetworkPolicy), or verify a signed token in the service");
        }
    }

    /** How a module is reachable without the gateway, from the Compose and Kubernetes descriptors in the scan; null if it is not. */
    private String exposedOutsideGateway(ConfigModel.Module mod) {
        if (mod == null) return null;
        for (Map.Entry<ConfigModel.Target, MiniYaml.Node> e : infra.targetCompose.entrySet()) {
            if (!mod.dir.equals(e.getKey().module)) continue;
            List<MiniYaml.Node> ports = MiniYaml.items(e.getValue().get("ports"));
            if (!ports.isEmpty()) return "Compose service " + e.getKey().name + " publishes ports " + (ports.get(0).scalar == null ? "" : ports.get(0).scalar) + " (" + e.getKey().where + ")";
        }
        for (Infra.Finding f : infra.findings) if (f.code().equals("K8S_BYPASSES_GATEWAY") && f.message().contains(" exposes " + mod.name + " ")) return f.evidence() + " (" + f.where() + ")";
        return null;
    }

    // ------------------------------------------------------------------ Spring configuration

    private void configuration() {
        for (ConfigModel.Module m : infra.config.modules.values()) {
            configFiles += m.docs.size();
            for (ConfigModel.Doc d : m.docs) {
                String prof = d.profile() == null ? "" : " (profile " + d.profile() + ")";
                boolean devProfile = d.profile() != null && d.profile().matches("(?i)dev|local|test|debug|h2|demo");
                for (MiniYaml.Entry e : d.entries()) {
                    String k = Claims.canonicalKey(e.key()).replaceAll("\\[\\d+]$", ""), v = e.value() == null ? "" : e.value().strip(), where = d.file() + ":" + e.line();
                    if (k.equals("management.endpoints.web.exposure.include")) {
                        Set<String> on = new LinkedHashSet<>();
                        for (String x : v.split(",")) on.add(x.strip().toLowerCase(Locale.ROOT));
                        Set<String> danger = new LinkedHashSet<>(on);
                        danger.retainAll(Set.of("*", "env", "heapdump", "threaddump", "configprops", "loggers", "shutdown", "jolokia", "logfile", "httpexchanges", "beans", "mappings", "sessions"));
                        if (!danger.isEmpty())
                            add(danger.contains("*") || danger.contains("heapdump") || danger.contains("env") || danger.contains("shutdown") ? "HIGH" : "MEDIUM", "RISK", "SEC_ACTUATOR_EXPOSED", where,
                                    m.name + " exposes actuator endpoints " + danger + " over HTTP" + prof + ": heapdump and env can reveal secrets, loggers and shutdown change the running application",
                                    e.key() + "=" + v, "expose only health,info (and prometheus) on the public port; put the rest on management.server.port behind authentication");
                    } else if ((k.equals("management.endpoint.shutdown.enabled") && v.equalsIgnoreCase("true")) || (k.equals("management.endpoint.shutdown.access") && v.equalsIgnoreCase("unrestricted"))) {
                        add("HIGH", "RISK", "SEC_ACTUATOR_EXPOSED", where, m.name + " enables the shutdown endpoint" + prof, e.key() + "=" + v, "disable it");
                    } else if (k.equals("spring.h2.console.enabled") && v.equalsIgnoreCase("true") && !devProfile) {
                        add("MEDIUM", "RISK", "SEC_H2_CONSOLE", where, m.name + " enables the H2 web console" + prof + ": it gives SQL access to the database (and, with some settings, code execution)", e.key() + "=" + v, "enable it only in a local profile");
                    } else if (k.equals("spring.h2.console.settings.weballowothers") && v.equalsIgnoreCase("true")) {
                        add("HIGH", "RISK", "SEC_H2_CONSOLE", where, m.name + " allows remote access to the H2 console" + prof, e.key() + "=" + v, "remove web-allow-others");
                    } else if ((k.equals("server.error.includestacktrace") || k.equals("server.error.includeexception") || k.equals("server.error.includemessage")) && v.equalsIgnoreCase("always")) {
                        add(k.endsWith("stacktrace") ? "MEDIUM" : "LOW", "RISK", "SEC_ERROR_DETAILS", where, m.name + " returns " + k.substring(k.lastIndexOf("include") + 7) + " to every client" + prof + ": internal class names, SQL and paths help attackers",
                                e.key() + "=" + v, "use never (or on_param in development profiles only)");
                    } else if (k.startsWith("logging.level.") && v.matches("(?i)trace|debug") && !devProfile
                            && (k.equals("logging.level.root") || k.contains("springframework.security") || k.contains("springframework.web") || k.contains("org.hibernate.sql") || k.contains("org.hibernate.type") || k.contains("org.hibernate.orm.jdbc.bind") || k.contains("feign") || k.contains("apache.http"))) {
                        add("LOW", "RISK", "SEC_VERBOSE_LOGGING", where, m.name + " logs " + e.key().substring(14) + " at " + v + prof + ": request headers, tokens or bound SQL parameters can end up in the logs",
                                e.key() + "=" + v, "keep it at INFO outside local profiles");
                    } else if (k.equals("spring.devtools.remote.secret") && !v.isEmpty()) {
                        add("HIGH", "RISK", "SEC_DEVTOOLS_REMOTE", where, m.name + " enables Spring Boot DevTools remote support" + prof + ": it allows code to be pushed to the running application", e.key() + " (value hidden)", "never enable remote DevTools outside a trusted network");
                    } else if (k.equals("server.servlet.session.cookie.secure") && v.equalsIgnoreCase("false") && !devProfile) {
                        add("LOW", "RISK", "SEC_COOKIE_NOT_SECURE", where, m.name + " sends the session cookie over plain HTTP" + prof, e.key() + "=" + v, "set it to true when served over HTTPS");
                    } else if (k.equals("server.ssl.keystorepassword") || k.equals("spring.ssl.bundle.jks.server.keystore.password")) {
                        // reported by audit CONFIG_SECRET; nothing to add here
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ build files and dependencies

    private void builds(Path advisories) throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> n.equals("pom.xml") || n.equals("build.gradle") || n.equals("build.gradle.kts") || n.equals("settings.gradle") || n.equals("settings.gradle.kts") || n.equals("settings.xml"), true, 2000);
        for (Path p : scan.files()) {
            buildFiles++;
            String rel = TextFiles.rel(root, p), text = TextFiles.readAll(p, fallback);
            byte[] k = p.toString().endsWith(".xml") ? Lexer.classifyConfig(text, "x.xml") : Lexer.classify(text);
            String code = Lexer.stripComments(text, k);
            int[] lines = Lexer.lineStarts(code);
            Matcher h = re("(?:<url>\\s*|url\\s*[=(]?\\s*(?:uri\\s*\\(\\s*)?[\"']|maven\\s*\\(\\s*[\"']|setUrl\\s*\\(\\s*[\"'])(http://[^<\"'\\s]+)").matcher(code);
            while (h.find()) {
                String url = h.group(1);
                if (url.matches("http://(localhost|127\\.0\\.0\\.1)[:/].*") || url.startsWith("http://maven.apache.org/POM") || url.startsWith("http://www.w3.org")) continue;
                String ctx = code.substring(Math.max(0, h.start() - 400), h.start());
                boolean repo = ctx.contains("<repository>") || ctx.contains("<pluginRepository>") || ctx.contains("<mirror>") || ctx.contains("repositories") || ctx.contains("maven") || p.getFileName().toString().equals("settings.xml");
                if (!repo || ctx.lastIndexOf("</repository>") > ctx.lastIndexOf("<repository>") && ctx.contains("<repository>")) continue;
                add("HIGH", "RISK", "SEC_INSECURE_REPOSITORY", rel + ":" + Lexer.lineOf(lines, h.start()), "artifacts are downloaded from a plain-HTTP repository (" + url + "): anyone on the network path can replace a dependency (Maven 3.8.1+ blocks such repositories by default)",
                        url, "use the repository's https:// URL");
            }
            if (p.getFileName().toString().equals("pom.xml")) {
                Matcher proj = re("<version>([^<]+)</version>").matcher(code.replaceAll("(?s)<parent>.*?</parent>", "").replaceAll("(?s)<dependencies>.*", ""));
                boolean projSnapshot = proj.find() && proj.group(1).endsWith("-SNAPSHOT");
                Matcher snap = re("<dependency>(?:(?!</dependency>).)*?<artifactId>([^<]+)</artifactId>(?:(?!</dependency>).)*?<version>([^<]*-SNAPSHOT)</version>", Pattern.DOTALL).matcher(code);
                while (snap.find()) if (!projSnapshot)
                    add("LOW", "RISK", "SEC_SNAPSHOT_DEPENDENCY", rel + ":" + Lexer.lineOf(lines, snap.start()), "release build depends on " + snap.group(1) + ":" + snap.group(2) + ": a SNAPSHOT can change under the same version, so the shipped code is not reproducible",
                            snap.group(1) + ":" + snap.group(2), "depend on a released version");
            }
        }
        if (advisories == null) { notes.add("known-vulnerability check not run: pass --advisories <osv.json> (an offline OSV export) to match dependency versions; nothing is downloaded"); return; }
        advisories(advisories);
    }

    /** Offline OSV records: {"vulns":[...]}, a list, or one record; each affected Maven package with ECOSYSTEM ranges or explicit versions. */
    @SuppressWarnings("unchecked")
    private void advisories(Path file) throws IOException {
        Object o = Json.parse(Files.readString(file));
        List<Object> vulns = o instanceof Map<?, ?> m && m.get("vulns") instanceof List<?> l ? (List<Object>) l : o instanceof List<?> l2 ? (List<Object>) l2 : List.of(o);
        BuildModel b = BuildModel.load(root);
        int deps = 0, unresolved = 0;
        for (BuildModel.Module mod : b.modules) {
            for (BuildModel.Resolved r : mod.all) {
                deps++;
                if (r.version() == null || r.version().contains("$")) { unresolved++; continue; }
                for (Object v : vulns) {
                    if (!(v instanceof Map<?, ?> vm)) continue;
                    for (Object a : vm.get("affected") instanceof List<?> al ? al : List.of()) {
                        if (!(a instanceof Map<?, ?> am) || !(am.get("package") instanceof Map<?, ?> pk)) continue;
                        if (!"Maven".equalsIgnoreCase(String.valueOf(pk.get("ecosystem"))) || !r.ga().equals(pk.get("name"))) continue;
                        String fixed = affected(am, r.version());
                        if (fixed == null) continue;
                        String id = String.valueOf(vm.get("id")), summary = vm.get("summary") == null ? "" : ": " + vm.get("summary");
                        String sev = severity(vm);
                        add(sev, "RISK", "SEC_VULNERABLE_DEPENDENCY", mod.name + " (" + (r.depth() == 0 ? "declared" : "via " + r.via()) + ")",
                                r.coord() + " is affected by " + id + summary, "advisory " + id + " from " + file.getFileName(), fixed.isEmpty() ? "no fixed version in the advisory: replace or mitigate" : "upgrade to " + fixed + " or later");
                    }
                }
            }
        }
        notes.add("known-vulnerability check: " + vulns.size() + " advisories from " + file.getFileName() + " matched against " + deps + " resolved dependencies" + (unresolved > 0 ? " (" + unresolved + " without a resolved version skipped)" : "")
                + "; the result is only as current as that file");
    }

    /** "" or the fixed version when 'version' is affected, null when it is not. */
    private static String affected(Map<?, ?> a, String version) {
        if (a.get("versions") instanceof List<?> vs && vs.contains(version)) return "";
        if (!(a.get("ranges") instanceof List<?> ranges)) return null;
        for (Object ro : ranges) {
            if (!(ro instanceof Map<?, ?> r) || !"ECOSYSTEM".equals(r.get("type")) || !(r.get("events") instanceof List<?> ev)) continue;
            String intro = null, fixed = null, last = null;
            for (Object eo : ev) {
                if (!(eo instanceof Map<?, ?> e)) continue;
                if (e.get("introduced") != null) { intro = String.valueOf(e.get("introduced")); fixed = null; last = null; }
                if (e.get("fixed") != null) fixed = String.valueOf(e.get("fixed"));
                if (e.get("last_affected") != null) last = String.valueOf(e.get("last_affected"));
                if (intro != null && (fixed != null || last != null)) {
                    boolean after = intro.equals("0") || BuildModel.compareVersions(version, intro) >= 0;
                    boolean before = fixed != null ? BuildModel.compareVersions(version, fixed) < 0 : BuildModel.compareVersions(version, last) <= 0;
                    if (after && before) return fixed == null ? "" : fixed;
                    intro = null;
                }
            }
            if (intro != null && fixed == null && last == null && (intro.equals("0") || BuildModel.compareVersions(version, intro) >= 0)) return "";
        }
        return null;
    }

    private static String severity(Map<?, ?> v) {
        Object ds = v.get("database_specific");
        String s = ds instanceof Map<?, ?> d && d.get("severity") != null ? String.valueOf(d.get("severity")).toUpperCase(Locale.ROOT) : "";
        return switch (s) { case "CRITICAL", "HIGH" -> "HIGH"; case "LOW" -> "LOW"; default -> "MEDIUM"; };
    }

    // ------------------------------------------------------------------ command

    static final String NOTE = "Lexical security review: per-file and per-method patterns, comments ignored, no data-flow or framework model beyond what each finding names. "
            + "It does not prove the absence of vulnerabilities and is not a penetration test; nothing was executed or contacted. Secret values are never printed.";

    static int command(Path root, Charset fallback, boolean json, String failOn, String advisories, PrintStream out) throws IOException {
        Path adv = null;
        if (advisories != null) {
            adv = Path.of(advisories).toAbsolutePath().normalize();
            if (!Files.isRegularFile(adv)) throw new IllegalArgumentException("--advisories file not found: " + advisories);
        }
        Security s = scan(root, fallback, adv);
        List<Finding> fs = new ArrayList<>(s.findings);
        fs.sort(Comparator.comparing((Finding f) -> Infra.rank(f.sev())).thenComparing(Finding::code).thenComparing(Finding::where));
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "security");
            o.put("scanned", Map.of("javaFiles", s.sources.size(), "configDocuments", s.configFiles, "buildFiles", s.buildFiles));
            List<Object> l = new ArrayList<>();
            for (Finding f : fs) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("severity", f.sev()); x.put("kind", f.kind()); x.put("code", f.code()); x.put("location", f.where());
                x.put("message", Redactor.clean(f.message())); x.put("evidence", f.evidence()); x.put("fix", f.fix());
                l.add(x);
            }
            o.put("findings", l);
            o.put("notes", new ArrayList<>(s.notes));
            o.put("note", NOTE);
            out.println(Json.write(o));
        } else {
            out.println("GUARDIAN SECURITY v" + Guardian.VERSION + " | java=" + s.sources.size() + " config-documents=" + s.configFiles + " build-files=" + s.buildFiles + " findings=" + fs.size());
            int i = 0;
            for (Finding f : fs) {
                if (i == 0) { out.println(); out.println("FINDINGS"); }
                out.println("[" + (++i) + "] " + f.sev() + " " + f.kind() + " " + f.code() + "  " + f.where());
                out.println("    " + Redactor.clean(f.message()));
                if (f.evidence() != null) out.println("    evidence: " + f.evidence());
                out.println("    fix: " + f.fix());
            }
            if (!s.notes.isEmpty()) { out.println(); out.println("NOTES"); for (String n : s.notes) out.println("  - " + n); }
            out.println();
            out.println(NOTE);
        }
        if (failOn == null) return 0;
        int limit = switch (failOn.toLowerCase(Locale.ROOT)) { case "high" -> 0; case "medium" -> 1; case "low" -> 2; default -> throw new IllegalArgumentException("--fail-on must be high, medium or low"); };
        for (Finding f : fs) if (Infra.rank(f.sev()) <= limit) return 1;
        return 0;
    }
}
