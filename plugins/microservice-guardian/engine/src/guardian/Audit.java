package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Static deployment and design audit: Compose build contexts and localhost settings, hard-coded hosts,
 * plain-text secrets in configuration, remote calls inside database transactions, and what the API
 * gateway exposes. Read-only, deterministic, no network access.
 */
final class Audit {
    enum Sev { HIGH, MEDIUM, LOW }

    record Finding(Sev sev, String code, String where, String message, String evidence, String fix) {}

    private record ConfigFile(Path path, String rel, Path moduleDir, String profile, List<MiniYaml.Entry> entries) {}

    private record Route(String id, String uri, List<String> paths, List<String> filters, String where, Path moduleDir) {}

    private record ComposeService(String name, String composeRel, Path contextDir, Map<String, String> env,
                                  boolean envFile, int portsLine, List<String> ports) {}

    static final Pattern CONFIG_NAME = Pattern.compile("(application|bootstrap)(-[^.]+)?\\.(ya?ml|properties)");
    static final Pattern COMPOSE_NAME = Pattern.compile("(docker-)?compose(\\.[\\w-]+)?\\.ya?ml");
    static final Pattern SECRET_LEAF = Pattern.compile("(?i).*(password|passwd|pwd|secret|token|api[-_]?key|apikey|credentials?|private[-_]?key)");
    static final Pattern STRONG_SECRET = Pattern.compile("(?i).*(secret|token|api[-_]?key|apikey|credentials?|private[-_]?key)");
    static final Pattern LOCALHOST = Pattern.compile("(?i)(^|[/@:=\\s,])(localhost|127\\.0\\.0\\.1)(?=[:/\\s,]|$)");
    static final Pattern HOST_LITERAL = Pattern.compile("(?i)^(?:[a-z][a-z0-9+.-]*://(?:[^/@\\s]*@)?)?(localhost|127\\.0\\.0\\.1)(?::\\d+)?(?:/.*)?$");
    static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([^}:]+)(?::([^}]*))?}");
    static final Pattern TRANSACTIONAL = Pattern.compile("@(?:[\\w.]+\\.)?Transactional\\b");
    static final Pattern FIELD = Pattern.compile("\\b([A-Z]\\w*)\\s*(?:<[^;{}()]*?>)?\\s+([a-z_]\\w*)\\s*[;=,)]");
    static final Pattern TYPE_DECL = Pattern.compile("\\b(?:class|interface|record|enum)\\s+([A-Za-z_]\\w*)");
    static final Pattern PUBLIC_METHOD = Pattern.compile("\\bpublic\\b[^;{}()=]*?\\b([A-Za-z_]\\w*)\\s*\\(");
    static final Set<String> HTTP_TYPES = Set.of("RestTemplate", "RestClient", "WebClient", "HttpClient", "OkHttpClient",
            "CloseableHttpClient", "WebServiceTemplate");
    static final Set<String> BROKER_TYPES = Set.of("KafkaTemplate", "RabbitTemplate", "AmqpTemplate", "JmsTemplate", "StreamBridge");
    static final Pattern SENSITIVE = Pattern.compile("(?i)(refund|cancel|delete|remove|admin|internal|status|approve|reject|transfer|payout"
            + "|withdraw|role|permission|balance|credit|debit|update|reset)");
    static final Pattern OWNER_VAR = Pattern.compile("(?i)\\{(userId|username|userName|accountId|customerId|ownerId|memberId)\\}");
    static final Pattern METHOD_SECURITY = Pattern.compile("@(PreAuthorize|PostAuthorize|Secured|RolesAllowed)\\b");
    static final Pattern IDENTITY_USE = Pattern.compile("\\b(Principal|Authentication)\\b|@AuthenticationPrincipal|@RequestHeader\\s*\\(\\s*(?:value\\s*=\\s*|name\\s*=\\s*)?\"X-");
    static final Pattern AUTH_HINT = Pattern.compile("(?i)authorization|bearer|jwt|validateToken|oauth2ResourceServer|\\.authenticated\\(\\)");
    static final Pattern ROLE_CHECK = Pattern.compile("\\b(hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\\b");
    static final Pattern PERMIT = Pattern.compile("(?:pathMatchers|requestMatchers|antMatchers)\\s*\\(([^)]*)\\)\\s*\\.\\s*permitAll");
    static final Pattern PREFIX_CHECK = Pattern.compile("(?:startsWith|equals)\\s*\\(\\s*\"(/[^\"]*)\"\\s*\\)");
    static final Pattern PATH_LIST = Pattern.compile("(?:List\\.of|Arrays\\.asList|Set\\.of)\\s*\\(([^)]*)\\)");
    static final Pattern STRING_LIT = Pattern.compile("\"([^\"\\\\]*)\"");

    private final Path root;
    private final Charset fallback;
    private final SpringModel model;
    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> notes = new LinkedHashSet<>();
    private final List<ConfigFile> configs = new ArrayList<>();
    private final List<ComposeService> services = new ArrayList<>();
    private final Map<Path, String> sourceCache = new HashMap<>();
    private final List<Path> javaFiles = new ArrayList<>();
    private int composeFiles;

    private Audit(Path root, Charset fallback) throws IOException {
        this.root = root;
        this.fallback = fallback;
        this.model = SpringModel.load(root, fallback);
        this.model.finishModules();
    }

    static int run(Path root, Charset fallback, boolean json, String failOn, PrintStream out) throws IOException {
        Sev threshold = null;
        if (failOn != null) {
            try {
                threshold = Sev.valueOf(failOn.toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("--fail-on must be high, medium or low");
            }
        }
        Audit a = new Audit(root, fallback);
        a.loadConfigs();
        a.loadJava();
        a.checkCompose();
        a.checkSecrets();
        a.checkHardcodedHosts();
        a.checkTransactions();
        a.checkGateway();
        a.findings.sort(Comparator.comparing(Finding::sev).thenComparing(Finding::code).thenComparing(Finding::where));
        a.print(json, out);
        if (threshold != null) {
            for (Finding f : a.findings) if (f.sev().ordinal() <= threshold.ordinal()) return 1;
        }
        return 0;
    }

    // ---------------------------------------------------------------- loading

    private void loadConfigs() throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> CONFIG_NAME.matcher(n).matches(), true, 2000);
        for (Path p : scan.files()) {
            String rel = TextFiles.rel(root, p);
            if (isTest(rel)) continue;
            String name = p.getFileName().toString();
            Matcher m = CONFIG_NAME.matcher(name);
            m.matches();
            String profile = m.group(2) == null ? null : m.group(2).substring(1);
            List<MiniYaml.Entry> entries = new ArrayList<>();
            String text = TextFiles.readAll(p, fallback);
            if (name.endsWith(".properties")) entries.addAll(properties(text));
            else {
                for (MiniYaml.Node doc : MiniYaml.parseAll(text)) {
                    // a document activated by spring.config.activate.on-profile belongs to that profile
                    MiniYaml.Node on = doc.path("spring", "config", "activate", "on-profile");
                    if (on == null) on = doc.path("spring", "profiles");
                    if (on != null && on.scalar != null && profile == null) {
                        configs.add(new ConfigFile(p, rel, moduleDirOf(p, rel), on.scalar.strip(), MiniYaml.flatten(doc)));
                        continue;
                    }
                    entries.addAll(MiniYaml.flatten(doc));
                }
            }
            configs.add(new ConfigFile(p, rel, moduleDirOf(p, rel), profile, entries));
        }
    }

    private Path moduleDirOf(Path p, String rel) {
        String norm = p.toString().replace('\\', '/');
        int i = norm.indexOf("/src/main/resources/");
        if (i >= 0) return Path.of(norm.substring(0, i)).normalize();
        Path d = p.getParent();
        if (d != null && d.getFileName() != null && d.getFileName().toString().equals("config") && d.getParent() != null) d = d.getParent();
        return d == null ? root : d.normalize();
    }

    static List<MiniYaml.Entry> properties(String text) {
        List<MiniYaml.Entry> out = new ArrayList<>();
        String[] lines = text.split("\r?\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i].strip();
            int no = i + 1;
            while (l.endsWith("\\") && i + 1 < lines.length) l = l.substring(0, l.length() - 1) + lines[++i].strip();
            if (l.isEmpty() || l.startsWith("#") || l.startsWith("!")) continue;
            int sep = -1;
            for (int j = 0; j < l.length(); j++) {
                char c = l.charAt(j);
                if (c == '\\') { j++; continue; }
                if (c == '=' || c == ':') { sep = j; break; }
            }
            if (sep < 0) continue;
            out.add(new MiniYaml.Entry(l.substring(0, sep).strip(), l.substring(sep + 1).strip(), no));
        }
        return out;
    }

    private void loadJava() throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> n.endsWith(".java"), true, SpringModel.MAX_FILES);
        for (Path p : scan.files()) if (!isTest(TextFiles.rel(root, p))) javaFiles.add(p);
        if (scan.capped()) notes.add("file cap reached: only the first " + SpringModel.MAX_FILES + " Java files were audited");
    }

    private static boolean isTest(String rel) { return rel.contains("/src/test/") || rel.startsWith("src/test/"); }

    private String source(Path p) {
        return sourceCache.computeIfAbsent(p, x -> {
            try {
                return Files.size(x) > 2_000_000 ? "" : TextFiles.readAll(x, fallback);
            } catch (IOException e) {
                return "";
            }
        });
    }

    private Path moduleDirOfJava(Path file) {
        Path d = file.getParent();
        while (d != null && d.startsWith(root)) {
            if (Files.exists(d.resolve("pom.xml")) || Files.exists(d.resolve("build.gradle")) || Files.exists(d.resolve("build.gradle.kts"))) return d.normalize();
            if (d.equals(root)) break;
            d = d.getParent();
        }
        return root;
    }

    private void add(Sev s, String code, String where, String message, String evidence, String fix) {
        findings.add(new Finding(s, code, where, message, evidence == null ? null : Redactor.shorten(evidence.strip(), 200), fix));
    }

    // ---------------------------------------------------------------- 1. Compose

    private void checkCompose() throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> COMPOSE_NAME.matcher(n).matches(), true, 200);
        for (Path p : scan.files()) {
            String rel = TextFiles.rel(root, p);
            MiniYaml.Node doc = MiniYaml.parse(TextFiles.readAll(p, fallback));
            MiniYaml.Node svcs = doc.get("services");
            if (svcs == null || !svcs.isMap()) continue;
            composeFiles++;
            List<String> missing = new ArrayList<>();
            int firstMissingLine = 0;
            for (Map.Entry<String, MiniYaml.Node> e : svcs.map.entrySet()) {
                String name = e.getKey();
                MiniYaml.Node s = e.getValue();
                if (s == null || !s.isMap()) continue;
                MiniYaml.Node build = s.get("build");
                Path context = null;
                if (build != null) {
                    String ctx = build.isMap() ? build.str("context") : build.scalar;
                    if (ctx == null) ctx = ".";
                    String dockerfile = build.isMap() && build.str("dockerfile") != null ? build.str("dockerfile") : "Dockerfile";
                    boolean inline = build.isMap() && build.get("dockerfile_inline") != null;
                    if (!ctx.contains("://") && !ctx.startsWith("git@") && !ctx.contains("${")) {
                        context = p.getParent().resolve(ctx).normalize();
                        Path df = context.resolve(dockerfile).normalize();
                        if (!inline && !Files.isRegularFile(df)) {
                            missing.add(name + " (" + TextFiles.rel(root, df) + ")");
                            if (firstMissingLine == 0) firstMissingLine = build.line;
                        }
                    }
                }
                Map<String, String> env = new LinkedHashMap<>();
                MiniYaml.Node envNode = s.get("environment");
                if (envNode != null && envNode.isMap()) {
                    for (Map.Entry<String, MiniYaml.Node> v : envNode.map.entrySet()) env.put(v.getKey(), v.getValue() == null ? "" : String.valueOf(v.getValue().scalar));
                } else {
                    for (MiniYaml.Node item : MiniYaml.items(envNode)) {
                        if (item.scalar == null) continue;
                        int eq = item.scalar.indexOf('=');
                        env.put(eq < 0 ? item.scalar.strip() : item.scalar.substring(0, eq).strip(), eq < 0 ? "" : item.scalar.substring(eq + 1));
                    }
                }
                List<String> ports = new ArrayList<>();
                MiniYaml.Node portsNode = s.get("ports");
                for (MiniYaml.Node item : MiniYaml.items(portsNode)) {
                    if (item.scalar != null) ports.add(item.scalar);
                    else if (item.isMap() && item.str("published") != null) ports.add(item.str("published") + ":" + item.str("target"));
                }
                services.add(new ComposeService(name, rel, context, env, s.get("env_file") != null,
                        portsNode == null ? 0 : portsNode.line, ports));
                composeSecrets(rel, name, env, envNode);
            }
            if (!missing.isEmpty()) {
                add(Sev.HIGH, "COMPOSE_MISSING_DOCKERFILE", rel + ":" + firstMissingLine,
                        missing.size() + " service(s) build from a context that has no Dockerfile, so `docker compose up --build` fails: "
                                + String.join(", ", missing),
                        null, "add the Dockerfile to each build context, point build.dockerfile at the right file, or use image: instead of build:");
            }
        }
        if (composeFiles == 0) notes.add("no Compose file found: Compose checks skipped");
        checkComposeLocalhost();
    }

    private final Map<String, List<String>> composeSecretKeys = new TreeMap<>();
    private final Map<String, Integer> composeSecretLine = new HashMap<>();

    private void composeSecrets(String rel, String service, Map<String, String> env, MiniYaml.Node envNode) {
        for (Map.Entry<String, String> e : env.entrySet()) {
            if (!SECRET_LEAF.matcher(e.getKey()).matches()) continue;
            String v = e.getValue() == null ? "" : e.getValue().strip();
            if (v.isEmpty() || v.startsWith("${")) continue;
            composeSecretKeys.computeIfAbsent(rel, x -> new ArrayList<>()).add(e.getKey() + " (" + service + ")");
            composeSecretLine.putIfAbsent(rel, envNode == null ? 0 : envNode.line);
        }
    }

    private void checkComposeLocalhost() {
        for (ComposeService s : services) {
            if (s.contextDir() == null) continue;
            List<ConfigFile> base = new ArrayList<>(), active = new ArrayList<>();
            String profiles = envValue(s.env(), "SPRING_PROFILES_ACTIVE");
            Set<String> activeNames = new LinkedHashSet<>();
            if (profiles != null) for (String x : profiles.split(",")) if (!x.isBlank()) activeNames.add(x.strip());
            for (ConfigFile c : configs) {
                if (!c.moduleDir().equals(s.contextDir())) continue;
                if (c.profile() == null) base.add(c);
                else if (activeNames.contains(c.profile())) active.add(c);
            }
            if (base.isEmpty()) continue;
            if (envValue(s.env(), "SPRING_APPLICATION_JSON") != null) {
                notes.add("service " + s.name() + " sets SPRING_APPLICATION_JSON: its localhost overrides were not evaluated");
                continue;
            }
            Set<String> envKeys = new LinkedHashSet<>();
            for (String k : s.env().keySet()) envKeys.add(norm(k));
            // A standalone Eureka server (register-with-eureka: false) only names itself; localhost there is harmless.
            boolean standaloneEureka = false;
            for (ConfigFile c : base) for (MiniYaml.Entry e : c.entries()) {
                if (norm(e.key()).equals(norm("eureka.client.register-with-eureka")) && "false".equalsIgnoreCase(String.valueOf(e.value()).strip())) standaloneEureka = true;
            }
            for (ConfigFile c : base) {
                for (MiniYaml.Entry e : c.entries()) {
                    if (e.value() == null || !LOCALHOST.matcher(e.value()).find()) continue;
                    if (standaloneEureka && e.key().startsWith("eureka.")) continue;
                    if (envKeys.contains(norm(e.key()))) continue;
                    boolean viaPlaceholder = false;
                    Matcher ph = PLACEHOLDER.matcher(e.value());
                    while (ph.find()) if (envKeys.contains(norm(ph.group(1)))) viaPlaceholder = true;
                    if (viaPlaceholder) continue;
                    boolean byProfile = false;
                    for (ConfigFile a : active) for (MiniYaml.Entry x : a.entries()) {
                        if (x.key().equals(e.key()) && x.value() != null && !LOCALHOST.matcher(x.value()).find()) byProfile = true;
                    }
                    if (byProfile) continue;
                    String why = s.envFile() ? " (the service also uses env_file, which was not read: check it sets " + envName(e.key()) + ")" : "";
                    add(s.envFile() ? Sev.MEDIUM : Sev.HIGH, "COMPOSE_LOCALHOST_CONFIG", c.rel() + ":" + e.line(),
                            "Compose service " + s.name() + " (" + s.composeRel() + ") runs this module in a container, but " + e.key()
                                    + " points at localhost and nothing in the service's environment overrides it; inside a container localhost is the container itself" + why,
                            e.key() + ": " + e.value(),
                            "add " + envName(e.key()) + "=<service-name>... to the service's environment, or use a ${VAR:localhost} placeholder and set VAR");
                }
            }
        }
    }

    private static String envValue(Map<String, String> env, String key) {
        for (Map.Entry<String, String> e : env.entrySet()) if (norm(e.getKey()).equals(norm(key))) return e.getValue();
        return null;
    }

    /** Spring relaxed binding, loosely: case, dots, dashes, underscores and list brackets are ignored. */
    static String norm(String key) { return key.replaceAll("[^A-Za-z0-9]", "").toUpperCase(Locale.ROOT); }

    static String envName(String key) {
        return key.replace("[", "_").replace("]", "").replace("-", "").replace('.', '_').toUpperCase(Locale.ROOT);
    }

    // ---------------------------------------------------------------- 2. Secrets

    private void checkSecrets() {
        Map<String, List<String[]>> byKey = new TreeMap<>(); // key -> [rel:line, value]
        for (ConfigFile c : configs) {
            for (MiniYaml.Entry e : c.entries()) {
                String leaf = e.key().replaceAll("\\[\\d+]", "");
                leaf = leaf.substring(leaf.lastIndexOf('.') + 1);
                if (!SECRET_LEAF.matcher(leaf).matches()) continue;
                String v = e.value() == null ? "" : e.value().strip();
                if (v.isEmpty() || v.equals("~") || v.equalsIgnoreCase("null") || v.equalsIgnoreCase("true") || v.equalsIgnoreCase("false")) continue;
                Matcher ph = PLACEHOLDER.matcher(v);
                if (ph.matches()) {
                    if (ph.group(2) == null || ph.group(2).isBlank()) continue; // ${VAR} with no default is the right way
                    v = ph.group(2);
                }
                byKey.computeIfAbsent(e.key(), x -> new ArrayList<>()).add(new String[] {c.rel() + ":" + e.line(), v});
            }
        }
        for (Map.Entry<String, List<String[]>> e : byKey.entrySet()) {
            List<String[]> places = e.getValue();
            String leaf = e.getKey().substring(e.getKey().lastIndexOf('.') + 1);
            boolean strong = STRONG_SECRET.matcher(leaf).matches();
            Set<String> values = new LinkedHashSet<>();
            List<String> where = new ArrayList<>();
            for (String[] p : places) { values.add(p[1]); where.add(p[0]); }
            String same = places.size() > 1 && values.size() == 1 ? "; the same value is repeated in every file" : "";
            String shown = values.size() == 1 ? "value hidden (" + values.iterator().next().length() + " chars)" : "values hidden (" + values.size() + " different values)";
            add(strong ? Sev.HIGH : Sev.MEDIUM, "CONFIG_SECRET", places.get(0)[0],
                    e.getKey() + " has a plain-text value in " + places.size() + " file(s)" + same
                            + (strong ? "; anyone with read access to the repository can use it (for a signing key: forge tokens)" : "")
                            + (places.size() > 1 ? ": " + String.join(", ", where) : ""),
                    e.getKey() + " -> " + shown,
                    "read it from the environment or a secret store: " + e.getKey() + ": ${" + envName(e.getKey()) + "} and rotate the exposed value");
        }
        for (Map.Entry<String, List<String>> e : composeSecretKeys.entrySet()) {
            add(Sev.LOW, "COMPOSE_SECRET", e.getKey() + ":" + composeSecretLine.get(e.getKey()),
                    e.getValue().size() + " plain-text secret(s) in Compose environment: " + String.join(", ", e.getValue()),
                    null, "use an .env file kept out of version control (${VAR}) or Compose secrets; fine for a local-only demo stack");
        }
    }

    // ---------------------------------------------------------------- 3. Hard-coded hosts

    private void checkHardcodedHosts() {
        Set<Path> composeModules = new LinkedHashSet<>();
        for (ComposeService s : services) if (s.contextDir() != null) composeModules.add(s.contextDir());
        for (Path p : javaFiles) {
            String src = source(p);
            if (!src.contains("localhost") && !src.contains("127.0.0.1")) continue;
            byte[] k = Lexer.classify(src);
            int[] lines = Lexer.lineStarts(src);
            Matcher m = STRING_LIT.matcher(src);
            while (m.find()) {
                if (k[m.start()] != Lexer.STRING || (m.start() > 0 && k[m.start() - 1] == Lexer.STRING)) continue;
                String lit = m.group(1);
                if (lit.contains("${") || !HOST_LITERAL.matcher(lit).matches()) continue;
                int line = Lexer.lineOf(lines, m.start());
                String text = Lexer.lineText(src, lines, line);
                if (text.contains("@Value")) continue;
                Path mod = moduleDirOfJava(p);
                boolean compose = composeModules.contains(mod);
                add(compose ? Sev.HIGH : Sev.MEDIUM, "HARDCODED_HOST", TextFiles.rel(root, p) + ":" + line,
                        "host \"" + lit + "\" is hard-coded in Java, so no property or environment variable can change it"
                                + (compose ? "; this module runs in Compose, where localhost is the container itself" : ""),
                        text,
                        "inject the host from configuration (e.g. use Spring Boot's auto-configured connection, or @Value(\"${...host}\")) instead of a literal");
            }
        }
    }

    // ---------------------------------------------------------------- 4. Transactions

    private void checkTransactions() {
        Set<String> httpTypes = new LinkedHashSet<>(HTTP_TYPES);
        for (SpringModel.TypeInfo t : model.types()) if ("feign".equals(t.role) || "http-interface".equals(t.role)) httpTypes.add(t.name);
        for (Path p : javaFiles) {
            String src = source(p);
            if (!src.contains("Transactional")) continue;
            byte[] k = Lexer.classify(src);
            String code = Lexer.stripComments(src, k);
            int[] lines = Lexer.lineStarts(src);
            Map<String, String> fields = new LinkedHashMap<>();
            Matcher fm = FIELD.matcher(code);
            while (fm.find()) {
                if (k[fm.start()] != Lexer.CODE) continue;
                String type = fm.group(1);
                if (httpTypes.contains(type) || BROKER_TYPES.contains(type)) fields.putIfAbsent(fm.group(2), type);
            }
            if (fields.isEmpty()) continue;
            String rel = TextFiles.rel(root, p);
            Matcher am = TRANSACTIONAL.matcher(code);
            while (am.find()) {
                if (k[am.start()] != Lexer.CODE) continue;
                int i = am.end();
                String args = "";
                int j = skipWs(code, i);
                if (j < code.length() && code.charAt(j) == '(') {
                    int close = matchCode(code, k, j, '(', ')');
                    args = code.substring(j, close + 1);
                    i = close + 1;
                }
                if (args.contains("NOT_SUPPORTED") || args.contains("NEVER")) continue;
                boolean readOnly = args.replace(" ", "").contains("readOnly=true");
                i = skipAnnotations(code, k, i);
                int stop = i;
                while (stop < code.length() && "({;=".indexOf(code.charAt(stop)) < 0) stop++;
                String header = code.substring(i, Math.min(stop, code.length()));
                if (TYPE_DECL.matcher(header).find()) {
                    if (stop >= code.length() || code.charAt(stop) != '{') continue;
                    Matcher tn = TYPE_DECL.matcher(header);
                    tn.find();
                    String cls = tn.group(1);
                    int bodyClose = matchCode(code, k, stop, '{', '}');
                    int[] depth = depths(code, k, stop, bodyClose);
                    Matcher pm = PUBLIC_METHOD.matcher(code);
                    pm.region(stop + 1, bodyClose);
                    while (pm.find()) {
                        if (k[pm.start()] != Lexer.CODE || depth[pm.start() - stop] != 1 || pm.group(1).equals(cls)) continue;
                        if (hasOwnTransactional(code, k, pm.start(), stop)) continue;
                        examineMethod(code, k, lines, rel, cls, pm.group(1), pm.end() - 1, fields, readOnly, true);
                    }
                } else if (stop < code.length() && code.charAt(stop) == '(') {
                    Matcher nm = Pattern.compile("([A-Za-z_]\\w*)\\s*$").matcher(header);
                    if (!nm.find()) continue;
                    examineMethod(code, k, lines, rel, enclosingType(code, k, am.start()), nm.group(1), stop, fields, readOnly, false);
                }
            }
        }
    }

    /** A method inside a @Transactional class that carries its own @Transactional is judged by that one. */
    private static boolean hasOwnTransactional(String code, byte[] k, int methodStart, int bodyOpen) {
        int b = methodStart - 1;
        while (b > bodyOpen && "};{".indexOf(code.charAt(b)) < 0) b--;
        Matcher m = TRANSACTIONAL.matcher(code);
        m.region(b + 1, methodStart);
        return m.find();
    }

    private void examineMethod(String code, byte[] k, int[] lines, String rel, String cls, String method, int parenOpen,
                               Map<String, String> fields, boolean readOnly, boolean classLevel) {
        int close = matchCode(code, k, parenOpen, '(', ')');
        int b = close + 1;
        while (b < code.length() && code.charAt(b) != '{' && code.charAt(b) != ';') b++;
        if (b >= code.length() || code.charAt(b) != '{') return;
        int end = matchCode(code, k, b, '{', '}');
        String body = code.substring(b, end + 1);
        List<String> http = new ArrayList<>(), broker = new ArrayList<>();
        int firstCall = -1;
        for (Map.Entry<String, String> f : fields.entrySet()) {
            Matcher cm = Pattern.compile("(?<![\\w.])(?:this\\s*\\.\\s*)?" + Pattern.quote(f.getKey()) + "\\s*\\.\\s*(\\w+)\\s*\\(").matcher(body);
            while (cm.find()) {
                if (k[b + cm.start()] != Lexer.CODE) continue;
                String call = f.getKey() + "." + cm.group(1) + "()";
                if (BROKER_TYPES.contains(f.getValue())) { if (!broker.contains(call)) broker.add(call); }
                else if (!http.contains(call)) http.add(call);
                if (firstCall < 0 || b + cm.start() < firstCall) firstCall = b + cm.start();
            }
        }
        if (http.isEmpty() && broker.isEmpty()) return;
        int line = Lexer.lineOf(lines, parenOpen);
        String evidence = Lexer.lineText(code, lines, Lexer.lineOf(lines, firstCall));
        String scope = classLevel ? " (class-level @Transactional)" : "";
        if (!http.isEmpty()) {
            add(readOnly ? Sev.MEDIUM : Sev.HIGH, "TX_REMOTE_CALL", rel + ":" + line,
                    cls + "." + method + "() runs in a database transaction" + scope + " and makes remote calls: " + String.join(", ", http)
                            + ". A DB connection stays open for the whole remote round trip; a rollback undoes the local writes but not the remote side effects,"
                            + " and local state written before the call is not visible to anyone until the method returns",
                    evidence,
                    "keep remote calls outside the transaction: commit each local step on its own (separate @Transactional methods or a TransactionTemplate),"
                            + " and make the remote operation idempotent or compensatable");
        }
        if (!broker.isEmpty()) {
            add(Sev.MEDIUM, "TX_MESSAGE_IN_TX", rel + ":" + line,
                    cls + "." + method + "() publishes messages inside a database transaction" + scope + ": " + String.join(", ", broker)
                            + ". The message is sent even if the transaction later rolls back (dual write), unless broker and DB transactions are synchronized",
                    evidence,
                    "use a transactional outbox, or publish after commit with @TransactionalEventListener(phase = AFTER_COMMIT)");
        }
    }

    private static int skipWs(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        return i;
    }

    private static int skipAnnotations(String code, byte[] k, int i) {
        while (true) {
            i = skipWs(code, i);
            if (i >= code.length() || code.charAt(i) != '@') return i;
            i++;
            while (i < code.length() && (Character.isJavaIdentifierPart(code.charAt(i)) || code.charAt(i) == '.')) i++;
            int j = skipWs(code, i);
            if (j < code.length() && code.charAt(j) == '(') i = matchCode(code, k, j, '(', ')') + 1;
        }
    }

    private static int matchCode(String s, byte[] k, int open, char o, char c) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            if (k[i] != Lexer.CODE) continue;
            char x = s.charAt(i);
            if (x == o) depth++;
            else if (x == c && --depth == 0) return i;
        }
        return s.length() - 1;
    }

    /** Brace depth relative to {@code open} (the body brace itself is depth 1). */
    private static int[] depths(String s, byte[] k, int open, int close) {
        int[] d = new int[close - open + 1];
        int depth = 0;
        for (int i = open; i <= close; i++) {
            char x = s.charAt(i);
            if (k[i] == Lexer.CODE && x == '{') depth++;
            d[i - open] = depth;
            if (k[i] == Lexer.CODE && x == '}') depth--;
        }
        return d;
    }

    private static String enclosingType(String code, byte[] k, int pos) {
        String name = "?";
        Matcher m = TYPE_DECL.matcher(code);
        while (m.find() && m.start() < pos) if (k[m.start()] == Lexer.CODE) name = m.group(1);
        return name;
    }

    // ---------------------------------------------------------------- 5. Gateway

    private void checkGateway() {
        List<Route> routes = new ArrayList<>();
        for (ConfigFile c : configs) {
            Map<String, Map<String, List<MiniYaml.Entry>>> byRoute = new TreeMap<>();
            Pattern rp = Pattern.compile("(spring\\.cloud\\.gateway(?:\\.server\\.(?:webflux|webmvc))?\\.(?:mvc\\.)?routes\\[(\\d+)])\\.(.+)");
            for (MiniYaml.Entry e : c.entries()) {
                Matcher m = rp.matcher(e.key());
                if (!m.matches()) continue;
                String id = m.group(1);
                byRoute.computeIfAbsent(id, x -> new LinkedHashMap<>()).computeIfAbsent(m.group(3).replaceAll("\\[\\d+].*", "").replaceAll("\\..*", ""), x -> new ArrayList<>()).add(
                        new MiniYaml.Entry(m.group(3), e.value(), e.line()));
            }
            for (Map<String, List<MiniYaml.Entry>> r : byRoute.values()) {
                String id = first(r.get("id")), uri = first(r.get("uri"));
                int line = r.containsKey("uri") ? r.get("uri").get(0).line() : r.values().iterator().next().get(0).line();
                List<String> paths = new ArrayList<>();
                List<String> filters = new ArrayList<>();
                predicatesOrFilters(r.get("predicates"), true, paths);
                predicatesOrFilters(r.get("filters"), false, filters);
                routes.add(new Route(id == null ? "?" : id, uri, paths, filters, c.rel() + ":" + line, c.moduleDir()));
            }
        }
        if (routes.isEmpty()) {
            notes.add("no Spring Cloud Gateway routes in configuration: gateway checks skipped");
            return;
        }
        Set<Path> gatewayDirs = new LinkedHashSet<>();
        for (Route r : routes) gatewayDirs.add(r.moduleDir());

        boolean globalAuth = false, roleCheck = false;
        Set<String> authFactories = new LinkedHashSet<>();
        Set<String> publicPrefixes = new LinkedHashSet<>();
        for (Path p : javaFiles) {
            if (!gatewayDirs.contains(moduleDirOfJava(p))) continue;
            String src = source(p);
            if (src.contains("RouteLocatorBuilder")) notes.add("routes defined with the Java RouteLocatorBuilder DSL (" + TextFiles.rel(root, p) + ") were not evaluated");
            if (ROLE_CHECK.matcher(src).find()) roleCheck = true;
            boolean filter = src.matches("(?s).*\\b(GlobalFilter|WebFilter|SecurityWebFilterChain|SecurityFilterChain|OncePerRequestFilter)\\b.*");
            boolean factory = src.contains("GatewayFilterFactory");
            if (!(filter || factory) || !AUTH_HINT.matcher(src).find()) continue;
            if (factory) {
                Matcher fn = Pattern.compile("class\\s+(\\w+?)GatewayFilterFactory\\b").matcher(src);
                while (fn.find()) authFactories.add(fn.group(1));
            }
            if (filter) globalAuth = true;
            Matcher pm = PERMIT.matcher(src);
            while (pm.find()) for (Matcher s = STRING_LIT.matcher(pm.group(1)); s.find(); ) publicPrefixes.add(s.group(1));
            Matcher sm = PREFIX_CHECK.matcher(src);
            while (sm.find()) publicPrefixes.add(sm.group(1));
            Matcher lm = PATH_LIST.matcher(src);
            while (lm.find()) for (Matcher s = STRING_LIT.matcher(lm.group(1)); s.find(); ) if (s.group(1).startsWith("/")) publicPrefixes.add(s.group(1));
        }
        boolean anyAuth = globalAuth || !authFactories.isEmpty();
        if (!anyAuth) {
            add(Sev.MEDIUM, "GATEWAY_NO_AUTH", routes.get(0).where(),
                    "the gateway routes " + routes.size() + " path(s) but no authentication filter was found in the gateway module (GlobalFilter/WebFilter/Spring Security"
                            + " referencing a token, or an auth GatewayFilterFactory)",
                    null, "add authentication at the gateway or confirm every service enforces it itself");
        }
        if (roleCheck) notes.add("the gateway contains role checks (hasRole/hasAuthority); they were not mapped to individual routes, so per-endpoint role findings were skipped");

        List<SpringModel.Module> serverMods = new ArrayList<>();
        Map<SpringModel.Module, List<SpringModel.TypeInfo>> serversByModule = new LinkedHashMap<>();
        for (SpringModel.TypeInfo t : model.types()) {
            if (!"server".equals(t.role)) continue;
            serversByModule.computeIfAbsent(t.module, x -> new ArrayList<>()).add(t);
            if (!serverMods.contains(t.module)) serverMods.add(t.module);
        }
        List<SpringModel.Module> allMods = new ArrayList<>(model.modules());
        Set<Path> routedDirs = new LinkedHashSet<>();

        for (Route r : routes) {
            if (r.uri() == null) continue;
            String host;
            boolean lb = r.uri().startsWith("lb:");
            try {
                host = lb ? r.uri().replaceFirst("^lb:(//)?", "").replaceAll("[/:].*", "") : java.net.URI.create(r.uri()).getHost();
            } catch (IllegalArgumentException e) {
                host = null;
            }
            if (host == null || host.contains("${")) continue;
            List<SpringModel.Module> targets = model.byAppName(host, allMods);
            if (targets.isEmpty()) {
                if (lb) add(Sev.MEDIUM, "GATEWAY_UNKNOWN_SERVICE", r.where(),
                        "route " + r.id() + " forwards to " + r.uri() + " but no module in the scan has that spring.application.name",
                        null, "check the service name (Eureka registers spring.application.name, case-insensitive)");
                continue;
            }
            for (SpringModel.Module m : targets) routedDirs.add(m.dir.normalize());
            int strip = 0;
            boolean rewritten = false;
            for (String f : r.filters()) {
                Matcher sp = Pattern.compile("^StripPrefix=(\\d+)").matcher(f);
                if (sp.find()) strip = Integer.parseInt(sp.group(1));
                else if (f.matches("^(RewritePath|PrefixPath|SetPath|RewriteRequestParameter)\\b.*")) rewritten = true;
            }
            if (rewritten) {
                notes.add("route " + r.id() + " rewrites the request path: its endpoints were not matched");
                continue;
            }
            boolean routeAuth = globalAuth;
            for (String f : r.filters()) for (String a : authFactories) if (f.startsWith(a)) routeAuth = true;
            for (String glob : r.paths()) {
                String g = SpringModel.normPath(glob.strip());
                String[] segs = g.substring(1).split("/");
                String kept = strip > 0 && strip <= segs.length ? String.join("/", java.util.Arrays.copyOf(segs, strip)) : "";
                String downstream = strip > 0 ? "/" + String.join("/", java.util.Arrays.copyOfRange(segs, Math.min(strip, segs.length), segs.length)) : g;
                String downstreamBase = downstream.endsWith("/**") ? downstream.substring(0, downstream.length() - 3) : null;
                for (SpringModel.Module m : targets) {
                    for (SpringModel.TypeInfo t : serversByModule.getOrDefault(m, List.of())) {
                        for (SpringModel.Endpoint e : model.endpoints(t)) {
                            if (e.unresolved) continue;
                            boolean hit = SpringModel.pathMatches(e.path, downstream) || (downstreamBase != null && SpringModel.pathMatches(e.path, downstreamBase));
                            if (!hit) continue;
                            String gwPath = (kept.isEmpty() ? "" : "/" + kept) + (e.raw.isEmpty() ? "/" : e.raw);
                            judgeEndpoint(r, e, gwPath, !anyAuth || !routeAuth || isPublic(gwPath, publicPrefixes), roleCheck);
                        }
                    }
                }
            }
        }
        if (anyAuth) bypass(routedDirs, gatewayDirs);
    }

    private static String first(List<MiniYaml.Entry> l) { return l == null || l.isEmpty() ? null : l.get(0).value(); }

    /** Reads short ("Path=/a/**,/b") and long (name + args) forms into "Name=args" strings; for predicates only Path globs are kept. */
    private static void predicatesOrFilters(List<MiniYaml.Entry> entries, boolean predicates, List<String> out) {
        if (entries == null) return;
        Map<String, String> names = new TreeMap<>();
        Map<String, List<String>> args = new TreeMap<>();
        for (MiniYaml.Entry e : entries) {
            Matcher m = Pattern.compile("^\\w+\\[(\\d+)](?:\\.(.+))?$").matcher(e.key());
            if (!m.matches()) continue;
            String idx = m.group(1), sub = m.group(2);
            if (sub == null) {
                String v = e.value().strip();
                if (predicates) {
                    if (v.startsWith("Path=")) for (String x : v.substring(5).split(",")) out.add(x.strip());
                } else out.add(v);
            } else if (sub.equals("name")) names.put(idx, e.value().strip());
            else if (sub.startsWith("args")) args.computeIfAbsent(idx, x -> new ArrayList<>()).add(e.value().strip());
        }
        for (Map.Entry<String, String> n : names.entrySet()) {
            List<String> a = args.getOrDefault(n.getKey(), List.of());
            if (predicates) {
                if (n.getValue().equals("Path")) for (String x : a) for (String y : x.split(",")) out.add(y.strip());
            } else out.add(n.getValue() + "=" + String.join(",", a));
        }
    }

    private static boolean isPublic(String path, Set<String> prefixes) {
        for (String p : prefixes) {
            String q = p.endsWith("/**") ? p.substring(0, p.length() - 3) : p;
            if (q.endsWith("/")) q = q.substring(0, q.length() - 1);
            if (q.isEmpty()) continue;
            if (path.equals(q) || path.startsWith(q + "/")) return true;
        }
        return false;
    }

    private void judgeEndpoint(Route r, SpringModel.Endpoint e, String gwPath, boolean publicPath, boolean roleCheck) {
        SpringModel.Op op = e.op;
        boolean mutating = Set.of("POST", "PUT", "PATCH", "DELETE", "ANY").contains(e.verb);
        boolean sensitive = mutating && (SENSITIVE.matcher(e.raw).find() || SENSITIVE.matcher(op.method).find());
        boolean owner = OWNER_VAR.matcher(e.raw).find();
        if (!sensitive && !owner) return;
        Path file = root.resolve(op.file);
        String src = source(file);
        int[] lines = Lexer.lineStarts(src);
        // The handler's own annotations (upwards until the previous member ends) and its signature (down to its '{').
        StringBuilder before = new StringBuilder(), header = new StringBuilder();
        for (int l = op.line - 1; l >= 1 && l > op.line - 15; l--) {
            String t = Lexer.lineText(src, lines, l).strip();
            if (!t.startsWith("@") && (t.endsWith("}") || t.endsWith(";") || t.endsWith("{"))) break;
            before.append(t).append('\n');
        }
        for (int l = op.line; l <= lines.length && l < op.line + 15; l++) {
            String t = Lexer.lineText(src, lines, l);
            header.append(t).append('\n');
            if (!t.strip().startsWith("@") && t.contains("{")) break;
        }
        String methodBlock = before.toString() + header;
        boolean methodSecurity = METHOD_SECURITY.matcher(methodBlock).find();
        for (String a : op.owner.anns.keySet()) if (a.equals("PreAuthorize") || a.equals("Secured") || a.equals("RolesAllowed")) methodSecurity = true;
        if (methodSecurity) return;
        if (sensitive) {
            if (publicPath) {
                add(Sev.HIGH, "GATEWAY_SENSITIVE_PUBLIC", op.where(),
                        e.verb + " " + gwPath + " (" + op.display() + ") is reachable through gateway route " + r.id() + " without authentication",
                        Lexer.lineText(src, lines, op.line), "require authentication for this path at the gateway and an explicit role check in the service");
            } else if (!roleCheck) {
                add(Sev.MEDIUM, "GATEWAY_SENSITIVE_NO_ROLE", op.where(),
                        e.verb + " " + gwPath + " (" + op.display() + ") is open to any authenticated user through route " + r.id()
                                + ": the gateway only checks that a token is valid and the handler has no @PreAuthorize/@Secured/@RolesAllowed",
                        Lexer.lineText(src, lines, op.line),
                        "restrict it to the roles or internal callers that need it (role check at the gateway or method security in the service), or do not route it at all if only other services call it");
            }
        } else if ("GET".equals(e.verb) || "ANY".equals(e.verb)) {
            if (IDENTITY_USE.matcher(header).find()) return;
            add(Sev.MEDIUM, "GATEWAY_OWNER_ID_IN_PATH", op.where(),
                    e.verb + " " + gwPath + " (" + op.display() + ") takes the owner's id from the URL and does not read the caller's identity,"
                            + " so any user" + (publicPath ? "" : " with a valid token") + " can read another user's data by changing it",
                    Lexer.lineText(src, lines, op.line),
                    "take the user from the authenticated identity (Principal, or the header the gateway sets) and compare it with the path id");
        }
    }

    /** Services the gateway routes to that also publish a host port in Compose can be called around the gateway's checks. */
    private void bypass(Set<Path> routedDirs, Set<Path> gatewayDirs) {
        Map<String, List<String>> byCompose = new TreeMap<>();
        Map<String, Integer> lineOf = new HashMap<>();
        for (ComposeService s : services) {
            if (s.contextDir() == null || s.ports().isEmpty() || gatewayDirs.contains(s.contextDir()) || !routedDirs.contains(s.contextDir())) continue;
            byCompose.computeIfAbsent(s.composeRel(), x -> new ArrayList<>()).add(s.name() + " (" + String.join(", ", s.ports()) + ")");
            lineOf.putIfAbsent(s.composeRel(), s.portsLine());
        }
        for (Map.Entry<String, List<String>> e : byCompose.entrySet()) {
            add(Sev.MEDIUM, "COMPOSE_BYPASSES_GATEWAY", e.getKey() + ":" + lineOf.get(e.getKey()),
                    e.getValue().size() + " service(s) behind the gateway also publish a host port, so their APIs can be called directly without the gateway's authentication: "
                            + String.join(", ", e.getValue()),
                    null, "drop the ports: mapping (services still reach each other on the Compose network) or use expose:, or enforce authentication in each service");
        }
    }

    // ---------------------------------------------------------------- output

    private void print(boolean json, PrintStream out) {
        Map<String, Integer> totals = new LinkedHashMap<>();
        for (Sev s : Sev.values()) totals.put(s.name(), 0);
        for (Finding f : findings) totals.merge(f.sev().name(), 1, Integer::sum);
        List<String> limits = List.of(
                "Spring profiles other than those Compose activates, env_file contents, Kubernetes manifests and Config Server/Vault values were not read",
                "gateway authorization is inferred from code patterns; Spring Security rules are not evaluated per path",
                "transaction checks follow fields of known client types; calls through helper methods or other beans are not traced");
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "audit");
            Map<String, Object> scanned = new LinkedHashMap<>();
            scanned.put("composeFiles", composeFiles);
            scanned.put("configFiles", configs.stream().map(ConfigFile::rel).distinct().count());
            scanned.put("javaFiles", javaFiles.size());
            o.put("scanned", scanned);
            o.put("totals", totals);
            List<Object> fs = new ArrayList<>();
            for (Finding f : findings) {
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("severity", f.sev().name());
                r.put("code", f.code());
                r.put("location", f.where());
                r.put("message", f.message());
                r.put("evidence", f.evidence());
                r.put("fix", f.fix());
                fs.add(r);
            }
            o.put("findings", fs);
            o.put("notes", new ArrayList<>(notes));
            o.put("notChecked", limits);
            out.println(Json.write(o));
            return;
        }
        out.printf("GUARDIAN AUDIT v%s (static, read-only: deployment, configuration, transactions, gateway exposure)%n", Guardian.VERSION);
        out.printf("scanned: compose=%d config=%d java=%d%n", composeFiles, configs.stream().map(ConfigFile::rel).distinct().count(), javaFiles.size());
        if (findings.isEmpty()) out.printf("%nno findings%n");
        int n = 0;
        for (Finding f : findings) {
            out.printf("%n[%d] %-6s %s  %s%n", ++n, f.sev(), f.code(), f.where());
            out.printf("    %s%n", f.message());
            if (f.evidence() != null && !f.evidence().isBlank()) out.printf("    evidence: %s%n", f.evidence());
            out.printf("    fix: %s%n", f.fix());
        }
        out.printf("%nSUMMARY HIGH=%d MEDIUM=%d LOW=%d%n", totals.get("HIGH"), totals.get("MEDIUM"), totals.get("LOW"));
        for (String s : notes) out.printf("NOTE: %s%n", s);
        for (String s : limits) out.printf("NOT CHECKED: %s%n", s);
    }
}
