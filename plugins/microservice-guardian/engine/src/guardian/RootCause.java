package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.file.Path;
import java.time.Instant;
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
 * Root-cause analysis over local logs. Errors are grouped into incidents (by trace, correlation or request id; by time
 * window when there is none), classified with a knowledge base of Java/Spring failure signatures, linked across services
 * when an error names its downstream target, and turned into competing hypotheses, each with the evidence for it, the
 * evidence against it and what is missing. Log correlation is never treated as proof: no hypothesis is reported as
 * confirmed, and each lists how to confirm it (a check on the system or a controlled reproduction).
 */
final class RootCause {

    /** An origin failure starts in the service that logs it; a propagated one reports something that happened elsewhere. */
    enum Kind { ORIGIN, PROPAGATED, UNKNOWN }

    record Sig(String id, String category, Kind kind, Pattern match, String meaning, List<String> alternatives) {}

    private static Sig sig(String id, String category, Kind kind, String regex, String meaning, String... alternatives) {
        return new Sig(id, category, kind, Pattern.compile(regex), meaning, List.of(alternatives));
    }

    /** The knowledge base, most specific first. Patterns run over the exception chain lines and the message. */
    static final List<Sig> KB = List.of(
            sig("CIRCUIT_OPEN", "CIRCUIT_BREAKER", Kind.PROPAGATED, "CallNotPermittedException|CircuitBreaker '[^']*' is OPEN|NoFallbackAvailableException",
                    "a circuit breaker rejected the call without trying it: the downstream failed often enough before",
                    "the downstream is still failing", "the breaker thresholds are too sensitive for normal error rates"),
            sig("RETRY_EXHAUSTED", "RETRY", Kind.PROPAGATED, "MaxRetriesExceeded|RetryExhausted|ExhaustedRetryException|Retries exhausted",
                    "every retry attempt failed: the underlying error is in the attempts, not in the retry"),
            sig("DB_POOL_EXHAUSTED", "DATABASE", Kind.ORIGIN, "SQLTransientConnectionException|Connection is not available, request timed out|Pool timeout|HikariPool-\\d+ - Connection is not available",
                    "no free database connection within the pool's connection timeout",
                    "slow queries or long transactions hold connections", "the pool is too small for the load", "a connection leak (connections never returned)",
                    "the database is slow or unavailable"),
            sig("DB_UNREACHABLE", "DATABASE", Kind.ORIGIN, "CannotGetJdbcConnectionException|JDBCConnectionException|Communications link failure|ORA-125(41|14|05|70)|ORA-12170|ORA-17002|PSQLException: Connection to .* refused|SQLSTATE 08\\d\\d\\d|Connection to [\\w.-]+:\\d+ refused",
                    "the service could not open a database connection",
                    "the database or its listener is down", "network or firewall between service and database", "wrong URL, service name or credentials"),
            sig("DB_LOCK", "DATABASE", Kind.ORIGIN, "ORA-00060|ORA-00054|ORA-30006|deadlock detected|40P01|could not serialize access|PessimisticLockingFailureException|CannotAcquireLockException|LockTimeoutException|PessimisticLockException|LockAcquisitionException",
                    "a database lock conflict or deadlock", "two transactions update the same rows in different order", "a long transaction holds row locks"),
            sig("DB_CONSTRAINT", "DATABASE", Kind.ORIGIN, "DataIntegrityViolationException|ORA-00001|ORA-02291|ORA-02292|ORA-01400|duplicate key value|SQLSTATE 2350[1-5]|violates (unique|foreign key|not-null) constraint|exception.ConstraintViolationException",
                    "the data violates a database constraint", "a duplicate request (retry without idempotency)", "the caller sends incomplete data", "a schema constraint the code does not expect"),
            sig("DB_SCHEMA", "SCHEMA", Kind.ORIGIN, "ORA-00942|ORA-00904|relation \"?[\\w.]+\"? does not exist|column \"?[\\w.]+\"? does not exist|42P01|42703|SQLGrammarException|BadSqlGrammarException|Schema-validation|FlywayException|Validate failed: Migrations|LiquibaseException",
                    "the SQL does not match the database schema", "a migration did not run (or ran in a different order)", "the code expects a newer or older schema version"),
            sig("DB_RESOURCE", "DATABASE", Kind.ORIGIN, "ORA-01555|ORA-01652|ORA-04031|ORA-00018|ORA-00020|ORA-01013|too many clients|53300|57014|canceling statement due to statement timeout|QueryTimeoutException",
                    "the database ran out of a resource or cancelled a statement", "a heavy query", "connection limits shared by all services", "database-side timeouts"),
            sig("ORM", "ORM", Kind.ORIGIN, "LazyInitializationException|could not initialize proxy|OptimisticLock|StaleObjectStateException|NonUniqueResultException|IncorrectResultSizeDataAccessException|TransientPropertyValueException|TransientObjectException|detached entity passed to persist|EntityNotFoundException|EntityExistsException",
                    "the persistence context was used in a way Hibernate/JPA rejects", "an entity loaded outside a transaction", "concurrent updates of a versioned entity", "a query returning more rows than expected"),
            sig("REDIS", "CACHE", Kind.ORIGIN, "RedisConnectionFailureException|RedisCommandTimeoutException|Unable to connect to Redis|RedisSystemException|OOM command not allowed|READONLY You can't write|MOVED \\d+|LOADING Redis",
                    "Redis was unreachable, slow, full or read-only", "Redis down or failing over", "maxmemory reached", "network latency to Redis"),
            sig("KAFKA", "MESSAGING", Kind.ORIGIN, "org\\.apache\\.kafka|KafkaException|RecordTooLargeException|NotLeaderOrFollower|CommitFailedException|Offset commit failed|UnknownTopicOrPartition|not present in metadata|Failed to update metadata|ListenerExecutionFailedException|is not in the trusted packages|KafkaProducerException",
                    "a Kafka producer, consumer or broker problem", "broker or partition leader unavailable", "a poison message the consumer cannot process", "processing slower than max.poll.interval.ms (rebalance)"),
            sig("RABBIT", "MESSAGING", Kind.ORIGIN, "AmqpConnectException|AmqpIOException|AmqpRejectAndDontRequeueException|NOT_FOUND - no queue|PRECONDITION_FAILED|ShutdownSignalException",
                    "a RabbitMQ connection, topology or consumer problem", "broker unreachable", "queue or exchange missing or declared differently", "a message the listener rejects"),
            sig("SECURITY", "SECURITY", Kind.ORIGIN, "AccessDeniedException|BadCredentialsException|InvalidBearerTokenException|JwtValidationException|Jwt expired|ExpiredJwtException|InsufficientAuthenticationException|AuthenticationCredentialsNotFoundException|AuthenticationException|SSLHandshakeException|PKIX path building failed|CertificateExpiredException",
                    "authentication, authorisation or TLS rejected the request", "an expired or wrong-audience token", "clock skew between token issuer and this service",
                    "a missing role or scope", "an untrusted or expired certificate"),
            sig("DEPLOYMENT", "DEPLOYMENT_VERSION", Kind.ORIGIN, "NoSuchMethodError|NoClassDefFoundError|ClassNotFoundException|IncompatibleClassChangeError|AbstractMethodError|UnsupportedClassVersionError|LinkageError|Unsupported class file major version|NoSuchFieldError",
                    "the classes at runtime do not match the classes the code was compiled against", "mixed library versions on the classpath",
                    "a service deployed with an older shared library", "a runtime JDK older than the build target"),
            sig("CONFIGURATION", "CONFIGURATION", Kind.ORIGIN, "BeanCreationException|UnsatisfiedDependencyException|NoSuchBeanDefinitionException|Could not resolve placeholder|Failed to bind properties|ConfigDataResourceNotFoundException|APPLICATION FAILED TO START|PortInUseException|Address already in use|Failed to configure a DataSource|BindValidationException|InvalidConfigurationPropertyValueException",
                    "the application context or its configuration is invalid in this environment", "a missing environment variable or profile", "a property renamed in a newer version", "a port already taken"),
            sig("JVM", "JVM_RESOURCE", Kind.ORIGIN, "OutOfMemoryError|StackOverflowError|GC overhead limit|unable to create native thread|unable to create new native thread|Too many open files|RejectedExecutionException|Metaspace",
                    "the JVM or a thread pool ran out of a resource", "a memory leak", "the heap or container limit too small for the load", "unbounded recursion", "a saturated executor"),
            sig("SERIALIZATION", "SERIALIZATION", Kind.ORIGIN, "HttpMessageNotReadableException|JsonParseException|MismatchedInputException|InvalidDefinitionException|UnrecognizedPropertyException|InvalidFormatException|HttpMessageConversionException|feign\\.codec\\.DecodeException|SerializationException|DeserializationException",
                    "a payload could not be (de)serialised", "producer and consumer DTOs differ (version skew)", "unexpected null or format", "a missing Jackson module (dates, Kotlin, records)"),
            sig("VALIDATION", "VALIDATION", Kind.ORIGIN, "MethodArgumentNotValidException|jakarta\\.validation\\.ConstraintViolationException|javax\\.validation\\.ConstraintViolationException|MissingServletRequestParameterException|MethodArgumentTypeMismatchException|HandlerMethodValidationException",
                    "the request failed validation", "a caller sends data the contract does not allow", "a contract change the caller has not picked up"),
            sig("TIMEOUT", "TIMEOUT", Kind.PROPAGATED, "SocketTimeoutException|Read timed out|connect timed out|ReadTimeoutException|ConnectTimeoutException|HttpTimeoutException|java\\.util\\.concurrent\\.TimeoutException|Did not observe any item|timed out after|ResourceAccessException.*timed out|TimeoutException",
                    "the caller stopped waiting: the work it waited for was slow or stuck elsewhere",
                    "the downstream is slow (its own dependency, GC, locks)", "the caller's timeout is shorter than the operation needs", "network latency or packet loss"),
            sig("NETWORK", "NETWORK", Kind.PROPAGATED, "ConnectException|Connection refused|No route to host|UnknownHostException|Connection reset|Broken pipe|NoHttpResponseException|Connection prematurely closed|PrematureCloseException|No servers available for service|Load balancer does not contain an instance|NoRouteToHostException",
                    "the caller could not reach its target", "the target is down or restarting", "wrong host or port (configuration)", "DNS or service-discovery problem", "network policy or firewall"),
            sig("DOWNSTREAM_5XX", "DOWNSTREAM_ERROR", Kind.PROPAGATED, "FeignException\\$(InternalServerError|ServiceUnavailable|BadGateway|GatewayTimeout)|HttpServerErrorException|\\[5\\d\\d[^\\]]*\\] during|WebClientResponseException\\$(InternalServerError|ServiceUnavailable|BadGateway|GatewayTimeout)|\\b50[0234] (Internal Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)",
                    "the downstream answered with a server error: its own logs hold the cause"),
            sig("DOWNSTREAM_4XX", "CLIENT_ERROR", Kind.PROPAGATED, "FeignException\\$(NotFound|BadRequest|Unauthorized|Forbidden|Conflict|MethodNotAllowed|UnprocessableEntity)|HttpClientErrorException|\\[4\\d\\d[^\\]]*\\] during|WebClientResponseException\\$(NotFound|BadRequest|Unauthorized|Forbidden|Conflict)",
                    "the downstream rejected the request: the caller sent something the contract or the data does not allow",
                    "an API contract mismatch (see the contracts and impact commands)", "missing or expired credentials", "the resource does not exist"),
            sig("APPLICATION", "APPLICATION", Kind.ORIGIN, "NullPointerException|IllegalStateException|IllegalArgumentException|ArithmeticException|ClassCastException|IndexOutOfBoundsException|NumberFormatException|UnsupportedOperationException|ConcurrentModificationException|NoSuchElementException",
                    "a defect or unhandled case in the service's own code", "unexpected input from a caller", "a state the code does not handle"));

    /** Evidence to collect, per technology seen in the errors. */
    static final Map<String, List<String>> STRATEGY = new LinkedHashMap<>();
    static {
        STRATEGY.put("OpenFeign", List.of("the client name, method and URL in the error ([status] during [VERB] to [url] [Client#method])",
                "spring.cloud.openfeign.client.config.<client>.connect-timeout / read-timeout and whether a retryer is set",
                "the callee's access log and error log for the same trace id and time", "RetryableException is an I/O failure; FeignException$<Status> is an HTTP answer from the callee"));
        STRATEGY.put("Hibernate/JPA", List.of("the SQL and bind values in a non-production environment (org.hibernate.SQL=DEBUG, org.hibernate.orm.jdbc.bind=TRACE)",
                "the transaction boundary of the failing method (@Transactional, open-in-view)", "the entity's @Version column and concurrent writers for optimistic-lock errors"));
        STRATEGY.put("HikariCP", List.of("pool metrics for the window: hikaricp_connections_active, _pending, _timeout_total",
                "leakDetectionThreshold to find connections not returned", "maximum-pool-size × instances of every service against the database's connection limit"));
        STRATEGY.put("Oracle", List.of("the ORA- code and its documented meaning", "an AWR/ASH report for the incident window", "v$session / dba_blockers for lock waits",
                "the alert log (ORA-04031, ORA-01555) and the listener log (ORA-125xx)"));
        STRATEGY.put("PostgreSQL", List.of("the SQLSTATE in the error", "pg_stat_activity (state, wait_event) and pg_locks during the incident",
                "log_min_duration_statement output for slow statements", "max_connections against the pool sizes of all services"));
        STRATEGY.put("Redis", List.of("SLOWLOG GET and LATENCY DOCTOR on the Redis server", "INFO memory / clients (maxmemory, evictions, connected_clients)",
                "the client command timeout and failover events in the time window"));
        STRATEGY.put("Kafka", List.of("consumer group lag (kafka-consumer-groups --describe)", "dead-letter records and their exception headers",
                "broker logs for partition leadership changes", "max.poll.interval.ms against the listener's processing time; serializer and trusted-package settings"));
        STRATEGY.put("RabbitMQ", List.of("the broker's management view: queue exists, bindings, consumers, unacked messages", "the dead-letter queue", "connection and channel close reasons in the broker log"));
        STRATEGY.put("Spring Security", List.of("which filter or rule rejected the request (org.springframework.security=DEBUG in a non-production environment)",
                "token claims (exp, nbf, aud, iss) and clock difference between issuer and this service", "the certificate chain and expiry for TLS errors"));
        STRATEGY.put("JVM", List.of("GC logs (-Xlog:gc*) for the window", "a heap dump on OutOfMemoryError (-XX:+HeapDumpOnOutOfMemoryError)", "a thread dump during the incident (jcmd <pid> Thread.print)",
                "container memory limit against heap settings, and OOMKilled / restart events of the pod"));
        STRATEGY.put("Resilience4j", List.of("circuit breaker state transitions (/actuator/circuitbreakerevents)", "failure-rate threshold and sliding window", "the error that opened the breaker, earlier in the logs"));
    }

    static final Map<String, Pattern> TECH = new LinkedHashMap<>();
    static {
        TECH.put("OpenFeign", Pattern.compile("\\bfeign\\.|FeignException|@FeignClient"));
        TECH.put("Hibernate/JPA", Pattern.compile("org\\.hibernate|jakarta\\.persistence|javax\\.persistence|JpaSystemException|LazyInitialization|OptimisticLock"));
        TECH.put("HikariCP", Pattern.compile("Hikari|SQLTransientConnectionException|Connection is not available"));
        TECH.put("Oracle", Pattern.compile("ORA-\\d{5}|oracle\\.jdbc"));
        TECH.put("PostgreSQL", Pattern.compile("PSQLException|org\\.postgresql|SQLSTATE"));
        TECH.put("Redis", Pattern.compile("(?i)redis|lettuce|jedis"));
        TECH.put("Kafka", Pattern.compile("(?i)kafka"));
        TECH.put("RabbitMQ", Pattern.compile("(?i)rabbit|amqp"));
        TECH.put("Spring Security", Pattern.compile("springframework\\.security|AccessDenied|BadCredentials|Jwt|BearerToken|SSLHandshake|PKIX"));
        TECH.put("JVM", Pattern.compile("OutOfMemoryError|StackOverflowError|GC overhead|native thread|Too many open files|Metaspace"));
        TECH.put("Resilience4j", Pattern.compile("resilience4j|CallNotPermitted|CircuitBreaker"));
    }

    static final Pattern FEIGN_REF = Pattern.compile("\\[(\\d{3})[^\\]]*\\] during \\[(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\\] to \\[([^\\]\\s]+)\\]");
    static final Pattern VERB_URL = Pattern.compile("(?:executing|during|on|from) \\[?(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\\]? (?:request for \"|to \\[)?((?:https?|lb)://[^\\s\"\\]]+)");
    static final Pattern HOST_PORT = Pattern.compile("(?:Connection refused(?::\\s*(?:getsockopt|no further information)?:?)?|Connect to|connection timed out:|Failed to connect to|refused:)\\s*(?:[\\w.-]+/)?([A-Za-z][\\w.-]*|\\d+\\.\\d+\\.\\d+\\.\\d+):(\\d{2,5})");
    static final Pattern UNKNOWN_HOST = Pattern.compile("UnknownHostException:\\s*([\\w.-]+)");
    static final Pattern LB_SERVICE = Pattern.compile("(?:No servers available for service|does not contain an instance for the service|Load balancer does not have available server for client):?\\s*([\\w.-]+)");
    static final Pattern ASYNC_THREAD = Pattern.compile("(?i)task-\\d|async|ForkJoinPool|kafka|listener|consumer|scheduling|pool-\\d+-thread|reactor-|parallel-|boundedElastic|virtual|-C-\\d|executor|worker|rabbit|SimpleAsyncTaskExecutor");
    static final Pattern RESILIENCE_LINE = Pattern.compile("(?i)retrying|retry attempt|attempt \\d+|circuit ?breaker|fallback|bulkhead|rate ?limiter");

    /** One analysed log record. */
    static final class Ev {
        LogScanner.Event e;
        Sig sig;
        String technology;
        String targetRef, targetService, verb, url, status, inferredTarget;
        boolean firstInFile;
        int duplicates;
    }

    static final class Incident {
        String id, basis, idKind;
        final List<Ev> events = new ArrayList<>(), signals = new ArrayList<>();
        final Map<String, List<Ev>> byService = new LinkedHashMap<>();
        final List<String[]> links = new ArrayList<>();          // {from, to, evidence}
        final List<Map<String, Object>> hypotheses = new ArrayList<>();
        final Set<String> missing = new LinkedHashSet<>(), timing = new LinkedHashSet<>(), resilience = new LinkedHashSet<>(), duplicates = new LinkedHashSet<>();
        final Set<String> technologies = new LinkedHashSet<>();
        Long firstMs, lastMs;
    }

    static final int MAX_EVENTS = 50_000, MAX_INCIDENTS = 10;
    static final long WINDOW_MS = 60_000;

    final Path root;
    final ServiceGraph graph;
    final String traceFilter;
    final List<Ev> events = new ArrayList<>();
    final List<Incident> incidents = new ArrayList<>();
    final Set<String> logServices = new LinkedHashSet<>();
    final Set<String> notes = new LinkedHashSet<>();
    final Map<String, Integer> fileFirst = new LinkedHashMap<>();
    Map<String, Object> facts;
    boolean eventsCapped;

    private RootCause(Path root, ServiceGraph graph, String traceFilter) { this.root = root; this.graph = graph; this.traceFilter = traceFilter; }

    static RootCause analyze(Path logs, ServiceGraph graph, String trace, Charset fallback) throws IOException {
        RootCause rc = new RootCause(logs, graph, trace);
        Set<String> seenFiles = new LinkedHashSet<>();
        rc.facts = LogScanner.collect(logs, fallback, e -> {
            e.stack = null;
            boolean first = seenFiles.add(e.file);
            if (e.service != null) rc.logServices.add(e.service);
            boolean signal = !e.isEvent && e.rawWhat != null && RESILIENCE_LINE.matcher(e.rawWhat).find();
            if (!e.isEvent && !signal) return;
            if (trace != null && !trace.equals(e.trace)) return;
            if (rc.events.size() >= MAX_EVENTS) { rc.eventsCapped = true; return; }
            Ev v = rc.classify(e);
            v.firstInFile = first;
            rc.events.add(v);
        });
        rc.resolveTargets();
        rc.incidents();
        for (Incident i : rc.incidents) rc.analyse(i);
        return rc;
    }

    // ------------------------------------------------------------------ classification

    private static String text(LogScanner.Event e) {
        StringBuilder b = new StringBuilder();
        for (String l : e.chainLines) b.append(l).append('\n');
        if (e.rawWhat != null) b.append(e.rawWhat);
        return b.toString();
    }

    private Ev classify(LogScanner.Event e) {
        Ev v = new Ev();
        v.e = e;
        String all = text(e);
        String rootLine = e.chainLines.isEmpty() ? null : e.chainLines.get(e.chainLines.size() - 1);
        // the innermost cause decides the category; the outer exceptions and the message are the fallback
        if (rootLine != null) for (Sig s : KB) if (s.match().matcher(rootLine).find()) { v.sig = s; break; }
        if (v.sig == null) for (Sig s : KB) if (s.match().matcher(all).find()) { v.sig = s; break; }
        // a propagated root under a more telling outer wrapper (e.g. a DB pool timeout reported as a TimeoutException)
        if (v.sig != null && v.sig.kind() == Kind.PROPAGATED && !v.sig.id().equals("CIRCUIT_OPEN")) for (Sig s : KB) {
            if (s.kind() == Kind.ORIGIN && !s.id().equals("APPLICATION") && s.match().matcher(all).find()) { v.sig = s; break; }
        }
        for (Map.Entry<String, Pattern> t : TECH.entrySet()) if (t.getValue().matcher(all).find()) { v.technology = v.technology == null ? t.getKey() : v.technology + ", " + t.getKey(); }
        Matcher m = FEIGN_REF.matcher(all);
        if (m.find()) { v.status = m.group(1); v.verb = m.group(2); v.url = m.group(3); }
        else if ((m = VERB_URL.matcher(all)).find()) { v.verb = m.group(1); v.url = m.group(2); }
        if (v.url != null) {
            try { URI u = URI.create(v.url); v.targetRef = u.getHost() + (u.getPort() > 0 ? ":" + u.getPort() : ""); } catch (IllegalArgumentException ignored) { v.targetRef = null; }
        }
        if (v.targetRef == null && (m = HOST_PORT.matcher(all)).find()) v.targetRef = m.group(1) + ":" + m.group(2);
        if (v.targetRef == null && (m = UNKNOWN_HOST.matcher(all)).find()) v.targetRef = m.group(1);
        if (v.targetRef == null && (m = LB_SERVICE.matcher(all)).find()) v.targetRef = m.group(1);
        return v;
    }

    /** Maps a referenced host (and port) to a service: the project's graph first, then the services seen in the logs. */
    private void resolveTargets() {
        for (Ev v : events) {
            if (v.targetRef == null) continue;
            String host = v.targetRef, port = null;
            int c = host.lastIndexOf(':');
            if (c > 0) { port = host.substring(c + 1); host = host.substring(0, c); }
            if (graph != null) {
                ServiceGraph.Service s = graph.resolve(host, port == null ? -1 : Integer.parseInt(port));
                if (s != null && !s.external) { v.targetService = logName(s.name); continue; }
            }
            String n = bare(host);
            List<String> hits = new ArrayList<>();
            for (String s : logServices) if (s.equalsIgnoreCase(host) || bare(s).equals(n)) hits.add(s);
            if (hits.size() == 1) v.targetService = hits.get(0);
            else if (v.targetService == null && !host.matches("(?i)localhost|127\\.0\\.0\\.1|[\\d.]+")) v.targetService = host;   // named, but no logs from it
        }
    }

    /** The log's name for a project service (log names come from directories, JSON fields or the application name). */
    private String logName(String projectName) {
        for (String s : logServices) if (s.equalsIgnoreCase(projectName) || bare(s).equals(bare(projectName))) return s;
        return projectName;
    }

    static String bare(String s) { return s.toLowerCase(Locale.ROOT).replaceAll("[-_]?(service|svc|api|app|server|ms)$", ""); }

    // ------------------------------------------------------------------ incidents

    private void incidents() {
        Map<String, Incident> byTrace = new LinkedHashMap<>();
        List<Ev> loose = new ArrayList<>();
        for (Ev v : events) {
            if (v.e.trace == null) { loose.add(v); continue; }
            Incident i = byTrace.computeIfAbsent(v.e.trace, k -> {
                Incident n = new Incident();
                n.id = k;
                n.idKind = v.e.idKind == null ? "trace" : v.e.idKind;
                n.basis = "shared " + n.idKind + " id " + k;
                return n;
            });
            i.events.add(v);
        }
        loose.sort(Comparator.comparing((Ev v) -> v.e.ms == null ? Long.MAX_VALUE : v.e.ms));
        Incident cur = null;
        Long last = null;
        int n = 0;
        for (Ev v : loose) {
            if (cur == null || v.e.ms == null || last == null || v.e.ms - last > WINDOW_MS) {
                cur = new Incident();
                cur.id = "window-" + (++n);
                cur.basis = "time window only (no shared trace id): co-occurrence, the weakest form of correlation";
                byTrace.put(cur.id, cur);
            }
            cur.events.add(v);
            if (v.e.ms != null) last = v.e.ms;
        }
        List<Incident> all = new ArrayList<>(byTrace.values());
        all.removeIf(i -> i.events.stream().noneMatch(v -> v.e.isEvent && ("ERROR".equals(v.e.level) || "FATAL".equals(v.e.level) || v.e.root != null)));
        all.sort(Comparator.comparing((Incident i) -> -services(i).size()).thenComparing(i -> -i.events.size()));
        if (all.size() > MAX_INCIDENTS) notes.add(all.size() + " incidents found; the " + MAX_INCIDENTS + " involving the most services are analysed (use --trace <id> for another)");
        incidents.addAll(all.subList(0, Math.min(MAX_INCIDENTS, all.size())));
    }

    private static Set<String> services(Incident i) {
        Set<String> s = new LinkedHashSet<>();
        for (Ev v : i.events) if (v.e.service != null) s.add(v.e.service);
        return s;
    }

    /** An error proper: ERROR/FATAL, or any record with an exception. A WARN without one is context, not a failure. */
    private static boolean failure(Ev v) {
        return v.e.isEvent && ("ERROR".equals(v.e.level) || "FATAL".equals(v.e.level) || "SEVERE".equals(v.e.level) || !v.e.chain.isEmpty());
    }

    private static String svc(Ev v) { return v.e.service == null ? "?" : v.e.service; }

    private static String ts(Long ms) { return ms == null ? "no timestamp" : Instant.ofEpochMilli(ms).toString(); }

    private static String brief(Ev v) {
        String what = v.e.root != null ? v.e.root + (v.e.rootMsg.isEmpty() ? "" : ": " + v.e.rootMsg) : Redactor.shorten(v.e.rawWhat, 140);
        return svc(v) + " " + (v.e.level == null ? "" : v.e.level + " ") + "at " + (v.e.ts == null ? "?" : v.e.ts) + " (" + v.e.loc + "): " + Redactor.clean(what);
    }

    private void analyse(Incident in) {
        // order, duplicates and per-service failures
        in.events.sort(Comparator.comparing((Ev v) -> v.e.ms == null ? Long.MAX_VALUE : v.e.ms));
        for (Ev v : in.events) {
            if (v.e.ms != null) { if (in.firstMs == null) in.firstMs = v.e.ms; in.lastMs = v.e.ms; }
            if (!v.e.isEvent) { in.signals.add(v); continue; }
            if (!failure(v)) continue;
            in.byService.computeIfAbsent(svc(v), k -> new ArrayList<>()).add(v);
            if (v.technology != null) for (String t : v.technology.split(", ")) in.technologies.add(t);
        }
        in.events.removeAll(in.signals);
        duplicates(in);
        // cross-service links: an error that names its target, and that target failed in the same incident
        Set<String> failing = in.byService.keySet();
        Set<String> linked = new LinkedHashSet<>();
        for (Ev v : in.events) {
            if (v.targetService == null || v.targetService.equals(svc(v))) continue;
            String key = svc(v) + "→" + v.targetService;
            if (!linked.add(key)) continue;
            if (!failure(v)) continue;
            String ref = (v.verb == null ? "" : v.verb + " ") + (v.url == null ? v.targetRef : v.url) + (v.status == null ? "" : " answered " + v.status);
            if (failing.contains(v.targetService)) in.links.add(new String[] {svc(v), v.targetService, svc(v) + "'s error names " + ref + " (" + v.e.loc + ")"});
            else in.missing.add(svc(v) + "'s error names " + ref + ", but there are no error logs from " + v.targetService + " in this incident"
                    + (logServices.contains(v.targetService) ? " (it logged nothing for this " + in.idKind + ")" : " (no logs from it in the scan)") + ": what happened there is unknown");
        }
        // static call graph, when a project is given: possible links between failing services that no error names
        // a propagated error that names no target, in a trace where another service has an origin failure: a possible, unnamed link
        for (Ev v : in.events) {
            if (!failure(v) || v.sig == null || v.sig.kind() != Kind.PROPAGATED || v.targetService != null) continue;
            for (Map.Entry<String, List<Ev>> s : in.byService.entrySet()) {
                String b = s.getKey();
                if (b.equals(svc(v)) || linked.contains(svc(v) + "→" + b) || linked.contains(b + "→" + svc(v))) continue;
                Ev origin = s.getValue().stream().filter(x -> x.sig != null && x.sig.kind() == Kind.ORIGIN).findFirst().orElse(null);
                if (origin == null || graph != null && !graph.edges.isEmpty() && graph.edgeBetween(svc(v), b) == null) continue;
                linked.add(svc(v) + "→" + b);
                if (v.inferredTarget == null) v.inferredTarget = b;
                in.links.add(new String[] {svc(v), b, "inferred: " + svc(v) + "'s " + v.sig.category() + " (" + v.e.loc + ") names no target, and " + b + " has a "
                        + origin.sig.category() + " failure in the same " + (in.id.startsWith("window-") ? "time window" : in.idKind) + " — weaker evidence"});
            }
        }
        if (graph != null) for (String a : failing) for (String b : failing) {
            if (a.equals(b) || linked.contains(a + "→" + b) || linked.contains(b + "→" + a)) continue;
            ServiceGraph.Edge e = graph.edgeBetween(a, b);
            if (e != null) in.links.add(new String[] {a, b, "static graph: " + a + " can call " + b + " (" + String.join("; ", e.evidence).replaceAll("\\s+", " ") + ") — no error names it, weaker evidence"});
        }
        timing(in);
        resilience(in);
        hypotheses(in);
        missing(in);
    }

    private void duplicates(Incident in) {
        Map<String, List<Ev>> same = new LinkedHashMap<>();
        for (Ev v : in.events) same.computeIfAbsent(svc(v) + "|" + v.e.root + "|" + LogScanner.normalize(v.e.root != null ? v.e.rootMsg : String.valueOf(v.e.rawWhat)), k -> new ArrayList<>()).add(v);
        for (List<Ev> l : same.values()) {
            if (l.size() < 2) continue;
            Ev a = l.get(0);
            Set<String> outers = new LinkedHashSet<>(), locs = new LinkedHashSet<>();
            for (Ev v : l) { outers.add(String.valueOf(v.e.outer)); locs.add(v.e.file); }
            long span = l.get(l.size() - 1).e.ms != null && a.e.ms != null ? l.get(l.size() - 1).e.ms - a.e.ms : -1;
            boolean retryType = outers.stream().anyMatch(o -> o.contains("Retryable")) || (a.sig != null && (a.sig.kind() == Kind.PROPAGATED));
            if (outers.size() > 1 && span >= 0 && span <= 1000)
                in.duplicates.add(svc(a) + " logged the same " + a.e.root + " " + l.size() + " times within " + span + " ms through " + outers + ": likely log-and-rethrow, one failure counted " + l.size() + " times");
            else if (retryType)
                in.duplicates.add(svc(a) + " failed " + l.size() + " times with the same " + a.e.root + (span >= 0 ? " over " + span + " ms" : "") + ": repeated attempts (retries or repeated requests), one cause");
            else
                in.duplicates.add(svc(a) + " logged the same error " + l.size() + " times" + (span >= 0 ? " over " + span + " ms" : "") + ": counted as one failure");
            for (Ev v : l) v.duplicates = l.size();
        }
    }

    private void timing(Incident in) {
        for (String[] l : in.links) {
            if (l[2].startsWith("static graph")) continue;
            Ev caller = firstOf(in, l[0], true), callee = firstOf(in, l[1], false);
            if (caller == null || callee == null || caller.e.ms == null || callee.e.ms == null) continue;
            long d = caller.e.ms - callee.e.ms;
            boolean timeout = caller.sig != null && (caller.sig.id().equals("TIMEOUT") || caller.sig.id().equals("CIRCUIT_OPEN"));
            if (d >= 0) in.timing.add(l[0] + " failed " + d + " ms after " + l[1] + "'s first error: consistent with " + l[1] + " failing first");
            else if (timeout) in.timing.add(l[0] + " timed out " + (-d) + " ms before " + l[1] + " logged its error: consistent with " + l[1] + " still working when " + l[0] + " gave up");
            else in.timing.add(l[0] + " received " + l[1] + "'s failure " + (-d) + " ms before " + l[1] + " logged it: clock skew between the hosts, or " + l[1]
                    + " logs after answering (async appender) — the time order between these two services is not reliable");
        }
        boolean zoneless = in.events.stream().anyMatch(v -> v.e.zoneless), zoned = in.events.stream().anyMatch(v -> v.e.ts != null && !v.e.zoneless);
        if (zoneless && zoned) in.timing.add("some timestamps carry a time zone and some do not: zoneless ones were read as UTC, so cross-service order may be off by the zone offset");
        Set<String> async = new LinkedHashSet<>();
        for (Ev v : in.events) if (v.e.thread != null && ASYNC_THREAD.matcher(v.e.thread).find()) async.add(svc(v) + " [" + v.e.thread + "]");
        if (!async.isEmpty()) in.timing.add("errors on asynchronous threads " + async + ": the work was handed off, so log order is not call order, and the trace id survives only if the executor or listener propagates it");
        Set<String> spans = new LinkedHashSet<>();
        for (Ev v : in.events) if (v.e.span != null) spans.add(v.e.span);
        if (!spans.isEmpty()) in.timing.add(spans.size() + " distinct span id(s) in this trace: parent/child order of spans is not in the logs, use the tracing backend for the call tree");
    }

    private static Ev firstOf(Incident in, String service, boolean propagatedOnly) {
        for (Ev v : in.events) if (svc(v).equals(service) && (!propagatedOnly || v.targetService != null)) return v;
        for (Ev v : in.events) if (svc(v).equals(service)) return v;
        return null;
    }

    private void resilience(Incident in) {
        Map<String, Integer> timeouts = new LinkedHashMap<>();
        for (Ev v : in.events) {
            if (v.sig == null) continue;
            switch (v.sig.id()) {
                case "CIRCUIT_OPEN": in.resilience.add(svc(v) + ": circuit breaker open (" + v.e.loc + ") — later failures from it are fast rejections, not new evidence about the target's state"); break;
                case "RETRY_EXHAUSTED": in.resilience.add(svc(v) + ": retries exhausted (" + v.e.loc + ") — look at the attempts' errors for the cause"); break;
                case "TIMEOUT": {
                    String t = v.targetService != null ? v.targetService : v.inferredTarget;
                    timeouts.merge(svc(v) + (t == null ? "" : " → " + t + (v.targetService == null ? " (inferred)" : "")), 1, Integer::sum);
                    break;
                }
                default: break;
            }
        }
        for (Map.Entry<String, Integer> t : timeouts.entrySet()) {
            String s = t.getKey() + ": " + t.getValue() + " timeout(s)";
            if (graph != null && t.getKey().contains(" → ")) {
                String[] p = t.getKey().replace(" (inferred)", "").split(" → ");
                ServiceGraph.Edge e = graph.edgeBetween(p[0], p[1]);
                if (e != null) s += "; configured: " + (e.resilience.containsKey("timeout") ? e.resilience.get("timeout") : "no timeout configured (client defaults)")
                        + (e.resilience.containsKey("retry") ? "; retry: " + e.resilience.get("retry") : "");
            }
            if (t.getValue() > 1) s += " — repeated timeouts against a slow service add load to it (retry amplification)";
            in.resilience.add(s);
        }
        for (Ev v : in.signals) in.resilience.add(svc(v) + " " + (v.e.level == null ? "" : v.e.level + " ") + "at " + v.e.ts + ": " + Redactor.shorten(Redactor.clean(v.e.rawWhat), 160) + " (" + v.e.loc + ")");
    }

    private void hypotheses(Incident in) {
        Map<String, Integer> score = new LinkedHashMap<>();
        Map<String, List<String>> pro = new LinkedHashMap<>(), con = new LinkedHashMap<>();
        Long earliest = in.events.stream().filter(RootCause::failure).map(v -> v.e.ms).filter(x -> x != null).min(Long::compare).orElse(null);
        Set<String> earliestServices = new LinkedHashSet<>();
        for (Ev v : in.events) if (failure(v) && earliest != null && earliest.equals(v.e.ms)) earliestServices.add(svc(v));
        for (Map.Entry<String, List<Ev>> s : in.byService.entrySet()) {
            String name = s.getKey();
            List<String> p = new ArrayList<>(), c = new ArrayList<>();
            int sc = 0;
            for (String[] l : in.links) {
                boolean weak = l[2].startsWith("static graph") || l[2].startsWith("inferred");
                if (l[1].equals(name)) { sc += weak ? 1 : 3; p.add(weak ? l[0] + " may have been waiting on it — " + l[2] : l[0] + " failed calling it: " + l[2]); }
                if (l[0].equals(name)) { sc -= weak ? 1 : 3; c.add(weak ? "it may have been waiting on " + l[1] + ", which also failed — " + l[2] : "its own error names " + l[1] + ", which also failed: it looks like a symptom of " + l[1]); }
            }
            Ev best = s.getValue().stream().filter(v -> v.sig != null && v.sig.kind() == Kind.ORIGIN).findFirst().orElse(s.getValue().get(0));
            if (best.sig != null && best.sig.kind() == Kind.ORIGIN) { sc += 2; p.add("its error is " + best.sig.category() + " (" + best.sig.id() + "), a failure that starts where it is logged: " + best.sig.meaning()); }
            else if (best.sig != null) { sc -= 1; c.add("its errors are " + best.sig.category() + " (" + best.sig.meaning() + ")"); }
            else c.add("its error matches no known signature (UNCLASSIFIED)");
            if (earliestServices.contains(name)) {
                if (earliestServices.size() == 1) { sc += 1; p.add("earliest error in the incident (" + ts(earliest) + ")"); }
                else p.add("tied for the earliest error with " + (earliestServices.size() - 1) + " other service(s) at " + ts(earliest) + ": order alone cannot separate them");
            } else if (earliest != null && s.getValue().get(0).e.ms != null) {
                c.add("its first error is " + (s.getValue().get(0).e.ms - earliest) + " ms after the incident's earliest (" + String.join(", ", earliestServices) + ")");
            }
            score.put(name, sc);
            pro.put(name, p);
            con.put(name, c);
        }
        List<String> ranked = new ArrayList<>(score.keySet());
        ranked.sort((a, b) -> score.get(b) - score.get(a));
        boolean weakBasis = in.id.startsWith("window-");
        int top = ranked.isEmpty() ? 0 : score.get(ranked.get(0));
        long tiedTop = ranked.stream().filter(r -> score.get(r) == top).count();
        for (String name : ranked) {
            int sc = score.get(name);
            String label = sc == top && sc > 0 && tiedTop == 1 && !weakBasis ? "LEADING" : sc >= 0 || sc == top ? "POSSIBLE" : "UNLIKELY";
            Ev best = in.byService.get(name).stream().filter(v -> v.sig != null && v.sig.kind() == Kind.ORIGIN).findFirst().orElse(in.byService.get(name).get(0));
            Map<String, Object> h = new LinkedHashMap<>();
            h.put("label", label);
            h.put("service", name);
            h.put("statement", "the incident starts in " + name + (best.sig == null ? "" : " with a " + best.sig.category().toLowerCase(Locale.ROOT).replace('_', ' ') + " failure"));
            h.put("score", sc);
            h.put("supporting", pro.get(name));
            h.put("contradicting", con.get(name));
            h.put("error", brief(best));
            List<String> alts = best.sig == null ? List.of() : best.sig.alternatives();
            h.put("competingExplanations", alts);
            List<String> verify = new ArrayList<>();
            if (best.technology != null) for (String t : best.technology.split(", ")) verify.addAll(STRATEGY.getOrDefault(t, List.of()));
            verify.add("reproduce in a non-production environment: make " + name + " fail the same way (e.g. "
                    + (best.sig == null ? "the same input" : reproduction(best.sig)) + ") and check that the callers fail as in these logs");
            h.put("toConfirm", verify);
            in.hypotheses.add(h);
        }
        if (tiedTop > 1 && top > 0) in.missing.add(tiedTop + " hypotheses score the same: the logs do not separate them; the checks under \"to confirm\" do");
        if (weakBasis && !ranked.isEmpty()) in.missing.add("no trace or correlation id links these errors: they are grouped only because they happened within " + (WINDOW_MS / 1000) + " s of each other");
    }

    private static String reproduction(Sig s) {
        switch (s.category()) {
            case "DATABASE": return s.id().equals("DB_POOL_EXHAUSTED") ? "hold all pool connections with slow queries or a lowered maximum-pool-size under load" : "stop or slow the database, or lock the rows";
            case "SCHEMA": return "run the service against a schema without the pending migration";
            case "CACHE": return "stop Redis or add latency to it";
            case "MESSAGING": return "stop the broker or publish the failing message again to a test topic/queue";
            case "SECURITY": return "send the same request with an expired token or without the role";
            case "DEPLOYMENT_VERSION": return "start it with the same artifact versions as production";
            case "CONFIGURATION": return "start it with the production profile and environment variables";
            case "JVM_RESOURCE": return "run a load test with the production memory limits";
            default: return "replay the failing request";
        }
    }

    private void missing(Incident in) {
        for (Ev v : in.events) if (v.firstInFile && failure(v) && v.e.ms != null && v.e.ms.equals(in.firstMs))
            in.missing.add(v.e.file + " starts with this incident's earliest error: earlier records (a possible cause) may be in a rotated or missing log file");
        boolean anyStack = in.events.stream().anyMatch(v -> !v.e.chainLines.isEmpty());
        if (!anyStack) in.missing.add("no exception types or stack traces in these errors: categories rest on message text only");
        for (Ev v : in.events) if (v.sig != null && v.sig.kind() == Kind.PROPAGATED && v.targetService == null && !v.sig.id().equals("CIRCUIT_OPEN") && !v.sig.id().equals("RETRY_EXHAUSTED")) {
            in.missing.add(svc(v) + "'s " + v.sig.category() + " error (" + v.e.loc + ") does not name what it was calling: its downstream must come from code, configuration or a tracing backend");
            break;
        }
        if (in.byService.size() == 1 && graph == null) in.missing.add("errors from one service only: its callers and dependencies are not in these logs (pass --project to use the static call graph)");
        if (in.events.stream().allMatch(v -> v.e.ts == null)) in.missing.add("no timestamps: order of events is unknown");
        if (!in.id.startsWith("window-") && !"trace".equals(in.idKind)) in.missing.add("grouped by a " + in.idKind + " id set by the application, not by distributed tracing: whether every hop propagates it is unverified");
    }

    // ------------------------------------------------------------------ command

    static final String NOTE = "Hypotheses rank what the logs support; they are not findings of fact. Correlation in logs (same id, close timestamps) is not causation: "
            + "confirm with the listed checks or a controlled reproduction before acting on a root cause. Logs outside the scan, sampling and clock differences can change the picture.";

    static int command(Path logs, String project, String trace, Charset fallback, boolean json, PrintStream out) throws IOException {
        ServiceGraph g = null;
        if (project != null) {
            if (!JavaIndex.available()) throw new IllegalArgumentException("--project needs a JDK (the static graph uses the system Java compiler); run without it, or with a JDK");
            g = ServiceGraph.build(Path.of(project).toAbsolutePath().normalize(), fallback);
        }
        RootCause rc = analyze(logs, g, trace, fallback);
        if (json) out.println(Json.write(rc.json()));
        else rc.print(out);
        return 0;
    }

    private Map<String, Object> json() {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("engine", "microservice-guardian " + Guardian.VERSION);
        o.put("kind", "root-cause-analysis");
        o.put("scan", facts);
        o.put("project", graph == null ? null : graph.root.toString());
        o.put("eventsCapped", eventsCapped);
        List<Object> list = new ArrayList<>();
        for (Incident i : incidents) {
            Map<String, Object> x = new LinkedHashMap<>();
            x.put("id", Redactor.clean(i.id));
            x.put("basis", Redactor.clean(i.basis));
            x.put("window", ts(i.firstMs) + " .. " + ts(i.lastMs));
            x.put("services", new ArrayList<>(i.byService.keySet()));
            List<Object> evs = new ArrayList<>();
            for (Ev v : i.events) {
                Map<String, Object> e = new LinkedHashMap<>();
                e.put("service", svc(v)); e.put("time", v.e.ts); e.put("level", v.e.level); e.put("location", v.e.loc);
                e.put("exception", v.e.root); e.put("outer", v.e.outer); e.put("message", Redactor.clean(v.e.rootMsg.isEmpty() ? Redactor.shorten(v.e.rawWhat, 200) : v.e.rootMsg));
                e.put("category", v.sig == null ? "UNCLASSIFIED" : v.sig.category()); e.put("signature", v.sig == null ? null : v.sig.id());
                e.put("origin", v.sig == null ? "UNKNOWN" : v.sig.kind().name()); e.put("technology", v.technology); e.put("target", v.targetService);
                e.put("thread", v.e.thread); e.put("span", v.e.span); e.put("appFrame", v.e.appFrame);
                evs.add(e);
            }
            x.put("events", evs);
            List<Object> links = new ArrayList<>();
            for (String[] l : i.links) links.add(Map.of("from", l[0], "to", l[1], "evidence", Redactor.clean(l[2])));
            x.put("links", links);
            x.put("hypotheses", i.hypotheses);
            x.put("timing", new ArrayList<>(i.timing));
            x.put("resilience", new ArrayList<>(i.resilience));
            x.put("duplicates", new ArrayList<>(i.duplicates));
            x.put("missingEvidence", new ArrayList<>(i.missing));
            Map<String, Object> strat = new LinkedHashMap<>();
            for (String t : i.technologies) strat.put(t, STRATEGY.getOrDefault(t, List.of()));
            x.put("evidenceStrategies", strat);
            list.add(x);
        }
        o.put("incidents", list);
        o.put("notes", new ArrayList<>(notes));
        o.put("note", NOTE);
        return o;
    }

    private void print(PrintStream o) {
        o.println("GUARDIAN ROOT CAUSE v" + Guardian.VERSION + " | files=" + facts.get("files") + " records=" + facts.get("records") + " incidents=" + incidents.size()
                + (graph == null ? "" : " | project graph: " + graph.edges.size() + " edges"));
        if (incidents.isEmpty()) o.println("\nNo error incidents found" + (traceFilter == null ? "." : " for trace " + Redactor.clean(traceFilter) + "."));
        int n = 0;
        for (Incident i : incidents) {
            o.println();
            o.println("INCIDENT " + (++n) + " — " + Redactor.clean(i.basis) + " | " + ts(i.firstMs) + " .. " + ts(i.lastMs) + " | services: " + String.join(", ", i.byService.keySet()));
            o.println("  Timeline");
            for (Ev v : i.events) o.println("    " + brief(v) + "  [" + (v.sig == null ? "UNCLASSIFIED" : v.sig.category() + (v.sig.kind() == Kind.PROPAGATED ? ", propagated" : "")) + "]"
                    + (v.targetService == null ? "" : " → " + v.targetService));
            if (!i.links.isEmpty()) { o.println("  Cross-service links"); for (String[] l : i.links) o.println("    " + l[0] + " → " + l[1] + ": " + Redactor.clean(l[2])); }
            o.println("  Hypotheses (competing; none is confirmed by logs alone)");
            for (Map<String, Object> h : i.hypotheses) {
                o.println("    [" + h.get("label") + "] " + h.get("statement") + "  (score " + h.get("score") + ")");
                o.println("        error: " + h.get("error"));
                for (Object s : (List<?>) h.get("supporting")) o.println("        + " + s);
                for (Object s : (List<?>) h.get("contradicting")) o.println("        - " + s);
                List<?> alts = (List<?>) h.get("competingExplanations");
                if (!alts.isEmpty() && !"UNLIKELY".equals(h.get("label"))) o.println("        competing explanations inside " + h.get("service") + ": " + String.join("; ", alts.stream().map(String::valueOf).toList()));
                if ("LEADING".equals(h.get("label")) || "POSSIBLE".equals(h.get("label"))) {
                    o.println("        to confirm:");
                    for (Object s : (List<?>) h.get("toConfirm")) o.println("          · " + s);
                }
            }
            section(o, "Timing and clocks", i.timing);
            section(o, "Retries, timeouts, circuit breakers", i.resilience);
            section(o, "Duplicates", i.duplicates);
            section(o, "Missing evidence", i.missing);
        }
        if (!notes.isEmpty()) { o.println(); o.println("NOTES"); for (String x : notes) o.println("  - " + x); }
        if (eventsCapped) o.println("  - more than " + MAX_EVENTS + " error records: the rest were not analysed");
        o.println();
        o.println(NOTE);
    }

    private static void section(PrintStream o, String title, Set<String> lines) {
        if (lines.isEmpty()) return;
        o.println("  " + title);
        for (String l : lines) o.println("    - " + Redactor.clean(l));
    }
}
