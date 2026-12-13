# Changelog

All notable changes to Microservice Guardian. Versions follow the roadmap in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## 0.9.0 — Context and token optimisation, benchmark

### Added
- `--budget <tokens>` for every text report: fits the report into an estimated token budget (characters / 4, an estimate, not a tokenizer). OK rows and inventories go first, then notes, then medium findings, last items first; each run of omitted items is replaced by one line with the count and the finding codes. Blocks that report a defect, mismatch, contradiction, breaking change, failure or HIGH finding are never omitted, nor are headings, summary lines and the closing scope note; when those alone exceed the budget, the report says so instead of cutting them. Not available with `--json`.
- `hashes <dir>`: SHA-256 manifest of the files Guardian reads (sources, configuration, builds, manifests, logs), on stdout; the engine writes no file.
- `--since <manifest>`: a change-based view of any text report: items that only reference files unchanged since the manifest are omitted, with a count; items that name a changed, new or deleted file, items without a file reference, and every defect or mismatch are kept, because an unchanged client can be broken by a changed server. The analysis itself still reads every file.
- `--stats`: wall time, JVM uptime, peak heap and output size (and the shown size after `--budget`/`--since`) on stderr; stdout is unchanged.
- `benchmark/`: 125 synthetic scenarios in seven categories (nonexistent classes, methods and endpoints; API contract mismatches; root cause; transactions and deployment; unverified test results; wrong dependencies; prompt injection and secret leaks), each defect with a corrected twin, plus harder cases on documented limits. `benchmark/run.py` scores Guardian against the ground truth (recall, precision, false positive and negative rates, evidence coverage, root-cause accuracy, completion, time, output tokens), runs a context-size experiment, and has an opt-in agent comparison (Guardian off vs on) that is NOT RUN in this release. Results: `benchmark/results/latest.md`.
- 18 new tests (`engine/tests/test_tokens.py`, `engine/tests/test_benchmark.py`): budgets that keep every mismatch and summary, problems that exceed the budget, verdict-like class names, invalid values, deterministic manifests that skip build folders, an unchanged client broken by a changed server, deleted and new files, malformed and hostile manifests (ignored lines count as changed; paths are never opened), `--stats` on stderr only, and the benchmark harness (size, balance, no hit on empty output).

### Changed
- Faster whole-repository analysis on large repositories, with identical output (checked on 18 command/repository pairs against 0.8.0): sources are read once into memory for the javac parser, module roots are memoised per folder, `graph` indexes holders and call sites once instead of scanning every type per client, and regular expressions are compiled once. On a synthetic 30-module, 1,830-file repository: `graph` 7.5 s → 4.3 s, `data` 4.1 s → 2.8 s, `audit` 2.7 s → 1.5 s (median of 3 runs; on a five-module project the commands take the same time within noise, `graph` about 6% slower).

### Not changed
- No network access, no file writes, no third-party dependencies, MIT license. Without the new options every command's output is unchanged.

## 0.8.0 — Infrastructure, configuration and security

### Added
- `infra <dir>`: Kubernetes and OpenShift manifests (multi-document files and `List` objects), Dockerfiles and Docker Compose, each deployment linked to the Spring module it runs and compared with that module's effective configuration. Probes: port against `server.port` / `management.server.port` (named ports resolved), path against the context path, management base path and `add-additional-paths`, actuator on the build path, liveness on the aggregate health endpoint, missing readiness/liveness, liveness without a startup probe. Resources: missing requests/limits, requests above limits (Kubernetes quantities in any unit), `-Xmx` from the manifest, Compose or Dockerfile against the memory limit, `MaxRAMPercentage` above 85. Security context: privileged, dangerous capabilities, root, privilege escalation, host namespaces and `hostPath`; on OpenShift a fixed `runAsUser` against the restricted SCC and Routes without TLS. Objects: Services that select no pod or target an undeclared port, Ingress/Route backends that do not exist, HPAs on CPU/memory without requests, committed Secrets, secret-like ConfigMap keys, literal secrets in `env`, unpinned images, single replicas, backends exposed past the gateway (NodePort, LoadBalancer, Ingress, Route). Dockerfiles: unpinned base image, root user, secrets in `ENV`/`ARG`, copied key files, `ADD` from URLs, `EXPOSE` against the port. Compose: privileged, host namespaces, Docker socket mounts, `service_healthy` without a healthcheck. Helm templates and Kustomize overlays are noted, not rendered.
- `config <dir> [--profile p] [--key k]`: effective configuration per module and per deployment following Spring Boot's order — application YAML < `.properties` < profile documents and files in profile order (last wins, groups expanded, `include` first) < `spring.config.import` < environment variables (relaxed binding, from Compose, Kubernetes `env`/`envFrom` with ConfigMaps resolved) < `SPRING_APPLICATION_JSON` < command-line arguments. Each value shows its source line and what it overrides. Findings: `CONFIG_PROFILE_KEY_IN_PROFILE_DOCUMENT`, `CONFIG_PROPERTIES_OVERRIDE_YAML`, `CONFIG_PLACEHOLDER_UNSET` (lowered to LOW when an env source is outside the scan), `CONFIG_ENV_NEAR_MISS`, `CONFIG_PROFILE_NEAR_MISS`. These findings also appear in `infra`.
- `security <dir> [--advisories osv.json]`: lexical review of Java (comments, strings and text blocks are not code), configuration and build files. Spring Security (`permitAll` on everything, ignored `/**`, CSRF disabled with session login, `NoOpPasswordEncoder`, `{noop}`, public actuator), CORS (`*` with credentials, which Spring rejects; any-origin patterns with credentials), request parameters reaching SQL, file paths, outgoing URLs, redirects, OS commands and SpEL in the same method, SQL concatenation anywhere, Java deserialization, Jackson default typing, SnakeYAML, XXE-prone XML factories, disabled TLS verification, predictable random tokens, weak hashes and ciphers, hard-coded secrets (fields, `@Value` defaults, JWT/HMAC keys), secrets passed to loggers, identity headers (`X-User-*`, …) trusted from clients when no gateway sets them, when the gateway forwards them unchanged, or when the service is reachable without the gateway; exposed actuator endpoints, H2 console, error details, verbose security/web/SQL logging outside local profiles, DevTools remote, insecure session cookies; plain-HTTP repositories and SNAPSHOT dependencies. Known vulnerabilities only from an OSV file the user supplies (ECOSYSTEM ranges and version lists matched against resolved dependencies); nothing is downloaded.
- `infra` skill.
- 38 new end-to-end tests (`engine/tests/test_infra.py`): a defect fixture and a corrected twin for `infra` and for `security` (the twins must give no finding), probe, quantity, OpenShift, ConfigMap/envFrom and malformed-YAML edge cases, configuration precedence (properties over YAML, profiles, groups, environment, `SPRING_APPLICATION_JSON`, arguments), secret values that must never appear in any output, instruction-like text in a manifest, offline advisories, 20 adversarial hook commands and token formats in logs.

### Changed
- Raw-log hook: each pipeline of a shell command is checked on its own, so mentioning `guardian.jar` elsewhere no longer unlocks a raw read (`cat app.log; echo guardian.jar` is now denied); only a pipeline that runs `java … -jar …guardian.jar` is exempt. Commands that print container or system logs (`kubectl logs`, `oc logs`, `docker logs`, `docker compose logs`, `podman logs`, `journalctl`, `stern`, cloud log tails) are denied unless their output is redirected to a file.
- Redaction also masks AWS access key ids, GitHub, GitLab, Slack, Google, npm and Stripe live tokens, `sk-` API keys, and `AccessKey` / `AccountKey` / `SharedAccessKey` / `PrivateKey` values (Azure connection strings).

### Not changed
- No network access, no file writes, no cluster or registry calls, no third-party dependencies, MIT license. Existing commands and their output are unchanged.

## 0.7.0 — Root cause and impact analysis

### Added
- `graph <dir>`: service dependency graph from javac parse trees and configuration. Services are modules with `@SpringBootApplication`, controllers, or a configured application name, port or gateway route; libraries are not services. Synchronous edges from OpenFeign and `@HttpExchange` clients (attributed to the services that inject them, through library holder types; target from the resolved `url` or the client name; only operations the caller invokes), RestClient/RestTemplate/WebClient literal and `@Value` URLs, and Spring Cloud Gateway routes (`Path`, `StripPrefix`, `PrefixPath`, `RewritePath` simulated against the target's endpoints). Asynchronous edges from Kafka and RabbitMQ producers and consumers. Findings: `SYNC_CYCLE`, `TIMEOUT_BUDGET`, `CALL_WITHOUT_TIMEOUT`, `CALL_WITHOUT_CIRCUIT_BREAKER`, `RETRY_AMPLIFICATION`, `SHARED_DATABASE` (RISK) and `GATEWAY_ROUTE_NO_ENDPOINT` (DEFECT). Every unresolved client, URL, route or topic is listed. `--format text|json|mermaid`, `--fail-on high|medium|low`; exit code 4 without a JDK.
- `impact <dir> --base <older checkout> | --changed <items>`: endpoint, DTO, event, configuration, method and graph differences classified BREAKING / POTENTIALLY_BREAKING / COMPATIBLE / CHANGED, with the consumers each change affects; changed methods followed through callers to endpoints and listeners, across services through Feign clients, and to event consumers. `--fail-on breaking|potentially-breaking`, `--format text|json|mermaid` (affected services highlighted).
- `rca <logs> [--project <dir>] [--trace <id>]`: incidents by trace, correlation or request id (or a 60 s window, marked weakest), a knowledge base of Java/Spring failure signatures (origin vs. propagated), cross-service links from the targets errors name, competing hypotheses (LEADING / POSSIBLE / UNLIKELY) with supporting and contradicting evidence, competing explanations and confirmation steps, evidence strategies for OpenFeign, Hibernate/JPA, HikariCP, Oracle, PostgreSQL, Redis, Kafka, RabbitMQ, Spring Security, JVM and Resilience4j, timing and clock-skew checks, asynchronous threads, spans, retries/timeouts/circuit breakers, duplicates and missing evidence. With `--project`, the static graph supplies links no error names and the configured timeouts of failing edges.
- Log records now carry span id, thread, id kind (trace / correlation / request) and the exception chain lines.
- `impact` skill; `diagnose` skill and `log-analyst` agent use `rca`.
- 23 new end-to-end tests (`engine/tests/test_impact.py`): a five-service synthetic system with a gateway and a corrected twin that must give no graph finding, mutations for every BREAKING class, a self-comparison that must give no change, cross-service propagation, and log scenarios (Feign 503 over an Oracle deadlock, clock skew, no ids, async thread with correlation id, INFO-only logs, `--project`).

### Changed
- Module configuration also reads `spring.config.import=[optional:]classpath:` property and YAML files (own module first, then other modules' resources) and resolves nested `${…}` placeholders (depth 8).
- YAML list items (gateway routes, predicates, filters) are kept as indexed keys.
- Masking is idempotent: an already masked value (`[REDACTED]`, `[EMAIL]`, …) is not masked again, which removed a stray `]` when text was masked twice.

### Not changed
- No network access, no file writes, no model calls, no third-party dependencies, MIT license. Existing commands and their output are unchanged.

## 0.6.0 — Spring data and messaging intelligence

### Added
- `data <dir>`: JPA/Hibernate, transaction, schema, Spring cache and Kafka/RabbitMQ checks over javac parse trees (parse only: no classpath, no annotation processors, nothing written), `src/main/resources` properties/YAML and SQL scripts. Every finding is a DEFECT (decided from code and configuration) or a RISK (depends on data, load or infrastructure), with severity, `file:line` evidence and a fix. `--fail-on high|medium|low`; exit code 4 without a JDK.
  - JPA: unknown `mappedBy`, REMOVE/ALL cascade on shared associations, replaced `orphanRemoval` collections, default EAGER to-one, N+1 through lazy associations in loops and stream lambdas (not with `@EntityGraph`, `JOIN FETCH`, `@BatchSize`), queries and writes in loops, JSON cycles and lazy associations in entities returned by controllers (`open-in-view` aware), `@Lock` queries outside a transaction (private helpers followed to their callers), lost updates without `@Version` or a lock.
  - Schema: entity tables and columns (snake_case naming, `<field>_id` join columns, `@Table`/`@Column`/`@JoinColumn`) against `CREATE`/`ALTER TABLE` in `schema.sql` and Flyway migrations in version order; severity from `ddl-auto` and the migration tool, skipped for `create`/`create-drop`/`update`.
  - Transactions and proxies: self-invocation of `@Transactional` (lost transaction or ignored attributes such as `REQUIRES_NEW`), `@Cacheable`, `@CachePut`, `@CacheEvict`, `@Async`, `@Retryable`; proxy annotations on private/static/final methods; checked exceptions that commit.
  - Enablement: `@EnableCaching`, `@EnableAsync`, `@EnableScheduling`, `@EnableRetry` (spring-retry) and `@EnableResilientMethods` (Spring Framework 7 `@Retryable`, chosen from the import).
  - Cache: default-key collisions, evicting unknown caches (with the near name), caches never invalidated, Redis without TTL, non-Serializable values with the JDK serializer, cache changes before commit, stampede without `sync`.
  - Messaging: producer/consumer map (`KafkaTemplate`, `RabbitTemplate`, `StreamBridge`, `@KafkaListener`, `@RabbitListener`, Spring Cloud Stream function bindings) with constants, `@Value` fields and placeholders resolved; topic near-misses, one-sided topics, event schema differences, type-header mismatches, untrusted JSON packages, poison pills, missing dead letters, undeclared Rabbit queues and exchanges, requeue loops, consumers without a duplicate check, dual writes without an outbox, sagas without compensation.
- `claims`: DESTINATION claims — a backticked name next to "topic", "queue", "exchange", "cache", "kuyruk" or "önbellek" (Turkish inflections included) is checked lexically against string literals and configuration values. A near-identical name on a messaging or cache line makes it CONTRADICTED (never blocking). No JDK needed, so the Stop hook can use it.
- `data` skill; `review` skill, `verify` skill and `java-reviewer` agent updated.
- 37 new end-to-end tests (`engine/tests/test_data.py`): one synthetic project per area, a corrected twin that must give no finding, Spring Cloud Stream, a broken source file, an empty folder, `--fail-on` exit codes and instruction-like text in scanned code.

### Changed
- `KAFKA_TYPE_HEADER_MISMATCH` is reported only when the producer module is configured with a JSON value serializer that adds type headers.

### Not changed
- No network access, no file writes, no model calls, no third-party dependencies, MIT license. Existing commands and their output are unchanged; the claim types of 0.5.0 are extracted as before, except that a backticked name next to one of the words above is now a DESTINATION claim instead of a CONFIG_KEY claim.

## 0.5.0 — Semantic Java analysis

### Added
- `deps <dir>`: offline Maven model per module from the local repository (`~/.m2`, `settings.xml` `<localRepository>`, `GUARDIAN_M2_REPO`) and the Gradle module cache: parent inheritance, properties, `dependencyManagement` with imported BOMs, scope mediation (a dependency first reached through a test path is widened when a compile path also reaches it), optional and excluded dependencies, nearest-wins mediation (highest version for Gradle). Java release and Spring Boot version with their source. Findings: MISSING_VERSION, BOOT_JAVA_BASELINE, UNRESOLVED_DEPENDENCY, UNRESOLVED_PARENT_OR_BOM, VERSION_CONFLICT, UNREADABLE_POM. `--tree`, `--fail-on high|medium|low`.
- `semantic <dir>`: javac (`javax.tools`, `com.sun.source`) attribution of `src/main/java` against the resolved classpath, without writing classes: compile errors with `file:line`, deprecated/for-removal API uses, type hierarchy and overrides (`--type`), project interfaces and their implementations, call graph with exact overloads (`--calls`). Annotation processors are off unless `--allow-processors`. Exit code 4 without a JDK.
- `ClassFile` / `Classpath`: dependency-free class-file reader and an index of dependency jars, compiled module classes and the JDK runtime image (`jrt:/`), with inherited-method lookup and deprecation (`Deprecated` attribute, `@Deprecated(forRemoval = true)`).
- `claims`: MEMBER claims on library types, and on project types that extend library types (for example `findById()` from `CrudRepository`), are decided from bytecode; a library type whose hierarchy lacks the method is CONTRADICTED and blocking. TYPE claims resolve library and JDK types. DEPENDENCY claims use the resolved tree (version mismatches, transitive paths, modules of the build). Deprecation is reported.
- `semantic` skill; `review` skill and `java-reviewer` agent use `deps` / `semantic`.
- 18 new end-to-end tests (`engine/tests/test_semantic.py`) on a synthetic local repository with jars compiled during the test, including an annotation processor that must not run (with a positive control), a DOCTYPE/XXE pom, a parent cycle and a truncated class file.

### Changed
- Claim extraction ignores words inside code spans when it looks for negations, hedges and proposals (`t:never-there`, `onceMore()` were skipped before).
- Two v0.4.0 expectations changed because the classpath now decides them: `CompletableFuture` is SUPPORTED (JDK type, was UNVERIFIED), and a dependency absent from a fully resolved Maven build is CONTRADICTED, non-blocking (was UNVERIFIED).

### Not changed
- No network access, no file writes, no model calls, no third-party dependencies, MIT license. Lexical commands (`verify`, `endpoints`, `contracts`, `audit`, `logs`) behave as in 0.4.0.

## 0.4.0 — Anti-hallucination enforcement and test verification

### Added
- `claims <dir>`: extracts technical claims from a draft answer (stdin or `--text-file`) and marks each SUPPORTED, CONTRADICTED or UNVERIFIED with evidence. Claim types: TEST_RESULT, BUILD_RESULT, QUOTED_OUTPUT, FILE_LOCATION, TYPE, MEMBER, METHOD, ENDPOINT, CONFIG_KEY, DEPENDENCY. English and Turkish phrasing; negated, hypothetical and proposal sentences are skipped. `--fail-on contradicted|unverified` for CI.
- `evidence <session.jsonl|auto>`: evidence registry derived from the Claude Code session transcript. Every tool call is paired with its result; test and build commands get PASSED / FAILED / NO_TESTS_RUN / INCONCLUSIVE from the exit code and the runner's summary, with notes for masked exit codes (pipes, `;`), focused runs, build-only runs and edits made afterwards.
- `tests <dir>`: Surefire / Failsafe / Gradle JUnit XML reports per module: FAILED (failing tests listed, messages masked), NO_TESTS_RUN, STALE, PASSED_AT_REPORT_TIME, plus the git revision read from `.git`. `--fail-on-stale` for CI.
- PostToolUse hook: adds a one-line verdict after every test or build command.
- Stop hook: sends an answer back once when it claims passing tests or a build without a fresh passing run, or names a method, file line, endpoint method or tool output that does not exist. Never blocks twice in a row (`stop_hook_active`); `GUARDIAN_STOP_MODE=block|warn|off`.
- `--transcript auto` resolves the newest transcript of the current folder (`CLAUDE_CONFIG_DIR` respected).
- 35 new end-to-end tests (`engine/tests/test_evidence.py`): positive, negative, edge and adversarial cases (masked exit codes, fabricated output, stale runs, XXE, prompt-injection text, secrets in messages).
- `CHANGELOG.md`, `docs/ARCHITECTURE.md`.

### Changed
- `hook` dispatches on `hook_event_name`; input without an event name is still treated as PreToolUse (backward compatible).
- `Verify` is split into a reusable corpus (files read once) and `analyze`; `verify` output is unchanged.
- `evidence-auditor` agent starts from the deterministic `claims` / `evidence` / `tests` output and states the rules for test claims.
- `verify`, `review` and `diagnose` skills check drafts with `claims` before reporting.
- `build.sh` finds `jar` through the JDK that `java` belongs to when it is not on PATH (Windows Git Bash with the Oracle javapath shim).

### Not changed
- No network access, no file writes, no model calls, no third-party dependencies, MIT license.

## 0.3.0
- First version in this repository's history (commit `ebce484`): redacted log analysis with root causes and trace timelines, Feign/HTTP-interface contract checks, endpoint inventory, lexical `verify`, system audit, raw-log PreToolUse hook. Earlier versions are not recorded here.
