# Microservice Guardian v0.9.0

An evidence-first, deterministic verification engine for Java / Spring Boot microservices, packaged as a Claude Code plugin. It checks the technical claims an AI agent makes (classes, methods, `file:line`, endpoints, config keys, quoted output, "tests pass") against the repository and the commands the session really ran, and marks each SUPPORTED, CONTRADICTED or UNVERIFIED. Library and inherited methods are checked against the bytecode of the dependency versions the build really resolves (offline, from the local Maven repository), and an optional javac-based analysis resolves types, overloads, overrides and calls. A data and messaging check finds JPA/Hibernate, transaction, cache and Kafka/RabbitMQ defects and risks. It also extracts root causes and cross-service timelines from logs and ranks competing root-cause hypotheses across services, maps the service dependency graph (Feign, REST, Kafka, RabbitMQ, gateway routes) and classifies what a change breaks, checks that the endpoints Feign clients call really exist, and statically audits Compose, configuration, transactions and the API gateway. Hooks keep raw logs out of the conversation, attach a verdict to every test run, and send an answer back once when its claims are not backed by evidence.

The engine is local and read-only: it makes no network calls, writes no files and calls no models. The only requirement is Java 17+ (no external dependencies); the optional `semantic`, `data`, `graph` and `impact` commands (and `rca --project`) need a JDK rather than a JRE. It reduces unsupported claims; it does not make hallucination impossible.

## What it does

| Command / component | Purpose |
|---|---|
| `/microservice-guardian:diagnose` | Scans logs with secrets masked. Groups events and shows the root cause (the last `Caused by`), the first application stack frame and a cross-service timeline per trace ID (`logs`). Groups errors into incidents, classifies them with a knowledge base, links services, and ranks competing root-cause hypotheses with supporting and contradicting evidence and missing evidence (`rca`). |
| `/microservice-guardian:impact` | Service dependency graph from Feign/HTTP-interface clients, RestClient/RestTemplate/WebClient URLs, Kafka, RabbitMQ and gateway routes, with cycles, timeout budgets and gateway rewrite checks, as text, JSON or Mermaid (`graph`). What a change breaks, between two checkouts or from named items: BREAKING / POTENTIALLY_BREAKING / COMPATIBLE, affected services and impact paths (`impact`). |
| `/microservice-guardian:infra` | Kubernetes/OpenShift manifests, Dockerfiles and Compose checked against each service's effective Spring configuration: probe ports and paths, resources and heap, security context, Services, Ingresses, Routes, HPAs, Secrets (`infra`). Effective configuration per deployment with its sources and overrides (`config`). Lexical security review of code, configuration and builds, with optional offline OSV advisories (`security`). |
| `/microservice-guardian:contracts` | Compares Feign and `@HttpExchange` clients with the controllers they call: HTTP method, full path (context path, constants, placeholder URLs), request body and required query parameters. |
| `/microservice-guardian:audit` | Statically audits the system: Compose services without a Dockerfile, localhost settings that do not work in a container, hard-coded hosts, plain-text secrets in configuration, remote calls and message publishing inside `@Transactional`, sensitive endpoints the gateway exposes without a role check, and ports that bypass the gateway. |
| `/microservice-guardian:verify` | Checks a draft answer's claims (`claims`), test and build results (`evidence`, `tests`) and single literals (`verify`): SUPPORTED, CONTRADICTED or UNVERIFIED, with `file:line` or the command and exit code as evidence. |
| `/microservice-guardian:semantic` | Offline dependency tree per module (`deps`: parent and BOM versions, scopes, conflicts, unresolved artifacts, Spring Boot ↔ Java baseline) and javac analysis (`semantic`: compile errors such as invented methods or imports, deprecated API uses, implementations, overrides, callers and callees). |
| `/microservice-guardian:data` | JPA/Hibernate mappings, N+1 and queries in loops, lazy loading through controllers, transaction boundaries and proxy self-invocation, locking, entity ↔ SQL schema, Spring cache names/keys/TTL/serialization, Kafka/RabbitMQ topic and schema matching, trusted packages, dead letters, idempotency, dual writes, sagas (`data`). |
| `/microservice-guardian:review` | Reviews changes that span several repositories, together with the contract check and the audit. |
| Hooks | PreToolUse: blocks raw reads of `.log` / `.jsonl` files and `logs/` folders. PostToolUse: after a test or build command, adds its verdict (exit code, counts, masked exit codes, failing tests). Stop: sends an answer back once when it claims passing tests without a fresh run, or names code, lines or output that do not exist. |
| Agents | `log-analyst`, `java-reviewer`, `evidence-auditor` (read-only). |

## Installation

From GitHub, in Claude Code:

```
/plugin marketplace add iggzeekr/microservice-guardian
/plugin install microservice-guardian@guardian-local
```

From a local copy (for example an extracted ZIP), check `java -version` first, then:

```
/plugin marketplace add <path-to-guardian-marketplace>
/plugin install microservice-guardian@guardian-local
```

or from a terminal:

```
claude plugin validate <path-to-guardian-marketplace>
claude plugin marketplace add <path-to-guardian-marketplace>
claude plugin install microservice-guardian@guardian-local
```

Start a new session after installing. To try it without installing: `claude --plugin-dir <path-to-guardian-marketplace>/plugins/microservice-guardian`.

## Using the engine directly

```
cd plugins/microservice-guardian
java -jar engine/guardian.jar logs examples/demo
java -jar engine/guardian.jar logs examples/demo --trace abc12345
java -jar engine/guardian.jar contracts examples/contracts-demo
java -jar engine/guardian.jar endpoints examples/contracts-demo
java -jar engine/guardian.jar verify examples/contracts-demo InventoryClient
java -jar engine/guardian.jar audit examples/audit-demo
java -jar engine/guardian.jar claims examples/contracts-demo --text-file draft.md [--transcript <session.jsonl>|auto]
java -jar engine/guardian.jar tests <project> [--fail-on-stale]
java -jar engine/guardian.jar evidence <session.jsonl>|auto
java -jar engine/guardian.jar deps <project> [--tree] [--fail-on high|medium|low]
java -jar engine/guardian.jar semantic <project> [--module <name>] [--type <Name>] [--calls <Type.method>] [--fail-on errors|deprecations]
java -jar engine/guardian.jar data <project> [--fail-on high|medium|low]
java -jar engine/guardian.jar rca examples/demo [--project <source-dir>] [--trace abc12345]
java -jar engine/guardian.jar graph <project> [--format text|json|mermaid] [--fail-on high|medium|low]
java -jar engine/guardian.jar impact <project> --base <older-checkout> | --changed <items> [--fail-on breaking|potentially-breaking]
java -jar engine/guardian.jar infra <project> [--fail-on high|medium|low]
java -jar engine/guardian.jar config <project> [--profile prod] [--key server.port]
java -jar engine/guardian.jar security <project> [--advisories osv.json] [--fail-on high|medium|low]
```

Every command accepts `--json` for machine-readable output. `contracts --fail-on-mismatch`, `audit --fail-on high`, `claims --fail-on contradicted|unverified`, `tests` (on failures), `tests --fail-on-stale`, `deps --fail-on medium`, `semantic --fail-on errors`, `data --fail-on high`, `graph --fail-on medium`, `impact --fail-on breaking`, `infra --fail-on high` and `security --fail-on high` exit with 1, so they can gate CI. `semantic`, `data`, `graph` and `impact` exit with 4 when no Java compiler is available. `claims` reads the text from stdin when `--text-file` is not given. For non-UTF-8 logs pass `--charset windows-1254` (or any charset); otherwise the operating system's code page is used as the fallback.

## Claim verification (`claims`)

The text is split into sentences; negated ("not", "there is no", "değil"), hypothetical ("should", "if", "geçmeli") and proposal ("add", "create", "use", "ekle") sentences are skipped, so plans and suggestions are not treated as claims. English and Turkish phrasing is recognised. Each claim is checked deterministically:

| Claim | SUPPORTED when | CONTRADICTED when | UNVERIFIED when |
|---|---|---|---|
| TEST_RESULT ("all tests pass", "33/33 tests pass", "tüm testler geçti") | the latest test command passed, nothing was edited after it, and claimed counts match | the latest run failed, ran zero tests, or the counts differ | no test ran; code was edited after the run; a filtered run is claimed as "all tests"; the exit code was masked |
| BUILD_RESULT | the latest build/test command passed | it failed | no build ran |
| QUOTED_OUTPUT (`Tests run: …`, `Ran N tests`, pytest/Gradle summaries) | the text appears in a tool result or in what the user pasted | it appears nowhere | some output was stored outside the transcript |
| FILE_LOCATION (`Foo.java:42`) | the file exists and has that line | the line is past the end, or a source file does not exist | non-source file not found |
| TYPE (`` `OrderService` ``) | declared in the scan, or found in a dependency jar or the JDK | a project-style name (…Service, …Controller, …Client) is declared nowhere | not found and the classpath is incomplete |
| MEMBER (`` `Type.method()` ``) | declared in the type's file (record components count), or found in the bytecode of the type or its supertypes (library types, and project types that extend library types such as `JpaRepository`) | the library type and all its supertypes lack the method (blocking); a project type whose source and library supertypes lack it | several classes share the simple name, part of the hierarchy is missing, Lombok, project supertypes |
| ENDPOINT (`PUT /inv/items/{sku}`) | a controller maps that method and path | the path exists only with other methods; no endpoint matches (not blocking) | only a prefix differs (gateway?) |
| CONFIG_KEY (`` `server.port` ``) | set in properties/YAML (nested YAML, relaxed binding) | – | not set (defaults, env vars, profiles are not evaluated) |
| DESTINATION (`` the `order-created` topic ``, `` `invoices` kuyruğu ``, `` `products` cache ``) | the name is a string literal or configuration value in the scan (its role is not checked) | only a near-identical name exists on a messaging or cache line (not blocking) | not found (runtime names, env vars, other services) |
| DEPENDENCY (`` `group:artifact[:version]` ``) | in a module's resolved tree (direct or transitive), or a module of the build | the build resolves another version; absent from a complete Maven tree (not blocking) | the tree has unresolved artifacts, or the build is Gradle |

Library members report their overloads and deprecation ("deprecated for removal"); argument types are not matched, so a SUPPORTED member can still be called with the wrong arguments (`semantic` catches that). Without `--transcript`, test claims are checked against the JUnit XML reports. Without a Maven/Gradle project in the folder, repository claims stay UNVERIFIED.

## Dependencies and semantic analysis (`deps`, `semantic`)

`deps` builds each module's dependency tree **offline**, from the local Maven repository (`~/.m2/repository`, or `<localRepository>` in `settings.xml`, or `GUARDIAN_M2_REPO`) and the Gradle module cache. It follows the Maven rules that decide what is on the classpath: parent inheritance, properties, `dependencyManagement` with imported BOMs, scopes and their mediation, optional and excluded dependencies, and nearest-wins version mediation (a dependency reached first through a test path is widened when a compile path also reaches it). Nothing is downloaded and no build tool is run.

| Finding | Meaning |
|---|---|
| `MISSING_VERSION` (HIGH) | A dependency has no version and nothing manages it. Not reported when a parent or BOM could not be read. |
| `BOOT_JAVA_BASELINE` (HIGH) | Spring Boot 3+ with a Java release below 17. |
| `UNRESOLVED_DEPENDENCY` / `UNRESOLVED_PARENT_OR_BOM` (MEDIUM) | Not in the local repository: never downloaded, or the coordinates or version do not exist. |
| `VERSION_CONFLICT` (LOW) | Several versions were requested; the one kept is shown with an example path. |
| `UNREADABLE_POM` (LOW) | Malformed XML or a DOCTYPE (rejected on purpose); the module is left out. |

Accuracy check on a real five-module Spring Boot 4.1 project: the compile+runtime classes resolved for the three executable modules matched the jars Spring Boot packaged into `BOOT-INF/lib` exactly (71/71, 53/53 and 53/53, with versions), after leaving out the starter jars the repackager drops and `spring-boot-jarmode-tools`, which the plugin adds. `mvn dependency:tree` could not be run offline for comparison (the dependency plugin was not in the local repository). Gradle builds are read with patterns: declared dependencies, `platform(...)` BOMs, the Spring Boot plugin version and the Java toolchain; version catalogs (`libs.*`), dynamic versions and script logic are not resolved, and absence is never concluded for Gradle.

`semantic` runs the JDK's own compiler in-process (`javax.tools` and `com.sun.source`, module `jdk.compiler`) over each module's `src/main/java` with the classpath from `deps`, and stops after attribution: no class files are written. It reports:

- compile errors with `file:line`: invented methods and imports, wrong arguments for every overload, missing types;
- uses of deprecated and for-removal APIs (`-Xlint:deprecation,removal`);
- the type hierarchy (`--type Name`: supertypes, subtypes, methods with overloads and what each one overrides) and project interfaces with their implementations;
- the call graph from resolved method calls, constructor calls and method references (`--calls Type.method`: callers and callees, with the exact overload).

**Annotation processors are off** (`-proc:none`) because they are code from dependency jars; `--allow-processors` turns them on. With Lombok on the classpath and processors off, errors about generated members are expected and the report says so. Reflection, proxies, Spring bean wiring and runtime code generation are not in the call graph. Without a JDK the command exits with 4 and the rest of the engine keeps working.

On the five-module project above, `semantic` compiled every module with 0 errors in 0.5–1.9 s per module, which also confirms that the resolved classpath is complete.

Why the JDK compiler and not JavaParser: javac is already in every JDK, so the engine stays free of third-party code and licences, and it resolves types, overloads and generics exactly as the real build does. JavaParser (dual-licensed Apache-2.0 / LGPL-3.0) with its symbol solver would add third-party jars to a dependency-free engine and re-implement the same rules.

## Data and messaging (`data`)

`data` parses every `.java` file with javac (parse only: no classpath, no annotation processors, nothing written), reads `src/main/resources` properties/YAML (placeholders resolved, default profile first) and `.sql` scripts, and builds an index of entities, repositories, beans, cache operations, producers and consumers. Each finding is a **DEFECT** (decided from code and configuration) or a **RISK** (depends on data, load or infrastructure), with `file:line` evidence and a fix.

| Area | Findings |
|---|---|
| JPA mapping | `JPA_MAPPEDBY_UNKNOWN`, `JPA_CASCADE_REMOVE_SHARED` (REMOVE/ALL on `@ManyToOne`/`@ManyToMany`), `JPA_ORPHAN_COLLECTION_REPLACED`, `JPA_EAGER_TO_ONE` |
| JPA usage | `JPA_N_PLUS_ONE` (lazy association read per element of a loop or stream; not reported with `@EntityGraph`, `JOIN FETCH` or `@BatchSize`), `JPA_QUERY_IN_LOOP`, `JPA_WRITE_IN_LOOP`, `JPA_JSON_CYCLE`, `JPA_LAZY_SERIALIZATION` (entity with lazy associations returned by a controller with `open-in-view=false`), `JPA_ENTITY_IN_API` |
| Transactions and locking | `PROXY_SELF_INVOCATION` (`@Transactional`, `@Cacheable`, `@Async`, `@Retryable` … called on `this`), `PROXY_ANNOTATION_IGNORED` (private/static/final), `TX_CHECKED_EXCEPTION_COMMITS`, `JPA_LOCK_WITHOUT_TRANSACTION` (a `@Lock` query outside any transaction, following private helpers to their callers), `JPA_LOST_UPDATE` (numeric state changed without `@Version` or a pessimistic lock) |
| Schema | `SCHEMA_TABLE_MISSING`, `SCHEMA_COLUMN_MISSING`: entities against `CREATE`/`ALTER TABLE` in `schema.sql` or Flyway `V*__*.sql` (applied in version order), Spring's snake_case naming and `<field>_id` join columns. HIGH with `ddl-auto=validate`/`none` or a migration tool; skipped with `create`, `create-drop` or `update` |
| Spring | `CACHING_NOT_ENABLED`, `ASYNC_NOT_ENABLED`, `SCHEDULING_NOT_ENABLED`, `RETRY_NOT_ENABLED` (Spring Framework 7 `@Retryable` needs `@EnableResilientMethods`; spring-retry needs `@EnableRetry`) |
| Cache | `CACHE_KEY_COLLISION` (default keys of methods with the same parameters in one cache), `CACHE_NAME_UNKNOWN` (evicting a cache nothing reads, with the near name), `CACHE_NEVER_INVALIDATED`, `CACHE_NO_TTL`, `CACHE_VALUE_NOT_SERIALIZABLE` (Redis with the JDK serializer), `CACHE_CHANGED_BEFORE_COMMIT`, `CACHE_STAMPEDE` |
| Messaging | `TOPIC_NAME_MISMATCH`, `TOPIC_WITHOUT_CONSUMER` / `TOPIC_WITHOUT_PRODUCER`, `EVENT_SCHEMA_MISMATCH` (consumer fields the producer never sends, or with another type), `KAFKA_TYPE_HEADER_MISMATCH`, `KAFKA_UNTRUSTED_PACKAGE`, `KAFKA_POISON_PILL` (no `ErrorHandlingDeserializer`), `KAFKA_NO_DEAD_LETTER`, `RABBIT_QUEUE_NOT_DECLARED`, `RABBIT_EXCHANGE_NOT_DECLARED`, `RABBIT_REQUEUE_LOOP`, `CONSUMER_NOT_IDEMPOTENT` (side effects found through the handler's calls, no duplicate check), `DUAL_WRITE` (database write and publish without an outbox), `SAGA_NO_COMPENSATION` |

Producers are `KafkaTemplate.send`, `RabbitTemplate.convertAndSend` and `StreamBridge.send`; consumers are `@KafkaListener`, `@RabbitListener` and Spring Cloud Stream function bindings. Topic names are resolved from literals, constants (including concatenation), `@Value` fields and `${…}` placeholders; names that are only known at runtime are listed in the notes and not matched. When the scan sees only one side of a topic, nothing is reported about the other side. The Kafka error-handling checks (trusted packages, `ErrorHandlingDeserializer`, dead letters) apply to `@KafkaListener` consumers; for Spring Cloud Stream bindings the binder's retry, DLQ and conversion settings are not checked, and the notes say so.

On the five-module Spring Boot 4.1 project used above, `data` reported **no findings** in about 0.3 s (33 files): its entities match `schema.sql`, the `@Lock` query runs only inside `@Transactional` methods, and lazy associations are not serialized. Three faults injected into a copy (a `@Transactional` removed, a column renamed in `schema.sql`, a repository query added inside a loop) were each reported once, at the right line.

## Service graph and change impact (`graph`, `impact`)

`graph` builds the service dependency graph from source and configuration (javac parse trees, no classpath, nothing written):

- **Services**: modules with `@SpringBootApplication`, controllers, or a configured `spring.application.name`, `server.port` or gateway route. DTO and client libraries are not services; a client declared in a library is attributed to every service that injects it (through holder types up to three hops).
- **Synchronous edges**: OpenFeign and `@HttpExchange` clients, with the target resolved from `url` (placeholders resolved with the caller's own configuration, `spring.config.import=classpath:` files included) or from the client name; only the operations the caller really invokes are listed. RestClient / RestTemplate / WebClient calls with literal or `@Value` URLs. Spring Cloud Gateway routes from properties or YAML (`uri`, `Path`, `StripPrefix`, `PrefixPath`, `RewritePath`).
- **Asynchronous edges**: Kafka and RabbitMQ producers matched to consumers (from the `data` index), with payload types.
- **Findings**: `SYNC_CYCLE`, `TIMEOUT_BUDGET` (a caller's read timeout not above its callee's downstream timeout), `CALL_WITHOUT_TIMEOUT`, `CALL_WITHOUT_CIRCUIT_BREAKER`, `RETRY_AMPLIFICATION`, `SHARED_DATABASE` (RISK), and `GATEWAY_ROUTE_NO_ENDPOINT` (DEFECT: a route's path after its filters reaches no endpoint of the target). Fan-in and cycles through events are notes.
- **Unresolved**: every client, URL, route or topic it cannot attribute is listed (environment-only URLs, hosts outside the scan, one-sided topics, Java DSL routes); nothing is guessed.
- **Output**: text, JSON, or Mermaid (`flowchart LR`, dashed arrows for events).

`impact` compares the project with an older checkout (`--base`; export a git revision to a temporary folder, for example with `git archive <ref> | tar -x -C <dir>`) and/or starts from named items (`--changed Type.method,Type,path/File.java,GET /path,topic:name,config.key`). It diffs endpoints (removed, moved, verb changed, required query parameter added), request/response and event DTOs (fields removed, retyped, added with a validation constraint), configuration keys still read by `@Value` without a default, method bodies and the graph itself, and classifies each change as **BREAKING** (a consumer in the scan is affected), **POTENTIALLY_BREAKING** (no visible consumer, or a new graph risk), **COMPATIBLE** or **CHANGED**. Changed methods are followed through callers to endpoints and listeners, across services through the Feign clients that call those endpoints, and to the consumers of the events they publish.

On the five-module bank project used above, `graph` found the three Feign edges (bank-portal → ledger-service, bank-portal → report-service, report-service → ledger-service), the circuit breaker enabled through an imported `bank-feign-resilience.properties`, no unresolved relationship, and one risk: `TIMEOUT_BUDGET` on bank-portal → report-service → ledger-service (3500 ms read timeout on both hops), in about 1.1–1.3 s. On a copy with three injected changes (the ledger history endpoint moved, a response field removed from a shared DTO, a validated field added to a request DTO) `impact --base` reported exactly those three as BREAKING with the calling services and call sites (about 1.6 s); comparing the project with itself reported no change.

## Deployment, configuration and security (`infra`, `config`, `security`)

`infra` reads Kubernetes and OpenShift manifests (multi-document files, `List` objects), Dockerfiles and Compose files, links every container and Compose service to the Spring module it runs (image name, workload name, labels, build context) and compares the two. Probe ports are checked against `server.port` or `management.server.port`, probe paths against the context path, the management base path and `add-additional-paths`, and the actuator dependency; `-Xmx` from the manifest, Compose or the Dockerfile against the memory limit; Service `targetPort` against container ports. It also checks requests and limits, readiness/liveness/startup probes (liveness on the aggregate health endpoint restarts every pod when a dependency fails), image tags, privileged and root containers, capabilities, host namespaces, literal secrets, committed Secrets, Services that select nothing, Ingress and Route backends, Routes without TLS, OpenShift fixed UIDs, HPAs without requests and backends reachable past the gateway. Helm templates and Kustomize overlays are noted, not rendered.

`config` shows, per module and per deployment, the active profiles and where they come from, the configuration sources lowest first, and every value a profile, an import, an environment variable, `SPRING_APPLICATION_JSON` or a command-line argument overrides, with the value it overrides. It reports `spring.profiles.active` in profile documents, `.properties` silently overriding YAML, placeholders no deployment provides, and environment variables or profiles that miss by one or two characters. Secret values are shown as `[hidden, n chars]`, also for misspelled keys.

`security` reviews Java sources (comments, string literals and text blocks are not treated as code), configuration and build files: Spring Security chains that permit everything, CSRF disabled with session login, plain-text password encoders, CORS with `*` and credentials (Spring rejects it at runtime) or any-origin patterns with credentials, request parameters reaching SQL, file paths, outgoing URLs, redirects, OS commands or SpEL in the same method, SQL concatenation, Java deserialization, Jackson default typing, SnakeYAML, XXE-prone XML factories, disabled TLS verification, predictable random tokens, weak hashes and ciphers, hard-coded secrets and JWT keys, secrets passed to loggers, identity headers trusted without a gateway, forwarded by the gateway or reachable around it, actuator exposure, H2 console, error details, verbose logging, plain-HTTP repositories and SNAPSHOT dependencies. Known vulnerabilities are matched only against an OSV JSON file passed with `--advisories`; nothing is downloaded.

On the five-module bank project used above, which has no manifests, Dockerfiles or Compose files, `infra` reported that and checked nothing; `config` showed the circuit-breaker settings that bank-portal and report-service import from bank-clients; `security` reported no finding (its security chains permit only the login page and static assets, and its passwords come from placeholders), in about 0.5 s each.

## Root-cause analysis (`rca`)

`rca` reads the same logs as `logs` (same formats, encodings, caps and masking) and builds incidents: errors sharing a trace, correlation or request id, or, without ids, errors within 60 s of each other (marked as the weakest basis). For each incident it gives:

- **Classification** by a knowledge base of Java/Spring failure signatures: database pool exhaustion, unreachable database, locks and deadlocks, constraints, schema/migration (ORA- codes, PostgreSQL SQLSTATEs), Hibernate/JPA, Redis, Kafka, RabbitMQ, Spring Security and TLS, class-version and deployment mismatches, configuration, JVM resources, serialization, validation, timeouts, network, circuit breakers, retries, downstream 4xx/5xx. Each is an **origin** failure (starts where it is logged) or a **propagated** one (reports something that happened elsewhere).
- **Cross-service links** when an error names its target (Feign `[503] during [GET] to [url]`, `executing POST http://…`, `Connection refused: host:port`, `UnknownHostException`, load-balancer messages), mapped to services through the static graph (`--project`) or the service names seen in the logs. A propagated error that names no target is linked, as weaker evidence, to services with an origin failure in the same incident (or reachable in the static graph).
- **Competing hypotheses** ranked LEADING / POSSIBLE / UNLIKELY, each with supporting and contradicting evidence, competing explanations inside the suspected service, and how to confirm it: evidence to collect per technology (OpenFeign, Hibernate/JPA, HikariCP, Oracle, PostgreSQL, Redis, Kafka, RabbitMQ, Spring Security, JVM, Resilience4j) and a reproduction in a non-production environment. Without a trace id no hypothesis is LEADING.
- **Timing**: whether each caller failed after its callee, timeouts that fire before the callee logs (consistent with slow work), answers received before the callee logged its failure (clock skew or delayed logging), mixed zone/zoneless timestamps, asynchronous threads, span ids.
- **Retries, timeouts and circuit breakers** (with the configured timeout and retry of the edge when `--project` is given), **duplicates** (log-and-rethrow vs. repeated attempts) and **missing evidence** (services named but not logged, logs starting mid-incident, errors without exception types, ids set by the application rather than tracing).

On `examples/demo` it links order-service → payment-service from the URL in the order error, marks payment's two timeouts as repeated attempts, and ranks account-service (Hikari pool exhaustion) LEADING over payment-service, with the checks that would confirm it. Log correlation is never reported as a confirmed cause.

## Test and build verification (`tests`, `evidence`)

`evidence` reads the session transcript Claude Code already keeps (nothing is written; the model cannot edit it) and pairs every tool call with its result. Test and build commands (Maven, Gradle, npm/yarn/pnpm, jest/vitest, pytest/unittest, go, cargo, dotnet, javac, build scripts) are recognised by the program they run, not by words in their arguments. Each run gets a verdict:

- **PASSED**: exit code 0 and no failures in the output. Behind a pipe or `;`, only when the output has a complete summary (`BUILD SUCCESS`, unittest `OK`, a pytest/jest summary).
- **FAILED**: non-zero exit, failures/errors in the summary, `BUILD FAILURE` or a compiler error, even if the exit code was 0 because of a pipe. A non-zero exit with a clean test summary is still FAILED (another module or step failed).
- **NO_TESTS_RUN**: the runner reported zero tests.
- **INCONCLUSIVE**: background runs, interrupted runs, or masked exit codes without a summary.

Notes mark focused runs (`-Dtest=`, `--tests`, `-k`, `::`), build-only runs (`-DskipTests`) and the edits made after each run (documentation edits do not make a run stale). Edits made by shell commands are not seen.

`tests` reads Surefire, Failsafe and Gradle JUnit XML reports per module (parser hardened: no DTDs, no external entities) and reports FAILED (with failing test names, messages masked), NO_TESTS_RUN, STALE (a source or build file is newer than the oldest report) or PASSED_AT_REPORT_TIME, plus the git revision read from `.git` without running git.

## Log analysis

- **Formats:** Logback/Log4j2 plain text, JSON lines (Logstash, ECS, Spring Boot structured logging), Docker Compose prefixed logs (`payment-1 | ...`), `dd.MM.yyyy` and Tomcat date formats, raw stack dumps.
- **Encodings:** UTF-8, UTF-16 with BOM and Windows code pages (including Turkish `windows-1254`). Malformed bytes are replaced instead of skipping the file.
- **Root cause:** An event is kept together even when other lines appear between the message and its stack trace. The report gives the outermost exception and the last `Caused by` separately.
- **Trace IDs:** `traceId=`, `correlationId=`, `requestId=`, W3C `traceparent`, Spring Boot 3 `[trace-span]`, Sleuth `[app,trace,span]` and JSON fields (`traceId`, `mdc.traceId`, `trace.id`, ...).
- **Timeline:** Records of the same trace are sorted by time across services and the first ERROR is marked. Errors with the same timestamp are reported as "order uncertain". Clock skew and asynchronous work can reorder events, so this is a hint, not a verdict.
- **Masking:** Passwords, secrets, tokens, API keys, cookies, Authorization and Bearer values, JWTs, credentials in URLs, private keys, e-mail addresses, Luhn-validated card numbers, mod-97-validated IBANs, checksum-validated Turkish ID numbers (TCKN) and customer fields. The checksums keep order numbers and epoch timestamps readable. This is a safety net, not a complete DLP system.

## Contract check

Understands `@RestController`/`@Controller`, `@FeignClient` and `@HttpExchange` interfaces, `@RequestMapping` and `@Get/Post/Put/Delete/PatchMapping`, the `*Exchange` annotations, class-level prefixes, inheritance from shared API interfaces, `static final String` constants (including concatenation), `server.servlet.context-path`, `spring.mvc.servlet.path`, `${...:default}` placeholders, `application.properties` and `application.yml`.

A client's target service is resolved in this order: the host in its URL, the URL's port matched to a module's `server.port`, then the Feign `name` matched to `spring.application.name` or the module folder.

**Not covered:** gateways and path rewrites, service discovery, Spring profiles (listed but not applied), environment variables (defaults are used), interceptors, routes registered at runtime and Kotlin sources.

## System audit

| Code | Meaning |
|---|---|
| `COMPOSE_MISSING_DOCKERFILE` | A `build:` context has no Dockerfile, so `docker compose up --build` fails. |
| `COMPOSE_LOCALHOST_CONFIG` | A module that runs in Compose has a localhost value that no environment variable, `${VAR:localhost}` placeholder or activated profile overrides. |
| `HARDCODED_HOST` | A `"localhost"` / `127.0.0.1` literal in Java that configuration cannot change. HIGH when the module runs in Compose. |
| `CONFIG_SECRET` | A password, secret, token or API key in plain text in configuration. Reports when the same value is repeated across files. The value is never printed. |
| `COMPOSE_SECRET` | Plain-text secrets in a Compose `environment:` block. LOW, since this is often a local demo stack. |
| `TX_REMOTE_CALL` | A `@Transactional` method calls a Feign client, HTTP interface, RestTemplate, RestClient or WebClient. |
| `TX_MESSAGE_IN_TX` | A `@Transactional` method publishes with Kafka, Rabbit, JMS or StreamBridge (dual write). |
| `GATEWAY_SENSITIVE_PUBLIC` | A sensitive endpoint (refund, cancel, delete, status change, ...) is reachable through the gateway without authentication. |
| `GATEWAY_SENSITIVE_NO_ROLE` | The same endpoint is open to any authenticated user: no role check at the gateway and no `@PreAuthorize`/`@Secured`/`@RolesAllowed` on the handler. |
| `GATEWAY_OWNER_ID_IN_PATH` | A GET takes an owner id such as `{userId}` from the URL and never reads the caller's identity (IDOR risk). |
| `GATEWAY_UNKNOWN_SERVICE` | A route's `lb://name` matches no `spring.application.name`. |
| `GATEWAY_NO_AUTH` | The gateway has routes but no authentication filter. |
| `COMPOSE_BYPASSES_GATEWAY` | Services behind the gateway publish host ports, so the gateway's checks can be skipped. |

Gateway routes are read from the short and long YAML forms and from `.properties` files. `StripPrefix` is applied; routes with `RewritePath` or `PrefixPath` are skipped and the report says so. Authentication is inferred from `GlobalFilter`/`WebFilter`/Spring Security code that handles tokens in the gateway module. Public paths are read from `startsWith("/...")`, `permitAll()` and `List.of("/...")` patterns.

**Not covered:** profiles that Compose does not activate, `env_file` contents, Kubernetes manifests, Config Server and Vault values, path-level Spring Security rules, remote calls made through helper beans, and routes defined with the Java DSL (`RouteLocatorBuilder`).

## Hooks

All hooks run the same `guardian.jar hook` command, which dispatches on `hook_event_name`, and every hook fails open: malformed input never blocks a tool or an answer.

- **PreToolUse** (`Read|Grep|Bash|PowerShell`): blocks raw log reads and suggests the masking engine's command instead. `GUARDIAN_ALLOW_RAW_LOGS=1` disables it.
- **PostToolUse** (`Bash|PowerShell`): silent unless the command was a test or build run; then it adds one short verdict line for Claude (for example `FAILED (exit 1; tests run 5, failures 1, …) Failing: PaymentTests.refundsTwice`). `GUARDIAN_POST_MODE=off` disables it.
- **Stop**: extracts the claims from the final answer and checks them against the transcript and the project (time budget 8 s). If a claim is CONTRADICTED with high confidence, or a test/build success has no fresh passing run, the answer is sent back once with the reasons (`decision: block`). When Claude Code is already continuing because of a stop hook (`stop_hook_active`), it never blocks again and only shows the remaining problems to the user, so it cannot loop. `GUARDIAN_STOP_MODE=warn` only shows them, `off` disables it.

Cost: each hook call starts a JVM. Measured on the development machine (Windows 11, JDK 17, average of 5 runs): PreToolUse ≈ 0.44 s, PostToolUse ≈ 0.45–0.47 s, Stop ≈ 0.69 s over a 2.5 MB transcript and a four-module project. In v0.5.0 a Stop check whose claims name only project code costs ≈ 0.6 s; when a claim names a library type or method the dependency jars are indexed too, ≈ 1.2 s on a five-module project with about 90 jars. A Bash/PowerShell call runs both PreToolUse and PostToolUse, so it costs about 0.9 s extra; set `GUARDIAN_POST_MODE=off` if that matters more than test verdicts. Only blocking findings are sent back to the model, so the hooks add no tokens when the answer is backed by evidence.

## Working with other plugins

- **spring-tools** (Spring Tools MCP): when it is installed, the skills use it for bean, endpoint and diagnostics checks. Guardian's `verify` is lexical; `semantic` uses javac; spring-tools adds Spring-aware bean and diagnostics information.
- Code-generating plugins such as **spring-boot-template** do not conflict. Guardian writes no code; it collects evidence.

## Large repositories and token budgets

Whole-repository reports (`contracts`, `endpoints`, `graph`, `deps`, `config`, …) grow with the system. Three options, available for every text report, keep them small without losing problems:

```powershell
java -jar engine/guardian.jar contracts . --budget 4000          # fit into ~4000 tokens: OK rows and inventories go first
java -jar engine/guardian.jar hashes . > ..\guardian-manifest.txt  # before a change: SHA-256 of every file Guardian reads
java -jar engine/guardian.jar contracts . --since ..\guardian-manifest.txt   # after it: only items touching changed files
java -jar engine/guardian.jar graph . --stats                    # time, JVM uptime, peak heap, output size on stderr
```

Omitted items are replaced by a counted line that names their finding codes; defects, mismatches, contradictions, failures, HIGH findings, summaries and scope notes are never omitted, and `--since` keeps every defect even in unchanged files. The analysis always reads every file. Tokens are estimated as characters / 4. Measured on a synthetic 20-service repository with six planted contract breaks: `contracts` went from 18,048 to 4,000 (`--budget 4000`) or 1,222 (`--since`, one changed file) estimated tokens with all six breaks kept; `graph` from 15,924 to 318 with `--since`. Details and the benchmark: [benchmark/README.md](benchmark/README.md).

## Benchmark

`python benchmark/run.py` runs 125 synthetic scenarios (each defect with its corrected twin) and scores Guardian against the ground truth. Last run (`benchmark/results/latest.md`): recall 98.6%, precision 97.3%, false positive rate 3.8%, root-cause accuracy 100% (12 scenarios), 100% completion. The three misses are on documented limits: a functional (`RouterFunction`) route reported as missing, a true claim about a method inherited from a project superclass left UNVERIFIED, and a raw-log read through a shell variable (`f=logs/app.log; head "$f"`) that the hook does not catch. These scenarios are small and were written with the engine, so they measure each check on its own defect, not real-world prevalence. The Guardian off/on agent comparison is implemented but **NOT RUN**.

## Building and testing from source

```powershell
powershell -ExecutionPolicy Bypass -File engine\build.ps1
python -m unittest discover -s engine\tests -p "test_*.py"
```

On Linux/macOS (and Git Bash): `sh engine/build.sh`. The tests need Python 3, which is only required for testing. `engine/tests/test-results.txt` records the last test run.

## Limits

- `graph` and `impact` work on the same parse trees as `data`. Profiles, environment variables, service discovery, Kubernetes services and Java DSL gateway routes are not evaluated; a module without Java sources is not indexed, so a configuration-only gateway is missed. Timeouts of RestClient/RestTemplate/WebClient are set in code and not read. Callers are matched by name, argument count and declared receiver type (reflection, untyped lambdas and Spring events are not followed), and consumers outside the scan are invisible: "no affected service" is not "no impact".
- `infra` and `config` see only the files in the scan: values from other repositories, env files, cluster defaults (LimitRange, PodSecurity admission, SCCs), operators, config servers and Vault are not visible, and findings that depend on them are lowered to LOW. Helm and Kustomize are not rendered. Images are matched to modules by name; an image that matches none is listed as unresolved.
- `security` is lexical and per method: data flow across methods, classes or services is not followed, and frameworks other than Spring are not modelled. No finding is not proof of safety, and it is not a penetration test. The advisory check is as current as the OSV file supplied.
- `rca` ranks hypotheses from what the logs contain; it cannot see services that did not log, sampled traces or the call tree of spans. Thresholds (60 s windows, scores) are heuristics. Each LEADING hypothesis still needs its confirmation step.
- `data` works on parse trees without types: receivers are typed from fields, parameters and locals, so calls on values returned by chains or lambdas are partly missed (false negatives). It does not run queries, validate JPQL, read Liquibase changelogs, evaluate profiles or environment variables, or see code outside the scanned folder; RISK findings need confirmation under real data or load.
- `verify`, `endpoints`, `contracts` and the checks of project symbols in `claims` are lexical. Library and inherited members are resolved from bytecode; full type resolution needs `semantic` (a JDK and a few seconds per module), which the Stop hook does not run.
- `deps` resolves offline: profiles are not activated, repositories and mirrors are not consulted, and Gradle builds are only partly understood. Snapshot timestamps and relocations are not handled.
- Classes are found by simple name through the project's imports; when several jars have a class with that name (for example Jackson 2 and 3 `ObjectMapper`), the claim lists all of them instead of choosing.
- Claim extraction is pattern-based. Claims phrased in unusual ways are missed (false negatives are preferred over blocking honest answers); only high-confidence findings block.
- Test verdicts come from exit codes and runner summaries in the transcript. Edits made by shell commands, and test runs in other terminals, are not seen. `--transcript auto` picks the newest transcript of the folder, which can be another session when several are open there.
- Report staleness uses file modification times; a checkout or copy can reset them.
- Default caps: up to 500 log files, 200 MiB and 2 million lines per file, and 20,000 traces; up to 5,000 Java files for source scans. Results that hit a cap are marked `capped=true`.
- The skills, agents and hooks enforce evidence discipline for the claim types above, but they do not prevent every hallucination. The benchmark measures the engine's verdicts on synthetic scenarios; the effect on an agent (Guardian off vs on) has not been measured.
- `--budget` estimates tokens as characters / 4 and may end a little above the budget (the closing budget line); `--since` relies on file paths in the report, so a finding that names no file is always kept. Each hook call starts a JVM (about 0.2–0.3 s).
- The hook matches commands lexically: a log path hidden behind a shell variable or inside a script (`f=app.log; head "$f"`, `./show.sh`) can still read a raw log.

## License

MIT; see [LICENSE](LICENSE).

To uninstall: `claude plugin uninstall microservice-guardian@guardian-local` and `claude plugin marketplace remove guardian-local`.
