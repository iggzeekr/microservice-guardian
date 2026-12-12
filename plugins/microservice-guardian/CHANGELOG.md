# Changelog

All notable changes to Microservice Guardian. Versions follow the roadmap in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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
