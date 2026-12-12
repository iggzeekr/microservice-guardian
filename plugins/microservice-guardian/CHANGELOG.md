# Changelog

All notable changes to Microservice Guardian. Versions follow the roadmap in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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
