# Architecture

Microservice Guardian is an evidence-first, deterministic verification engine for Java and Spring Boot microservices. The core is a single dependency-free Java 17 jar (the optional `semantic` command uses the JDK's own `jdk.compiler` module); Claude Code integration (skills, agents, hooks) is a thin adapter around it.

## Principles

1. **Deterministic.** The same input gives the same output. No model calls, no network, no randomness.
2. **Read-only.** The engine writes no files. The evidence registry is derived from the transcript Claude Code already writes, so the model cannot edit it and it cannot drift.
3. **Untrusted input.** Source, logs, transcripts and answers are data. Nothing they contain changes what the engine does. Output is passed through the redactor.
4. **Conservative verdicts.** Anything not established is UNVERIFIED, never SUPPORTED. Only high-confidence findings block an answer.
5. **Fail open.** A hook that cannot read its input allows the action; it never breaks a session.
6. **No hidden scope claims.** PASSED covers the command that ran, not the system.

## Components

```
engine/src/guardian/
  Guardian.java      CLI entry point and argument parsing
  Hook.java          hook dispatcher (PreToolUse raw-log guard; routes PostToolUse and Stop)
  PostHook.java      PostToolUse: verdict line after test/build commands
  StopHook.java      Stop: claim gate over the final answer, once per answer
  Claims.java        claim extraction + verification (SUPPORTED / CONTRADICTED / UNVERIFIED)
  Evidence.java      evidence registry from the session transcript
  Commands.java      test/build command recognition and outcome (exit code, runner summaries, masking)
  TestReports.java   JUnit XML reports (Surefire/Failsafe/Gradle), staleness, git revision
  Verify.java        lexical symbol lookup over a corpus read once
  BuildModel.java    offline Maven/Gradle model: effective poms, BOMs, scopes, mediation, findings
  ClassFile.java     class-file reader (hierarchy, members, deprecation)
  Classpath.java     index of dependency jars, module classes and the JDK image; inherited-method lookup
  Semantic.java      optional javac attribution: errors, deprecations, hierarchy, overrides, call graph
  JavaIndex.java     optional javac parse-only index: types, annotations, fields, methods, calls, loops, config, SQL files
  DataIntel.java     JPA/transaction/schema/cache/messaging checks over JavaIndex (DEFECT vs RISK)
  ServiceGraph.java  service dependency graph (Feign/HTTP interface/REST/Kafka/RabbitMQ/gateway), cycle and resilience risks, text/JSON/Mermaid
  Impact.java        change impact: base-vs-current diff and --changed seeds, BREAKING classification, call-graph propagation across services
  RootCause.java     incidents, failure knowledge base, cross-service links, competing hypotheses, missing evidence (over LogScanner records)
  SpringModel.java   Spring endpoints, Feign/HTTP-interface clients, config, contracts
  Audit.java         system audit (Compose, config secrets, transactions, gateway)
  LogScanner.java    redacted log analysis, root causes, trace timelines
  Lexer.java         code/comment/string classification
  Redactor.java      secret and personal-data masking
  Json.java, MiniYaml.java, TextFiles.java   dependency-free helpers
```

Dependencies point one way: hooks and CLI → Claims → (Evidence, TestReports, Verify, SpringModel, BuildModel, Classpath) → (Commands, ClassFile, Lexer, TextFiles, Redactor, Json). `Semantic`, `JavaIndex`, `DataIntel`, `ServiceGraph` and `Impact` sit beside Claims and are only loaded by the `semantic`, `data`, `graph`, `impact` and `rca --project` commands, so the hooks never touch `jdk.compiler` and still run on a JRE. Nothing below the hooks knows about Claude Code except `Evidence`, which reads the transcript format, and the hook classes, which read and write the hook JSON.

## Data flow of the Stop gate

```mermaid
flowchart LR
  A[last_assistant_message] --> B[Claims.extract]
  B --> C{claim type}
  C -->|test / build / quoted output| D[Evidence registry<br/>from transcript_path]
  C -->|types, members, files, endpoints, config| E[Verify corpus + SpringModel<br/>over cwd]
  C -->|library types and members, dependencies| K[BuildModel + Classpath<br/>bytecode of resolved versions]
  K --> F
  D --> F[Result: status, evidence, reason, blocking]
  E --> F
  F -->|blocking problems, first stop| G[decision: block + reasons]
  F -->|stop_hook_active or warn| H[systemMessage to the user]
  F -->|nothing blocking| I[allow]
```

Loop protection: the gate blocks at most once per answer. When Claude Code is already continuing because of a stop hook (`stop_hook_active: true`), remaining problems are only shown to the user. A time budget (8 s) turns unchecked claims into UNVERIFIED (non-blocking) instead of delaying the stop.

## Transcript facts relied on (verified on Claude Code transcripts, December 2026)

- Records of type `assistant` carry `tool_use` blocks (`id`, `name`, `input`); records of type `user` carry `tool_result` blocks (`tool_use_id`, `content`, `is_error`) and a `toolUseResult` object.
- A successful Bash/PowerShell call has `is_error: false`; a failed one has `is_error: true` and content starting with `Exit code N`.
- Other record types (`api-request`, `api-request-blob`, `attachment`, …) can contain copies of messages and are ignored.
- Hook input: Stop receives `transcript_path`, `cwd`, `stop_hook_active`, `last_assistant_message`; PostToolUse receives `tool_input` and `tool_response` (an object with `stdout`/`stderr`/`interrupted`, or the error text for a failed call). Source: the Claude Code hooks reference.

If the transcript format changes, `Evidence` stops finding tool calls and test claims become UNVERIFIED (blocking) — it does not start approving claims.

## Extension points (Community / Pro)

The MIT engine stays complete on its own. Planned extension seams, without removing or restricting anything that exists:

- **Claim checkers**: each claim type is one method in `Claims`; new types (Kafka topics, cache names, SQL tables) slot in the same way.
- **Semantic analysis (v0.5.0, done)**: two layers. The bytecode layer (`BuildModel`, `ClassFile`, `Classpath`) is cheap enough for the Stop hook and decides library and inherited members; the javac layer (`Semantic`) is exact but costs about a second per module, so it is a command, not a hook. A Pro tier could add incremental javac indexes or a long-running daemon; neither removes the MIT commands.

## Decision: JDK compiler API, not JavaParser (v0.5.0)

| | JDK compiler API (`javax.tools`, `com.sun.source`) | JavaParser + symbol solver |
|---|---|---|
| Dependencies | none: ships with every JDK | third-party jars (javaparser-core, symbol solver and their dependencies) |
| License | part of the JDK | Apache-2.0 / LGPL-3.0 dual licence, would need a NOTICE |
| Resolution | the real compiler: generics, overloads, inference, records, sealed types | a re-implementation of the same rules |
| Runtime need | a JDK (a JRE has no compiler) | any JVM |
| Cost | ~0.5–2 s per module including classpath loading | similar order; not measured here |

The JDK API keeps the engine dependency-free and gives the answers the build itself would give. Its cost, needing a JDK, is contained: only `semantic` uses it, and it reports exit code 4 instead of failing when the compiler is missing. Annotation processors are disabled by default because they execute dependency code.

## Decision: parse trees without attribution for `data` (v0.6.0)

The data and messaging checks need annotations, fields, call sites and loop structure across all modules at once, not resolved types. javac's parser gives exact trees for every Java version and costs ~0.3 s for a small system, while attribution needs each module's classpath and a few seconds per module. Receivers are typed from declarations (fields, parameters, locals, loop variables, lambda parameters of `stream()`/`forEach`), and every rule that would need more is written to prefer a miss over a false alarm. Findings that depend on runtime conditions are labelled RISK. Topic, queue and cache names in `claims` are checked lexically instead, so the Stop hook stays fast and JRE-compatible.

## Decision: hypotheses, not verdicts, for `rca` (v0.7.0)

Logs show what was written, in the order each host's clock and appender wrote it. A shared trace id and close timestamps are correlation, so `rca` never outputs a root cause: it ranks hypotheses by explicit, inspectable evidence (an error that names its failing target weighs most; an origin-type failure and the earliest timestamp less; inferred and static-graph links least), shows the contradicting evidence next to the supporting evidence, lists competing explanations and what is missing, and gives each hypothesis a confirmation step. Without a trace id nothing is LEADING. The weights are heuristics chosen to be readable, not tuned on a benchmark; the v0.9.0 benchmark checks them on 12 synthetic incidents only, which is not enough to tune them.

## Decision: one graph for `graph`, `impact` and `rca` (v0.7.0)

The three commands share `ServiceGraph`, built from the same parse-only index as `data`, so an edge, an unresolved client or a configured timeout means the same thing in each. Impact against a git revision takes an exported folder (`--base`) instead of reading git objects, which keeps the engine free of git and of any write to the repository.

## Decision: deployments as configuration sources (v0.8.0)

A probe on the wrong port or a missing environment variable is only visible when the manifest and the application's configuration are read together. `infra` therefore links each container or Compose service to a module and builds the module's effective configuration with that deployment's environment and arguments on top (`ConfigModel`), in Spring Boot's documented order. Everything outside the scan (other repositories' ConfigMaps, cluster policies, config servers) is named instead of guessed, and findings that depend on it are lowered. Helm and Kustomize are not re-implemented: rendering them needs their tools, so the user is asked to render into a folder first.

## Decision: lexical security review with code-only matching (v0.8.0)

`security` runs without a JDK so that it can be used in any environment, which rules out javac trees. Each pattern match must start in code (the lexer marks comments, string contents and text blocks), injection sinks are only reported when a request-bound parameter of the same method reaches them, and every finding names one line to check. This prefers misses over false alarms and is stated as such: no finding is not proof of safety. Vulnerability data is never fetched; an OSV export can be supplied with `--advisories`, which keeps the engine offline and the result reproducible.

## Decision: shrink reports, never the analysis (v0.9.0)

The context window is the scarce resource, but most of a large report is OK rows. `--budget` and `--since` therefore work on the finished text report, after the full analysis: they remove whole blocks (a line and the lines indented under it), lowest priority first, and replace each run of removed blocks with a counted notice that names the finding codes. Priorities come from the verdict words the engine already prints, and anything that reports a defect, mismatch, contradiction or failure is never removed, so an optimisation cannot hide the evidence for a problem. Skipping unchanged files during analysis was rejected: a contract, graph or impact finding needs both sides of a call, and an unchanged client is exactly what a changed server breaks. For the same reason the manifest is printed, not stored: the engine stays read-only, and the user decides where the manifest lives.

JVM start-up is about 0.2–0.3 s per call and dominates the hooks; class-data sharing gained ~5% in a measurement and was not adopted. The large-repository cost was in the engine itself (repeated path normalisation and nested scans in `graph`, per-file parser setup), and was fixed there.

## Decision: a benchmark that can fail (v0.9.0)

Every defect scenario has a corrected twin, a self-test scores every positive scenario against empty output, and harder scenarios on documented limits are kept in the totals. The agent comparison is implemented but not run without the network, so it is reported as NOT RUN rather than estimated.

## Decision: offline resolution

The engine never downloads artifacts or runs Maven/Gradle; that would need network access and run third-party build code. The price is precision at the edges (profiles, mirrors, relocations, Gradle script logic). Absence is only concluded for Maven trees in which every artifact was found locally; otherwise the verdict stays UNVERIFIED. Measured on a five-module Spring Boot 4.1 project: the resolved compile+runtime set matched the jars in each Spring Boot fat jar's `BOOT-INF/lib` exactly.
- **Adapters (v1.0.0)**: the CLI is already the platform-neutral surface. MCP server, Cursor, Copilot and Codex adapters would call the same commands; none is claimed as supported until it is tested.

## Roadmap

| Version | Scope | Status |
|---|---|---|
| 0.4.0 | Anti-hallucination enforcement, test and build verification | done |
| 0.5.0 | Semantic Java analysis (types, overloads, inheritance, Maven/Gradle classpath, version compatibility) | done |
| 0.6.0 | JPA/Hibernate, Redis/cache, Kafka/RabbitMQ intelligence | done |
| 0.7.0 | Root cause correlation across services, dependency and impact analysis | done |
| 0.8.0 | Kubernetes/OpenShift manifests, configuration precedence, security | done |
| 0.9.0 | Change-based reports (file hashes), token budgets, performance, benchmark (125 scenarios; agent on/off comparison implemented, not run) | done |
| 1.0.0 | Platform-independent packaging (CLI, MCP, other agents) | planned |
