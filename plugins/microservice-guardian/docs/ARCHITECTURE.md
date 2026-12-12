# Architecture

Microservice Guardian is an evidence-first, deterministic verification engine for Java and Spring Boot microservices. The core is a single dependency-free Java 17 jar; Claude Code integration (skills, agents, hooks) is a thin adapter around it.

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
  SpringModel.java   Spring endpoints, Feign/HTTP-interface clients, config, contracts
  Audit.java         system audit (Compose, config secrets, transactions, gateway)
  LogScanner.java    redacted log analysis, root causes, trace timelines
  Lexer.java         code/comment/string classification
  Redactor.java      secret and personal-data masking
  Json.java, MiniYaml.java, TextFiles.java   dependency-free helpers
```

Dependencies point one way: hooks and CLI → Claims → (Evidence, TestReports, Verify, SpringModel) → (Commands, Lexer, TextFiles, Redactor, Json). Nothing below the hooks knows about Claude Code except `Evidence`, which reads the transcript format, and the hook classes, which read and write the hook JSON.

## Data flow of the Stop gate

```mermaid
flowchart LR
  A[last_assistant_message] --> B[Claims.extract]
  B --> C{claim type}
  C -->|test / build / quoted output| D[Evidence registry<br/>from transcript_path]
  C -->|types, members, files, endpoints, config| E[Verify corpus + SpringModel<br/>over cwd]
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
- **Semantic analysis (v0.5.0)**: an optional module that resolves types, overloads, inheritance and the classpath. When present, MEMBER/TYPE claims that are UNVERIFIED today ("declared in another type", "library type") can be decided; when absent, the lexical result stands.
- **Adapters (v1.0.0)**: the CLI is already the platform-neutral surface. MCP server, Cursor, Copilot and Codex adapters would call the same commands; none is claimed as supported until it is tested.

## Roadmap

| Version | Scope | Status |
|---|---|---|
| 0.4.0 | Anti-hallucination enforcement, test and build verification | done |
| 0.5.0 | Semantic Java analysis (types, overloads, inheritance, Maven/Gradle classpath, version compatibility) | planned |
| 0.6.0 | JPA/Hibernate, Redis/cache, Kafka/RabbitMQ intelligence | planned |
| 0.7.0 | Root cause correlation across services, dependency and impact analysis | planned |
| 0.8.0 | Kubernetes/OpenShift manifests, configuration precedence, security | planned |
| 0.9.0 | Incremental indexing, token budgets, hallucination benchmark (≥100 scenarios, Guardian on/off) | planned |
| 1.0.0 | Platform-independent packaging (CLI, MCP, other agents) | planned |
