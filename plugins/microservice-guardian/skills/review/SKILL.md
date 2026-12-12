---
name: review
description: Review Java / Spring Boot microservice changes across one or more repositories - controller and Feign contract compatibility, DTOs, transactions, caching, retries, timeouts and error mapping - with file:line evidence. Use when the user asks to review a change, branch, diff or PR that touches services that call each other, or before merging API changes.
argument-hint: "[repository or feature]"
---
# Cross-service review

1. Inspect the authorized repositories with read-only `git status` / `git diff` (or the PR diff). List the affected services and which of them call each other.
2. Run the contract check on the common parent folder and include every non-OK line in the review:
   `java -jar "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar" contracts "<repos-root>" [--json]`
   METHOD_MISMATCH, MISSING and WRONG_TARGET are defects unless a gateway or rewrite explains them (say which). WARN lines (body or required parameter mismatches) need a look; NOTE lines are informational.
   Also run the system audit and include findings in the files the change touches (and any HIGH finding):
   `java -jar "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar" audit "<repos-root>"`
   For changes that touch entities, repositories, `@Transactional`, cache annotations, producers or listeners, run `data "<repos-root>"` and include its findings in the touched files (HIGH ones everywhere); present RISK findings with their condition.
   For changes that touch library APIs, dependencies or shared types, also run `deps "<repos-root>"` (resolved versions, conflicts, unresolved artifacts) and `semantic "<repos-root>" --module <changed module>` (compile errors, deprecated APIs; `--calls Type.method` for the callers a change affects).
3. Review the diff for: DTO field renames and type changes on both sides, `@Transactional` boundaries and self-invocation, cache invalidation, retry idempotency (retries on non-idempotent POSTs), timeouts and circuit breakers, error mapping (Problem Details, Feign error decoders), security on internal endpoints. If the spring-tools MCP server is connected, run its diagnostics and bean/endpoint queries on the changed projects.
4. Verify every finding against the source (`file:line`) and with the `verify` skill when it names a symbol. Separate real bugs from suggestions. Delegate an independent pass to `java-reviewer`, then have `evidence-auditor` challenge the findings.
5. If the user authorizes it, run the relevant Maven/Gradle wrapper tests in each affected repository; record the exact commands and observed exit codes. Otherwise mark tests NOT RUN. Before reporting, check the draft with `java -jar "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar" claims "<repos-root>" --text-file <draft> --transcript auto` and fix every CONTRADICTED line; `tests "<repos-root>"` shows whether existing JUnit reports are failed or stale.
6. Report findings by severity with evidence, explicitly listing test gaps and anything the static contract check cannot see.

Never commit, push, merge, deploy or create a PR unless explicitly requested. No production operations.
