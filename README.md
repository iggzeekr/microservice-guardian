# Microservice Guardian

**An evidence-first, deterministic verification engine for Java / Spring Boot microservices, as a Claude Code plugin.**

Guardian gives Claude a small, deterministic engine to lean on instead of guessing. It checks the claims an AI agent makes ("all tests pass", "`OrderService.refund()` handles this", "see `PaymentClient.java:42`") against the repository and the commands the session really ran, reads logs without leaking secrets, checks that services actually agree on their APIs, and audits a whole system for the mistakes that only show up in Docker, in production, or in a security review. It reduces unsupported claims; it does not make hallucination impossible.

![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![Java 17+](https://img.shields.io/badge/java-17%2B-orange) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) ![Tests: 202 end-to-end](https://img.shields.io/badge/tests-202%20end--to--end-brightgreen)

## What it does

| | |
|---|---|
| 🔍 **Diagnose** | Scans logs with secrets masked, groups errors, finds the real root cause (the last `Caused by`) and the first app frame, and lines up one request across services by trace ID. Ranks competing root-cause hypotheses across services with the evidence for and against each, what is missing, and how to confirm it — never a verdict from correlation alone. |
| 🕸️ **Impact** | Maps which service calls which (Feign, REST clients, Kafka, RabbitMQ, gateway routes) as text, JSON or Mermaid, flags call cycles, timeout budgets and gateway rewrites that hit no endpoint, and tells you which services a change breaks: moved endpoints, removed DTO fields, renamed topics, deleted config keys. |
| ☸️ **Infra & Security** | Reads Kubernetes/OpenShift manifests, Dockerfiles and Compose next to each service's Spring configuration: probes on the wrong port or path, heap above the memory limit, Services that select nothing, root containers, committed Secrets, backends exposed past the gateway. Shows the effective value of every property per environment (profiles, env vars, `SPRING_APPLICATION_JSON`, arguments). Reviews code and config for open security chains, CORS that Spring rejects, injection from request parameters, hard-coded keys, secrets in logs and trusted identity headers. |
| 🤝 **Contracts** | Matches every OpenFeign / `@HttpExchange` client to the controller it calls: HTTP method, full path, request body, required parameters. Catches 404s and 405s before they happen. |
| 🛡️ **Audit** | Finds Compose services with no Dockerfile, `localhost` settings a container can't use, hard-coded hosts, plain-text secrets, remote calls inside `@Transactional`, and sensitive endpoints the gateway exposes without a role check. |
| ✅ **Verify** | Marks every claim in a draft SUPPORTED, CONTRADICTED or UNVERIFIED: classes, methods, `file:line`, endpoints, config keys, dependencies, quoted tool output and test/build results, with `file:line` or the command and exit code as evidence. |
| 🧬 **Semantic** | Resolves each module's dependency tree offline from the local Maven repository, checks library methods against the bytecode of the versions really used (so an invented `RestClient.fetchJson()` is caught), and runs the JDK's own compiler for compile errors, deprecated APIs, implementations, overrides and call graphs. |
| 🗄️ **Data** | Finds JPA/Hibernate and messaging problems from source and configuration: `mappedBy` typos, entities that do not match `schema.sql` or Flyway, N+1 and queries in loops, lazy loading after the transaction, `@Transactional` self-calls, locks outside a transaction, cache key collisions and missing `@EnableCaching`, Kafka topics that nobody consumes, untrusted JSON packages, consumers without a duplicate check, dual writes. |
| 🧪 **Tests** | Reads the test and build commands the session ran (exit codes, runner summaries, exit codes hidden by pipes, filtered runs, edits made afterwards) and JUnit XML reports (failed, skipped, stale). |
| 🚧 **Hooks** | Keep raw logs out of the conversation, attach a verdict to every test run, and send an answer back once when it claims passing tests without a fresh run or names code that does not exist. |

Everything runs locally and read-only: no network calls, no file writes, no model calls. The only requirement is Java 17+ (a JDK for the optional `semantic`, `data`, `graph` and `impact` commands).

## Install

In Claude Code:

```
/plugin marketplace add iggzeekr/microservice-guardian
/plugin install microservice-guardian@guardian-local
```

Start a new session, then ask naturally ("why did checkout fail in these logs?", "audit this project before release") or call a skill directly:

```
/microservice-guardian:diagnose   /microservice-guardian:contracts
/microservice-guardian:audit      /microservice-guardian:verify
/microservice-guardian:semantic   /microservice-guardian:review
/microservice-guardian:data
```

## Example: auditing a real project

Run against a saga-based order/payment system, `audit` reported 13 findings. Among them:

```
[1] HIGH   COMPOSE_MISSING_DOCKERFILE  docker-compose.yml:37
    7 service(s) build from a context that has no Dockerfile, so `docker compose up --build` fails
[2] HIGH   CONFIG_SECRET  api-gateway/src/main/resources/application.yml:42
    jwt.secret has a plain-text value in 3 file(s); the same value is repeated in every file
[5] HIGH   TX_REMOTE_CALL  saga-orchestrator-service/.../SagaOrchestratorService.java:37
    SagaOrchestratorService.executeSaga() runs in a database transaction and makes remote calls:
    orderServiceClient.createOrder(), paymentServiceClient.processPayment(), ...
[12] MEDIUM GATEWAY_SENSITIVE_NO_ROLE  payment-service/.../PaymentController.java:32
    POST /api/payments/refund/{orderId} is open to any authenticated user through route payment-service
```

Every finding comes with `file:line`, masked evidence and a suggested fix. Full sample reports are in [`plugins/microservice-guardian/examples`](plugins/microservice-guardian/examples).

## Use the engine directly

The engine is a single dependency-free jar, so it works in CI too:

```bash
cd plugins/microservice-guardian
java -jar engine/guardian.jar audit examples/audit-demo --fail-on high
java -jar engine/guardian.jar contracts examples/contracts-demo --fail-on-mismatch
java -jar engine/guardian.jar logs examples/demo --trace abc12345
echo "All tests pass. Retries use \`InventoryClient.cancel()\`." | java -jar engine/guardian.jar claims examples/contracts-demo --fail-on contradicted
java -jar engine/guardian.jar tests . --fail-on-stale
java -jar engine/guardian.jar deps <project> --fail-on medium
java -jar engine/guardian.jar semantic <project> --calls OrderService.refund
java -jar engine/guardian.jar data <project> --fail-on high
java -jar engine/guardian.jar rca examples/demo
java -jar engine/guardian.jar graph <project> --format mermaid
java -jar engine/guardian.jar impact <project> --base <older-checkout> --fail-on breaking
java -jar engine/guardian.jar infra <project> --fail-on high
java -jar engine/guardian.jar config <project> --key server.port
java -jar engine/guardian.jar security <project> [--advisories osv.json]
```

Add `--json` to any command for machine-readable output, or `--budget <tokens>` / `--since <manifest>` to keep a large text report small without dropping any defect.

A reproducible [benchmark](plugins/microservice-guardian/benchmark/README.md) of 125 synthetic scenarios scores every check against a known ground truth, misses included.

## Documentation

See the [plugin README](plugins/microservice-guardian/README.md) for the full feature list, claim types and verdicts, supported log formats, how contract targets are resolved, every audit code, the hooks, building from source, and known limits. Design and roadmap: [ARCHITECTURE.md](plugins/microservice-guardian/docs/ARCHITECTURE.md); changes: [CHANGELOG.md](plugins/microservice-guardian/CHANGELOG.md).

## License

[MIT](plugins/microservice-guardian/LICENSE)
