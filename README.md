# Microservice Guardian

**Evidence-first diagnostics for Java / Spring Boot microservices, as a Claude Code plugin.**

Guardian gives Claude a small, deterministic engine to lean on instead of guessing. It reads logs without leaking secrets, checks that services actually agree on their APIs, verifies claims against the source, and audits a whole system for the mistakes that only show up in Docker, in production, or in a security review.

![License: MIT](https://img.shields.io/badge/license-MIT-blue) ![Java 17+](https://img.shields.io/badge/java-17%2B-orange) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) ![Tests: 33 passing](https://img.shields.io/badge/tests-33%20passing-brightgreen)

## What it does

| | |
|---|---|
| 🔍 **Diagnose** | Scans logs with secrets masked, groups errors, finds the real root cause (the last `Caused by`) and the first app frame, and lines up one request across services by trace ID. |
| 🤝 **Contracts** | Matches every OpenFeign / `@HttpExchange` client to the controller it calls: HTTP method, full path, request body, required parameters. Catches 404s and 405s before they happen. |
| 🛡️ **Audit** | Finds Compose services with no Dockerfile, `localhost` settings a container can't use, hard-coded hosts, plain-text secrets, remote calls inside `@Transactional`, and sensitive endpoints the gateway exposes without a role check. |
| ✅ **Verify** | Checks whether a class, method, endpoint or config key really exists, and tells declarations apart from mentions in strings and comments. |
| 🚧 **Hook** | Stops raw log files from being read into the conversation and points to the masking engine instead. |

Everything runs locally and read-only: no network calls, no file writes, no model calls. The only requirement is Java 17+.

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
/microservice-guardian:review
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
```

Add `--json` to any command for machine-readable output.

## Documentation

See the [plugin README](plugins/microservice-guardian/README.md) for the full feature list, supported log formats, how contract targets are resolved, every audit code, the hook, building from source, and known limits.

## License

[MIT](plugins/microservice-guardian/LICENSE)
