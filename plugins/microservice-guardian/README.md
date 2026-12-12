# Microservice Guardian v0.3.0

A Claude Code plugin for Java / Spring Boot microservices that collects evidence instead of guessing. It extracts root causes and cross-service timelines from logs, checks that the endpoints Feign clients call really exist, verifies claims against the source code, and statically audits Compose, configuration, transactions and the API gateway for deployment and design defects. A hook keeps raw logs out of the conversation.

The engine is local and read-only: it makes no network calls, writes no files and calls no models. The only requirement is Java 17+ (no external dependencies).

## What it does

| Command / component | Purpose |
|---|---|
| `/microservice-guardian:diagnose` | Scans logs with secrets masked. Groups events and shows the root cause (the last `Caused by`), the first application stack frame and a cross-service timeline per trace ID. |
| `/microservice-guardian:contracts` | Compares Feign and `@HttpExchange` clients with the controllers they call: HTTP method, full path (context path, constants, placeholder URLs), request body and required query parameters. |
| `/microservice-guardian:audit` | Statically audits the system: Compose services without a Dockerfile, localhost settings that do not work in a container, hard-coded hosts, plain-text secrets in configuration, remote calls and message publishing inside `@Transactional`, sensitive endpoints the gateway exposes without a role check, and ports that bypass the gateway. |
| `/microservice-guardian:verify` | Verifies claims about classes, methods, endpoints, config keys and test results. Classifies every match as declaration, code, mapping, config, string, comment or partial match. |
| `/microservice-guardian:review` | Reviews changes that span several repositories, together with the contract check and the audit. |
| Hook | Blocks reading `.log` / `.jsonl` files and `logs/` folders with `Read`, `Grep`, `Bash` and `PowerShell`, and suggests the masking engine instead. |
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
```

Every command accepts `--json` for machine-readable output. `contracts --fail-on-mismatch` exits with 1 when a mismatch is found, and `audit --fail-on high` exits with 1 when a HIGH finding is found, so both can gate CI. For non-UTF-8 logs pass `--charset windows-1254` (or any charset); otherwise the operating system's code page is used as the fallback.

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

## Hook

Blocks raw log reads and suggests the masking engine's command instead. It never blocks a tool on malformed input. It adds JVM start-up time (measured at 0.2–0.5 s) to every `Read`, `Grep`, `Bash` and `PowerShell` call. If you really need raw access, start Claude Code with the environment variable `GUARDIAN_ALLOW_RAW_LOGS=1`.

## Working with other plugins

- **spring-tools** (Spring Tools MCP): when it is installed, the skills use it for bean, endpoint and diagnostics checks. Guardian's `verify` is lexical; spring-tools is semantic.
- Code-generating plugins such as **spring-boot-template** do not conflict. Guardian writes no code; it collects evidence.

## Building and testing from source

```powershell
powershell -ExecutionPolicy Bypass -File engine\build.ps1
python engine\tests\test_engine.py
```

On Linux/macOS: `sh engine/build.sh`. The tests need Python 3, which is only required for testing. `engine/tests/test-results.txt` records the last test run.

## Limits

- The analysis is lexical: no type resolution, overloads or classpath.
- Default caps: up to 500 log files, 200 MiB and 2 million lines per file, and 20,000 traces; up to 5,000 Java files for source scans. Results that hit a cap are marked `capped=true`.
- The skills and agents encourage evidence discipline, but they are not a firewall that fully prevents hallucination. There is no benchmark measuring this yet.

## License

MIT; see [LICENSE](LICENSE).

To uninstall: `claude plugin uninstall microservice-guardian@guardian-local` and `claude plugin marketplace remove guardian-local`.
