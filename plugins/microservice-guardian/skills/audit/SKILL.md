---
name: audit
description: Statically audit a Java / Spring Boot microservice system for deployment and design defects - Compose services without a Dockerfile, localhost settings a container cannot use, hard-coded hosts, plain-text secrets in configuration, remote calls and message publishing inside @Transactional methods, and what the API gateway exposes (sensitive endpoints without a role check, owner ids taken from the URL, routes to unknown services, backend ports that bypass the gateway). Use when the user asks for an audit, a security or deployment review, "will this run in Docker", before a release, or when reviewing a microservice project for the first time.
argument-hint: "[root folder containing the services and compose file]"
---
# System audit

Run on the folder that holds the services, their configuration and the Compose file:

```
java -jar "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar" audit "<root>" [--json] [--fail-on high|medium|low]
```

Each finding has a severity, a code, `file:line`, a message, masked evidence and a fix:

| Code | Meaning |
|---|---|
| COMPOSE_MISSING_DOCKERFILE | a `build:` context has no Dockerfile, so `docker compose up --build` fails |
| COMPOSE_LOCALHOST_CONFIG | a module run by Compose has a localhost value that no environment variable, placeholder or activated profile overrides |
| HARDCODED_HOST | a `"localhost"` / `127.0.0.1` literal in Java that configuration cannot change (HIGH when the module runs in Compose) |
| CONFIG_SECRET | a password, secret, token or API key with a plain-text value (or a plain-text `${VAR:default}`); values are never printed |
| COMPOSE_SECRET | plain-text secrets in Compose `environment:` (LOW: often a local demo stack) |
| TX_REMOTE_CALL | a `@Transactional` method calls a Feign/HTTP-interface client, RestTemplate, RestClient or WebClient |
| TX_MESSAGE_IN_TX | a `@Transactional` method publishes with KafkaTemplate, RabbitTemplate, JmsTemplate or StreamBridge (dual write) |
| GATEWAY_SENSITIVE_PUBLIC | a state-changing sensitive endpoint (refund, cancel, delete, status, update, admin, ...) is reachable through the gateway without authentication |
| GATEWAY_SENSITIVE_NO_ROLE | the same, open to any authenticated user: no gateway role check and no `@PreAuthorize`/`@Secured`/`@RolesAllowed` |
| GATEWAY_OWNER_ID_IN_PATH | a GET takes `{userId}`-style ids from the URL without reading the caller's identity (IDOR risk) |
| GATEWAY_UNKNOWN_SERVICE | a route's `lb://name` matches no `spring.application.name` in the scan |
| GATEWAY_NO_AUTH | the gateway has routes but no authentication filter |
| COMPOSE_BYPASSES_GATEWAY | services behind the gateway also publish host ports, so the gateway's checks can be skipped |

How to use the result:

1. Confirm every HIGH finding in the source at its `file:line` before reporting it, and read the surrounding code for context the check cannot see (for example, a gateway-only endpoint that is also protected by a network policy).
2. Group the report by theme (will not start in Docker, secrets, data consistency, access control) and keep the codes so the user can search for them.
3. State the NOTE and NOT CHECKED lines: profiles that Compose does not activate, `env_file` contents, Kubernetes manifests, Config Server/Vault, Spring Security rules per path, and calls made through helper beans are outside the scan.
4. Combine with `contracts` (client/server compatibility) for a full static picture. If the spring-tools MCP server is connected, use it to confirm bean wiring and endpoints it reports.

Use `--fail-on high` in CI: exit code 1 when any finding at or above that severity is found.
