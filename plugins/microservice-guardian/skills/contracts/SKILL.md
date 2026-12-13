---
name: contracts
description: Check that OpenFeign and Spring HTTP-interface clients match the controllers they call across services - HTTP method, full path (context path, @RequestMapping prefixes, constants, placeholder URLs), request body and required query parameters - and list endpoints and their callers. Use when an API, controller, Feign client or DTO changes, when a service gets 404/405/400 from another service, or when the user asks which endpoints exist or who calls them.
argument-hint: "[root folder containing the services]"
---
# Client / server contract check

Run on the folder that contains all the services (a multi-module project or a parent folder of several repositories):

```
java -jar "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar" contracts "<root>" [--json] [--fail-on-mismatch]
java -jar "${CLAUDE_PLUGIN_ROOT}/engine/guardian.jar" endpoints "<root>" [--json]
```

Large repositories: when the text report would be long (hundreds of clients or endpoints), add `--budget 4000` (an estimated token budget) and, for a change review, `--since "<manifest>"` with a manifest made before the change (`hashes "<root>" > <file outside the repository>`). Both only drop OK rows, inventories and lower-priority findings, and say how many and which codes; defects, mismatches and summaries are never dropped. Rerun without them (or with `--json`) when you need an omitted item.

How a client's target service is found, in order: the host of its resolved `url` (k8s/compose service name or `lb://name`), the port of that URL matched to a module's `server.port`, then the Feign `name`/`value` matched to `spring.application.name` or the module folder. Placeholders are resolved from every module's `application.properties|yml` using their defaults; environment variables are not read. When no target can be found, the client is compared with every service and the output says so.

Statuses:
- **OK**: same method and path exist in the target (notes may follow).
- **METHOD_MISMATCH**: the path exists with other HTTP methods.
- **MISSING**: no such path in the target; the closest endpoint is suggested.
- **WRONG_TARGET**: the endpoint exists, but in a different service than the client resolves to.
- **UNRESOLVED**: a placeholder or constant in the path could not be resolved.
- **WARN**: body sent but not accepted (or vice versa), or a required `@RequestParam` the client does not send.
- **NOTE**: request or response Java types differ (fine only if the JSON shapes match).

Then confirm each defect in the source (`file:line` is printed for both sides) and say what the static check cannot see: gateways and path rewrites, service discovery, profiles (listed but not applied), interceptors, runtime-registered routes. Server endpoints with no client in the scan are listed for information only: browsers, gateways and external callers are invisible to it.

Use `--fail-on-mismatch` in CI: exit code 1 when any METHOD_MISMATCH, MISSING or WRONG_TARGET is found.
