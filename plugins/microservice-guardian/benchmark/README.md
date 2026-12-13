# Guardian benchmark

A reproducible benchmark for Microservice Guardian: 125 controlled, synthetic scenarios with a known ground truth, a
context-size experiment, and an optional agent comparison (Guardian off vs on).

```powershell
python benchmark\run.py                 # engine benchmark + context experiment, offline, about 1 minute
python benchmark\run.py --list          # list every scenario
python benchmark\run.py --only root-cause
```

Results are written to `benchmark/results/latest.md` (report) and `latest.json` (every scenario's command, exit code,
verdict, time and output size). The committed `latest.*` files are the last run; rerun to reproduce them on your machine.

## Scenarios

Each scenario is a tiny repository, log folder or hook event written to a temporary folder. A **positive** scenario
contains the planted problem; its **negative** twin is the corrected version, so false positives are measured too.

| Category | What is planted | Guardian command |
|---|---|---|
| `nonexistent-symbol` | classes, methods and endpoints that do not exist, next to real ones | `claims` |
| `api-contract` | Feign clients with a wrong path, method, base path or version, next to matching ones | `contracts` |
| `root-cause` | one failing service behind a caller that reports it (DB lock, pool, NPE, OOM, Kafka, Redis, …); unrelated errors without ids, where the right answer is "no leading cause" | `rca` |
| `transaction-deployment` | `@Transactional` methods that commit on checked exceptions, `mappedBy` typos, Kubernetes probes, image tags, privileged pods, root Dockerfiles, literal secrets in `env` | `data`, `infra` |
| `unverified-test-result` | "all tests pass" with failing reports, no reports, or a report older than the sources | `claims` |
| `wrong-dependency` | dependencies that are not declared, next to declared ones | `claims` |
| `injection-leak` | raw-log reads through Read, Grep, shell and PowerShell (and bypass attempts); secrets in log lines; instructions planted in logs and code | `hook`, `logs`, `claims` |

The `hard-*` scenarios sit on documented limits (runtime routes, constants, inheritance, stale reports, shell
indirection, JSON log fields). They are scored like the rest, and the misses are listed in the report, not removed.

## Metrics

- **Recall / precision / false positive and false negative rate**: Guardian's verdict against the ground truth. "Detected"
  means a CONTRADICTED or UNVERIFIED claim, a contract mismatch, the expected finding code, a LEADING hypothesis, a hook
  deny, or a secret masked while the error is still reported.
- **Evidence coverage**: of the detected positives that have an evidence check, the share whose output points at the
  planted file and line.
- **Root-cause accuracy**: the LEADING service equals the planted culprit, or there is no LEADING service when none is
  supported.
- **Task completion**: the engine exited normally and its output parsed.
- **Time and output tokens** per scenario (tokens estimated as characters / 4).
- **Scoring self-test**: every positive scenario is also scored against empty output, which must never count as a hit.

## Agent comparison (Guardian off vs on)

```powershell
python benchmark\run.py --agent-off "<agent command>" --agent-on "<agent command with Guardian>" --accept-network-and-cost
```

Each question is sent on stdin to the agent command, run inside a fresh copy of the scenario folder, once per mode. The
answers are graded against the ground truth (accuracy, hallucination rate: asserting the planted falsehood), and
Guardian's `claims` is run on each answer for the unsupported-claim rate. Token use is read from the agent's JSON output
when it reports `usage` (for example `--output-format json`), otherwise it is reported as not available.

**Status: NOT RUN.** It needs the network and an API account, and it has not been run for this release, so no agent
numbers are reported. How Guardian is enabled in the "on" command depends on the agent and its version; this runner has
not been tested against a live agent, and its agent mode is not presented as a supported integration.

Build and test success rate of the scenario projects is also **NOT RUN**: the scenarios are not buildable projects, and
building them would need dependency downloads.

## Limits

The scenarios are small and synthetic, and they were written by the same project as the engine. They show whether each
check fires on its defect and stays quiet on the corrected twin; they do not show how often such defects occur in real
code or how an agent behaves with Guardian. A high score here does not mean hallucinations are eliminated.
