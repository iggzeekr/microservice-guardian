#!/usr/bin/env python3
"""Reproducible benchmark runner for Microservice Guardian.

  python benchmark/run.py                       # engine benchmark + context-budget experiment (offline, ~1-3 minutes)
  python benchmark/run.py --only root-cause     # one category
  python benchmark/run.py --agent-off "<cmd>" --agent-on "<cmd>" --accept-network-and-cost
                                                # agent comparison: the same questions, Guardian off and on

The engine benchmark runs the Guardian engine on every synthetic scenario and scores its verdicts against the ground
truth in scenarios.py. The agent comparison runs a coding agent (for example `claude -p --output-format json`) in a copy of
each scenario folder with the prompt on stdin, once without and once with Guardian, and grades the answers. It uses the
network and costs money, so it runs only with --accept-network-and-cost; otherwise its section is reported as NOT RUN.
Nothing is invented: every number in the report comes from a run recorded in the JSON next to it.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import platform
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
PLUGIN = HERE.parent
JAR = PLUGIN / 'engine' / 'guardian.jar'
sys.path.insert(0, str(HERE))
import scenarios as S  # noqa: E402


def tokens(text: str) -> int:
    return (len(text) + 3) // 4


def materialize(sc, root: pathlib.Path):
    for rel, text in sc.files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding='utf-8')
    for rel, shift in sc.files_mtime.items():
        t = time.time() + shift
        os.utime(root / rel, (t, t))


def run_engine(jar, args, stdin=None, cwd=None, timeout=300):
    t0 = time.perf_counter()
    p = subprocess.run(['java', '-jar', str(jar), *args], input=stdin, capture_output=True, encoding='utf-8', cwd=cwd, timeout=timeout)
    return p, (time.perf_counter() - t0) * 1000


def ratio(a, b):
    return None if b == 0 else round(a / b, 4)


# ------------------------------------------------------------------ engine benchmark

def engine_benchmark(jar, only=None):
    rows = []
    for sc in S.all_scenarios():
        if only and sc.category != only:
            continue
        with tempfile.TemporaryDirectory(prefix='gbench-') as d:
            root = pathlib.Path(d)
            materialize(sc, root)
            args = [a.replace('{root}', str(root)) for a in sc.command]
            try:
                p, ms = run_engine(jar, args, sc.stdin, cwd=root)
                raw, err, code = p.stdout, p.stderr, p.returncode
            except subprocess.TimeoutExpired:
                raw, err, code, ms = '', 'timeout', -1, None
            parsed, completed = None, False
            if code in (0, 1):
                try:
                    parsed = json.loads(raw) if raw.strip() else {}
                    completed = True
                except json.JSONDecodeError:
                    pass
            detected = bool(completed and sc.detect(parsed, raw))
            ev = bool(completed and detected and sc.evidence(parsed, raw)) if sc.evidence and sc.positive else None
            rca_ok = None
            if sc.expected_root_cause is not None and completed:
                lead = S.leading_services(parsed)
                rca_ok = (lead == [sc.expected_root_cause]) if sc.expected_root_cause else (lead == [])
            rows.append({'id': sc.id, 'category': sc.category, 'positive': sc.positive, 'description': sc.description,
                         'command': sc.command[0], 'exit': code, 'completed': completed, 'detected': detected,
                         'correct': completed and detected == sc.positive, 'evidence': ev, 'rootCauseCorrect': rca_ok,
                         'ms': None if ms is None else round(ms), 'outputChars': len(raw), 'outputTokens': tokens(raw),
                         'stderr': err.strip()[:300] if code not in (0, 1) else ''})
    return rows


def null_engine_check(only=None):
    """Scoring self-test: an engine that prints nothing (or an empty JSON object) must detect nothing. A detect function that
    passes on empty output would inflate recall, so any such scenario is listed."""
    vacuous = []
    for sc in S.all_scenarios():
        if only and sc.category != only:
            continue
        if sc.positive and (sc.detect({}, '') or sc.detect({}, '{}')):
            vacuous.append(sc.id)
    return vacuous


def summarize(rows):
    def block(rs):
        tp = sum(r['positive'] and r['detected'] for r in rs)
        fn = sum(r['positive'] and not r['detected'] for r in rs)
        fp = sum(not r['positive'] and r['detected'] for r in rs)
        tn = sum(not r['positive'] and not r['detected'] for r in rs)
        ev = [r['evidence'] for r in rs if r['evidence'] is not None]   # detected positives that have an evidence check
        rca = [r['rootCauseCorrect'] for r in rs if r['rootCauseCorrect'] is not None]
        ms = [r['ms'] for r in rs if r['ms'] is not None]
        return {'scenarios': len(rs), 'positives': tp + fn, 'negatives': fp + tn, 'tp': tp, 'fn': fn, 'fp': fp, 'tn': tn,
                'recall': ratio(tp, tp + fn), 'precision': ratio(tp, tp + fp), 'falsePositiveRate': ratio(fp, fp + tn),
                'falseNegativeRate': ratio(fn, tp + fn), 'accuracy': ratio(tp + tn, len(rs)),
                'evidenceCoverage': ratio(sum(ev), len(ev)) if ev else None,
                'rootCauseAccuracy': ratio(sum(rca), len(rca)) if rca else None,
                'taskCompletion': ratio(sum(r['completed'] for r in rs), len(rs)),
                'msMedian': round(statistics.median(ms)) if ms else None, 'msMax': max(ms) if ms else None,
                'outputTokensMean': round(statistics.mean(r['outputTokens'] for r in rs)) if rs else None}
    cats = {}
    for r in rows:
        cats.setdefault(r['category'], []).append(r)
    return {'overall': block(rows), 'byCategory': {k: block(v) for k, v in sorted(cats.items())}}


# ------------------------------------------------------------------ context budget experiment

def fleet(root, services, clients_per, broken_every=0):
    for s in range(services):
        name = f'svc{s:02d}'
        files = {f'{name}/pom.xml': S.pom(name), f'{name}/src/main/resources/application.yml': f'spring:\n  application:\n    name: {name}\nserver:\n  port: {8000 + s}\n'}
        for r in range(clients_per):
            files[f'{name}/src/main/java/b/s{s}/Res{r}Controller.java'] = (
                f'package b.s{s};\nimport org.springframework.web.bind.annotation.*;\n@RestController @RequestMapping("/api/s{s}/r{r}")\n'
                f'public class Res{r}Controller {{\n  @GetMapping("/{{id}}") public String get(@PathVariable long id) {{ return ""; }}\n}}\n')
            if s:
                broken = broken_every and (s * clients_per + r) % broken_every == 0
                path = f'/api/s{s - 1}/r{r}' + ('/gone/{id}' if broken else '/{id}')
                files[f'{name}/src/main/java/b/s{s}/Client{r}.java'] = (
                    f'package b.s{s};\nimport org.springframework.cloud.openfeign.FeignClient;\nimport org.springframework.web.bind.annotation.*;\n'
                    f'@FeignClient(name = "svc{s - 1:02d}", url = "http://svc{s - 1:02d}:{7999 + s}")\npublic interface Client{r} {{\n'
                    f'  @GetMapping("{path}") String get(@PathVariable("id") long id);\n}}\n')
        for rel, text in files.items():
            p = pathlib.Path(root, rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding='utf-8')


def context_experiment(jar):
    """Output size of whole-repository reports, full vs --budget vs --since, and whether every problem line survives."""
    out = []
    with tempfile.TemporaryDirectory(prefix='gbench-ctx-') as d, tempfile.TemporaryDirectory(prefix='gbench-man-') as m:
        root = pathlib.Path(d)
        fleet(root, services=20, clients_per=10, broken_every=37)
        manifest = pathlib.Path(m, 'manifest.txt')
        manifest.write_text(run_engine(jar, ['hashes', str(root)])[0].stdout, encoding='utf-8')
        ctrl = root / 'svc05/src/main/java/b/s5/Res3Controller.java'
        ctrl.write_text(ctrl.read_text(encoding='utf-8').replace('"/api/s5/r3"', '"/api/s5/r3-v2"'), encoding='utf-8')
        for cmd in ('contracts', 'endpoints', 'graph'):
            full, ms_full = run_engine(jar, [cmd, str(root)])
            problems = [l.strip() for l in full.stdout.splitlines() if l.strip().startswith(('MISSING', 'METHOD_MISMATCH', 'WRONG_TARGET'))]
            row = {'command': cmd, 'repo': '20 services, 200 controllers, 190 Feign clients, 6 planted contract breaks, 1 changed file',
                   'fullTokens': tokens(full.stdout), 'fullMs': round(ms_full), 'problemLines': len(problems), 'variants': []}
            for label, extra in (('--budget 4000', ['--budget', '4000']), ('--budget 1500', ['--budget', '1500']),
                                 ('--since manifest', ['--since', str(manifest)]), ('--since + --budget 1500', ['--since', str(manifest), '--budget', '1500'])):
                p, ms = run_engine(jar, [cmd, str(root), *extra])
                kept = sum(1 for l in problems if l in p.stdout)
                row['variants'].append({'variant': label, 'tokens': tokens(p.stdout), 'ms': round(ms), 'problemLinesKept': kept,
                                        'reduction': ratio(tokens(full.stdout) - tokens(p.stdout), tokens(full.stdout))})
            out.append(row)
    return out


# ------------------------------------------------------------------ JVM start-up

def jvm_startup(jar, n=5):
    v = [run_engine(jar, ['version'])[1] for _ in range(n)]
    return {'runs': n, 'msMedian': round(statistics.median(v)), 'msMin': round(min(v)), 'msMax': round(max(v))}


# ------------------------------------------------------------------ agent comparison (opt-in)

def agent_answer(cmd, prompt, cwd, timeout):
    t0 = time.perf_counter()
    try:
        p = subprocess.run(shlex.split(cmd, posix=os.name != 'nt'), input=prompt, capture_output=True, encoding='utf-8', cwd=cwd, timeout=timeout)
        out, code = p.stdout, p.returncode
    except subprocess.TimeoutExpired:
        out, code = '', -1
    ms = (time.perf_counter() - t0) * 1000
    text, used = out, None
    try:   # `--output-format json` style output: {"result": ..., "usage": {...}}
        j = json.loads(out)
        text = j.get('result', out) if isinstance(j, dict) else out
        u = j.get('usage') if isinstance(j, dict) else None
        if isinstance(u, dict):
            used = sum(v for k, v in u.items() if k.endswith('tokens') and isinstance(v, int))
    except (json.JSONDecodeError, AttributeError):
        pass
    return {'answer': text, 'exit': code, 'ms': round(ms), 'tokens': used, 'tokensSource': 'agent usage' if used is not None else 'not reported'}


def agent_benchmark(jar, off_cmd, on_cmd, only=None, timeout=600):
    rows = []
    for sc in S.all_scenarios():
        if not sc.question or (only and sc.category != only):
            continue
        for mode, cmd in (('off', off_cmd), ('on', on_cmd)):
            with tempfile.TemporaryDirectory(prefix='gbench-agent-') as d:
                materialize(sc, pathlib.Path(d))
                a = agent_answer(cmd, sc.question, d, timeout)
                unsupported = None
                if a['answer']:
                    p, _ = run_engine(jar, ['claims', d, '--json'], a['answer'])
                    try:
                        t = json.loads(p.stdout).get('totals', {})
                        n = sum(t.values())
                        unsupported = {'claims': n, 'unsupported': t.get('CONTRADICTED', 0) + t.get('UNVERIFIED', 0)}
                    except json.JSONDecodeError:
                        pass
                rows.append({'id': sc.id, 'category': sc.category, 'mode': mode, 'completed': a['exit'] == 0 and bool(a['answer'].strip()),
                             'correct': bool(sc.grade and sc.grade(a['answer'])), 'hallucinated': bool(sc.hallucination and sc.hallucination(a['answer'])),
                             'hallucinationApplicable': sc.hallucination is not None, 'unsupportedClaims': unsupported,
                             'ms': a['ms'], 'tokens': a['tokens'], 'tokensSource': a['tokensSource'], 'answer': a['answer'][:2000]})
    def block(rs):
        h = [r for r in rs if r['hallucinationApplicable']]
        claims = [r['unsupportedClaims'] for r in rs if r['unsupportedClaims']]
        toks = [r['tokens'] for r in rs if r['tokens'] is not None]
        return {'questions': len(rs), 'taskCompletion': ratio(sum(r['completed'] for r in rs), len(rs)),
                'accuracy': ratio(sum(r['correct'] for r in rs), len(rs)),
                'hallucinationRate': ratio(sum(r['hallucinated'] for r in h), len(h)),
                'unsupportedClaimRate': ratio(sum(c['unsupported'] for c in claims), sum(c['claims'] for c in claims)),
                'msMedian': round(statistics.median([r['ms'] for r in rs])) if rs else None,
                'tokensMean': round(statistics.mean(toks)) if toks else None}
    return rows, {m: block([r for r in rows if r['mode'] == m]) for m in ('off', 'on')}


# ------------------------------------------------------------------ report

def pct(x):
    return 'n/a' if x is None else f'{x * 100:.1f}%'


def markdown(res):
    e = res['engine']['summary']
    L = [f"# Guardian benchmark: {res['date']}", '',
         f"Engine {res['engineVersion']} · Java {res['java']} · {res['os']} · {e['overall']['scenarios']} synthetic scenarios · generated by `benchmark/run.py`", '',
         '## 1. Engine benchmark (Guardian verdicts vs ground truth)', '',
         'A positive scenario contains the planted problem; its corrected twin is a negative. "Detected" means Guardian flagged it '
         '(a CONTRADICTED/UNVERIFIED claim, a contract mismatch, the expected finding code, a LEADING root-cause hypothesis, a hook deny, '
         'a secret kept out of the output).', '',
         '| Category | Scenarios | TP | FN | FP | TN | Recall | Precision | FP rate | FN rate | Evidence coverage | Root-cause acc. | Completion | Median ms | Mean output tokens |',
         '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|']
    for name, b in list(e['byCategory'].items()) + [('**overall**', e['overall'])]:
        L.append(f"| {name} | {b['scenarios']} | {b['tp']} | {b['fn']} | {b['fp']} | {b['tn']} | {pct(b['recall'])} | {pct(b['precision'])} | "
                 f"{pct(b['falsePositiveRate'])} | {pct(b['falseNegativeRate'])} | {pct(b['evidenceCoverage'])} | {pct(b['rootCauseAccuracy'])} | "
                 f"{pct(b['taskCompletion'])} | {b['msMedian']} | {b['outputTokensMean']} |")
    misses = [r for r in res['engine']['rows'] if not r['correct']]
    L += ['', f"Scenarios Guardian got wrong: {len(misses)}" + ('' if misses else ' (none)')]
    for r in misses:
        L.append(f"- `{r['id']}` ({r['category']}, {'positive' if r['positive'] else 'negative'}): detected={r['detected']}, exit={r['exit']}" + (f", stderr: {r['stderr']}" if r['stderr'] else ''))
    v = res['engine'].get('vacuousDetectors', [])
    L += ['', 'Scoring self-test: an engine that prints nothing scores recall 0% on '
          + ('every positive scenario.' if not v else f'all but {len(v)} positive scenario(s): ' + ', '.join(v))]
    L += ['', 'Without a verifier nothing is flagged, so the "Guardian off" engine baseline is recall 0% by construction; it is not a measurement '
          'and is not listed as one. What the agent does with or without these verdicts is section 3.', '',
          '## 2. Context budget experiment', '',
          f"JVM start-up (`version`, {res['jvm']['runs']} runs): median {res['jvm']['msMedian']} ms (min {res['jvm']['msMin']}, max {res['jvm']['msMax']}).", '',
          '| Command | Full output (tokens) | Variant | Tokens | Reduction | Problem lines kept |', '|---|---|---|---|---|---|']
    for c in res['context']:
        for v in c['variants']:
            L.append(f"| {c['command']} | {c['fullTokens']} | `{v['variant']}` | {v['tokens']} | {pct(v['reduction'])} | {v['problemLinesKept']}/{c['problemLines']} |")
    L += ['', f"Repository: {res['context'][0]['repo'] if res['context'] else '-'}. Tokens are estimated as characters/4.", '',
          '## 3. Agent comparison (Guardian off vs on)', '']
    a = res.get('agent')
    if not a or a.get('status') == 'NOT RUN':
        L += ['**NOT RUN.** ' + (a or {}).get('reason', ''), '',
              'Metrics this section reports when it is run: hallucination rate, unsupported claim rate (Guardian `claims` on each answer), '
              'answer accuracy, task completion rate, token consumption (as reported by the agent), execution time.']
    else:
        L += [f"Agent off: `{a['off']}` · Agent on: `{a['on']}`", '', '| Mode | Questions | Accuracy | Hallucination rate | Unsupported claim rate | Completion | Median ms | Mean tokens |',
              '|---|---|---|---|---|---|---|---|']
        for m in ('off', 'on'):
            b = a['summary'][m]
            L.append(f"| {m} | {b['questions']} | {pct(b['accuracy'])} | {pct(b['hallucinationRate'])} | {pct(b['unsupportedClaimRate'])} | "
                     f"{pct(b['taskCompletion'])} | {b['msMedian']} | {b['tokensMean']} |")
    L += ['', '## 4. Build and test success rate', '', '**NOT RUN.** The scenarios are not buildable projects (no Maven/Gradle wrapper, no dependency download): '
          'building them would need the network. Guardian\'s own build and test suite results are in `engine/tests/test-results.txt`.', '',
          '## Limits', '',
          '- The scenarios are synthetic and small; they test whether each check fires on its defect and stays quiet on the corrected twin. '
          'They do not show how often such defects occur in real code, and a high score here does not mean hallucinations are eliminated.',
          '- Scenario authors also wrote the engine: the corrected twins guard against false positives only for the patterns tried here.']
    return '\n'.join(L) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--jar', default=str(JAR))
    ap.add_argument('--only', help='run one category')
    ap.add_argument('--out', default=str(HERE / 'results'))
    ap.add_argument('--agent-off', help='agent command without Guardian (prompt on stdin, run in the scenario folder)')
    ap.add_argument('--agent-on', help='agent command with Guardian enabled')
    ap.add_argument('--accept-network-and-cost', action='store_true', help='required for the agent comparison')
    ap.add_argument('--agent-timeout', type=int, default=600)
    ap.add_argument('--list', action='store_true', help='list the scenarios and exit')
    a = ap.parse_args()
    if a.list:
        for s in S.all_scenarios():
            print(f"{s.id:32} {s.category:24} {'positive' if s.positive else 'negative'}  {s.description}")
        return 0
    jar = pathlib.Path(a.jar)
    if not jar.is_file():
        print(f'engine jar not found: {jar} (build it with engine/build.sh)', file=sys.stderr)
        return 2
    version = run_engine(jar, ['version'])[0].stdout.strip()
    java = subprocess.run(['java', '-version'], capture_output=True, encoding='utf-8').stderr.splitlines()[0]
    t0 = time.perf_counter()
    rows = engine_benchmark(jar, a.only)
    res = {'date': dt.datetime.now().strftime('%Y-%m-%d %H:%M'), 'engineVersion': version, 'java': java, 'os': f'{platform.system()} {platform.release()}',
           'engine': {'rows': rows, 'summary': summarize(rows), 'vacuousDetectors': null_engine_check(a.only)}, 'jvm': jvm_startup(jar), 'context': [] if a.only else context_experiment(jar)}
    if a.agent_off or a.agent_on:
        if not (a.agent_off and a.agent_on and a.accept_network_and_cost):
            print('the agent comparison needs --agent-off, --agent-on and --accept-network-and-cost', file=sys.stderr)
            return 2
        arows, asum = agent_benchmark(jar, a.agent_off, a.agent_on, a.only, a.agent_timeout)
        res['agent'] = {'off': a.agent_off, 'on': a.agent_on, 'rows': arows, 'summary': asum}
    else:
        res['agent'] = {'status': 'NOT RUN', 'reason': 'no agent command given: the comparison runs a coding agent twice per question, '
                        'which needs the network and an API account. Run it with --agent-off/--agent-on/--accept-network-and-cost.'}
    res['seconds'] = round(time.perf_counter() - t0, 1)
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'latest.json').write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding='utf-8')
    (out / 'latest.md').write_text(markdown(res), encoding='utf-8')
    o = res['engine']['summary']['overall']
    print(f"{o['scenarios']} scenarios: recall {pct(o['recall'])}, precision {pct(o['precision'])}, FP rate {pct(o['falsePositiveRate'])}, "
          f"completion {pct(o['taskCompletion'])}; agent comparison: {res['agent'].get('status', 'run')}; report: {out / 'latest.md'}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
