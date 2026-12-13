"""v0.9.0 tests: the benchmark harness itself (benchmark/scenarios.py, benchmark/run.py).

Run: python engine/tests/test_benchmark.py   (or all suites: python -m unittest discover -s engine/tests -p "test_*.py")
Checks that the scenario set keeps its size and balance, that no scenario can score a hit on empty output, and that one
scenario per category runs end to end. The full benchmark is `python benchmark/run.py`.
"""
import collections
import json
import pathlib
import sys
import tempfile
import unittest

BENCH = pathlib.Path(__file__).resolve().parents[2] / 'benchmark'
sys.path.insert(0, str(BENCH))
import run as R  # noqa: E402
import scenarios as S  # noqa: E402


class Harness(unittest.TestCase):
    def test_size_balance_and_ids(self):
        all_ = S.all_scenarios()
        self.assertGreaterEqual(len(all_), 100)
        cats = collections.Counter(s.category for s in all_)
        self.assertEqual(set(cats), {'nonexistent-symbol', 'api-contract', 'root-cause', 'transaction-deployment',
                                     'unverified-test-result', 'wrong-dependency', 'injection-leak'})
        for c, n in cats.items():
            self.assertGreaterEqual(n, 10, c)
            self.assertTrue(any(s.positive for s in all_ if s.category == c), c)
            self.assertTrue(any(not s.positive for s in all_ if s.category == c), c)
        self.assertEqual(len({s.id for s in all_}), len(all_))

    def test_no_detector_passes_on_empty_output(self):
        self.assertEqual(R.null_engine_check(), [])

    def test_no_real_looking_secrets_in_fixtures(self):
        text = repr([(s.files, s.stdin) for s in S.all_scenarios()])
        for marker in ('AKIA', 'ghp_', 'xoxb-', 'sk_live', 'BEGIN RSA', 'BEGIN PRIVATE'):
            self.assertNotIn(marker, text)

    def test_one_scenario_per_category_end_to_end(self):
        seen, picked = set(), []
        for s in S.all_scenarios():
            if s.category not in seen:
                seen.add(s.category)
                picked.append(s.id)
        for sid in picked:
            sc = next(s for s in S.all_scenarios() if s.id == sid)
            with tempfile.TemporaryDirectory() as d:
                R.materialize(sc, pathlib.Path(d))
                p, _ = R.run_engine(R.JAR, [a.replace('{root}', d) for a in sc.command], sc.stdin, cwd=d)
                self.assertIn(p.returncode, (0, 1), (sid, p.stderr))
                parsed = json.loads(p.stdout) if p.stdout.strip() else {}
                self.assertEqual(bool(sc.detect(parsed, p.stdout)), sc.positive, sid)


if __name__ == '__main__':
    unittest.main()
