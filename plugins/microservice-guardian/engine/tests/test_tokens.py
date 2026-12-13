"""v0.9.0 tests: context and token optimisation: `--budget`, `hashes` + `--since`, `--stats`.

Run: python engine/tests/test_tokens.py   (or all suites: python -m unittest discover -s engine/tests -p "test_*.py")
The shaping options only remove report items and say so; these tests check that defects, mismatches and summaries
survive every budget, that the change-based view keeps a finding in an unchanged file when it names a changed one, and
that malformed or hostile manifests fail safe (more output, never less). All projects are synthetic.
"""
import pathlib
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_engine import run, write  # noqa: E402


def fleet(root, services=12, clients_per=6, broken=True):
    """`services` Spring services; each calls the previous one through `clients_per` Feign clients. When `broken`, one
    client (svc01 -> svc00, r0) calls a path the server does not expose."""
    for s in range(services):
        name = f'svc{s:02d}'
        write(root, f'{name}/pom.xml', f'<project><artifactId>{name}</artifactId></project>')
        write(root, f'{name}/src/main/resources/application.yml', f'spring:\n  application:\n    name: {name}\nserver:\n  port: {8000 + s}\n')
        for r in range(clients_per):
            write(root, f'{name}/src/main/java/demo/s{s}/Res{r}Controller.java',
                  f'package demo.s{s};\nimport org.springframework.web.bind.annotation.*;\n'
                  f'@RestController @RequestMapping("/api/s{s}/r{r}")\npublic class Res{r}Controller {{\n'
                  f'  @GetMapping("/{{id}}") public String get(@PathVariable long id) {{ return ""; }}\n}}\n')
            if s == 0:
                continue
            prev = s - 1
            path = f'/api/s{prev}/r{r}' + ('/nope/{id}' if broken and s == 1 and r == 0 else '/{id}')
            write(root, f'{name}/src/main/java/demo/s{s}/Client{r}.java',
                  f'package demo.s{s};\nimport org.springframework.cloud.openfeign.FeignClient;\n'
                  f'import org.springframework.web.bind.annotation.*;\n'
                  f'@FeignClient(name = "svc{prev:02d}", url = "http://svc{prev:02d}:{8000 + prev}")\n'
                  f'public interface Client{r} {{\n  @GetMapping("{path}") String get(@PathVariable("id") long id);\n}}\n')


def tokens(s):
    return (len(s) + 3) // 4


class Budget(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = cls.tmp.name
        fleet(cls.root)
        cls.full = run('contracts', cls.root, check=False)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_fits_and_keeps_the_mismatch_and_summary(self):
        self.assertIn('MISSING', self.full.stdout)
        self.assertGreater(tokens(self.full.stdout), 1500)
        p = run('contracts', self.root, '--budget', '1000', check=False)
        self.assertEqual(p.returncode, self.full.returncode)
        body = p.stdout
        self.assertLessEqual(tokens(body), 1000 + 60)   # the closing budget line is not counted in the plan
        self.assertRegex(body, r'MISSING\s+GET\s+/api/s0/r0/nope/\{id\}')
        self.assertIn('client at svc01/src/main/java/demo/s1/Client0.java', body)   # its evidence stays with it
        self.assertRegex(body, r'SUMMARY OK=\d+ METHOD_MISMATCH=0 MISSING=1')
        self.assertRegex(body, r'… \d+ item\(s\) omitted \(\d+ OK/inventory')
        self.assertRegex(body, r'budget: ~\d+ of 1000 tokens \(estimate: characters/4\); \d+ lower-priority item\(s\) omitted')
        self.assertTrue(body.startswith('GUARDIAN CONTRACT CHECK'))

    def test_large_budget_changes_nothing(self):
        p = run('contracts', self.root, '--budget', '1000000', check=False)
        self.assertEqual(p.stdout, self.full.stdout)

    def test_problems_are_never_cut(self):
        with tempfile.TemporaryDirectory() as d:
            fleet(d, services=6, clients_per=4, broken=False)
            for s in range(1, 6):   # every client of svc02.. calls a missing path
                for r in range(4):
                    f = pathlib.Path(d, f'svc{s:02d}/src/main/java/demo/s{s}/Client{r}.java')
                    f.write_text(f.read_text().replace('/{id}")', '/gone/{id}")'))
            full = run('contracts', d, check=False).stdout
            self.assertEqual(len(re.findall(r'^\s+MISSING\s', full, re.M)), 20)
            p = run('contracts', d, '--budget', '200', check=False)
            self.assertEqual(len(re.findall(r'^\s+MISSING\s', p.stdout, re.M)), 20)
            self.assertIn('what remains reports problems and is not cut', p.stdout)

    def test_graph_findings_codes_are_listed_when_cut(self):
        p = run('graph', self.root, '--budget', '600', check=False)
        self.assertRegex(p.stdout, r'omitted \([^)]*medium/unverified[^)]*\); codes: CALL_WITHOUT_')

    def test_rejects_bad_values_and_json(self):
        for bad in ('abc', '10', '-5', '99999999999'):
            p = run('contracts', self.root, '--budget', bad, check=False)
            self.assertEqual(p.returncode, 2, bad)
            self.assertIn('--budget', p.stderr)
        p = run('contracts', self.root, '--budget', '4k', '--json', check=False)
        self.assertEqual(p.returncode, 2)
        self.assertIn('do not apply to --json', p.stderr)
        self.assertEqual(run('version', '--budget', '4k', check=False).returncode, 2)

    def test_k_suffix(self):
        p = run('contracts', self.root, '--budget', '1k', check=False)
        self.assertIn('of 1000 tokens', p.stdout)

    def test_adversarial_names_cannot_hide_a_defect(self):
        """A class named like a verdict word only ever keeps more output: the defect's own block is priority 0."""
        with tempfile.TemporaryDirectory() as d:
            fleet(d, services=8, clients_per=5)
            write(d, 'svc03/src/main/java/demo/s3/OK_NOTE_LOW_Controller.java',
                  'package demo.s3;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n'
                  'public class OK_NOTE_LOW_Controller {\n  @GetMapping("/ok/note/low") public String g() { return ""; }\n}\n')
            p = run('contracts', d, '--budget', '300', check=False)
            self.assertRegex(p.stdout, r'MISSING\s+GET\s+/api/s0/r0/nope/\{id\}')


class Since(unittest.TestCase):
    def test_hashes_manifest_is_deterministic_and_skips_build_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            fleet(d, services=3, clients_per=2)
            write(d, 'svc00/target/classes/Gen.java', 'class Gen {}')
            write(d, '.git/config', '[core]')
            a, b = run('hashes', d).stdout, run('hashes', d).stdout
            self.assertEqual(a, b)
            lines = a.splitlines()
            self.assertEqual(lines[0], '# guardian manifest v1 sha256')
            self.assertTrue(all(re.fullmatch(r'[0-9a-f]{64}  \S+', l) for l in lines[1:]))
            self.assertIn('svc01/src/main/java/demo/s1/Client0.java', a)
            self.assertNotIn('target/', a)
            self.assertNotIn('.git', a)

    def test_unchanged_tree_shows_only_structure_and_summary(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            fleet(d, services=5, clients_per=3, broken=False)
            man = write(m, 'm.txt', run('hashes', d).stdout)
            p = run('contracts', d, '--since', man, check=False)
            self.assertIn('since: 0 changed or new file(s)', p.stdout)
            self.assertNotRegex(p.stdout, r'(?m)^\s+OK\s')
            self.assertRegex(p.stdout, r'SUMMARY OK=12 ')
            self.assertIn('The analysis covered every file', p.stdout)

    def test_unchanged_client_broken_by_changed_server_is_kept(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            fleet(d, services=5, clients_per=3, broken=False)
            man = write(m, 'm.txt', run('hashes', d).stdout)
            ctrl = pathlib.Path(d, 'svc02/src/main/java/demo/s2/Res1Controller.java')
            ctrl.write_text(ctrl.read_text().replace('"/api/s2/r1"', '"/api/s2/r1-renamed"'))
            p = run('contracts', d, '--since', man, check=False)
            self.assertIn('since: 1 changed or new file(s)', p.stdout)
            # the client file did not change, but its finding names the changed controller: kept
            self.assertRegex(p.stdout, r'MISSING\s+GET\s+/api/s2/r1/\{id\}')
            self.assertIn('svc03/src/main/java/demo/s3/Client1.java', p.stdout)
            self.assertRegex(p.stdout, r'omitted \(\d+ only unchanged files\)')

    def test_deleted_and_new_files(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            fleet(d, services=4, clients_per=2, broken=False)
            man = write(m, 'm.txt', run('hashes', d).stdout)
            pathlib.Path(d, 'svc01/src/main/java/demo/s1/Res1Controller.java').unlink()
            write(d, 'svc03/src/main/java/demo/s3/Extra.java', 'package demo.s3;\nclass Extra {}\n')
            p = run('contracts', d, '--since', man, check=False)
            self.assertRegex(p.stdout, r'since: 2 changed or new file\(s\), \d+ unchanged, 1 deleted \(svc01/src/main/java/demo/s1/Res1Controller\.java\)')
            self.assertRegex(p.stdout, r'MISSING\s+GET\s+/api/s1/r1/\{id\}')   # its client did not change
            self.assertIn('1 problem item(s) kept wherever they are', p.stdout)

    def test_bad_manifests_fail_safe(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            fleet(d, services=3, clients_per=2, broken=False)
            p = run('contracts', d, '--since', write(m, 'x.txt', 'not a manifest\n'), check=False)
            self.assertEqual(p.returncode, 2)
            self.assertIn('not a guardian manifest', p.stderr)
            self.assertEqual(run('contracts', d, '--since', pathlib.Path(m, 'missing.txt'), check=False).returncode, 2)
            # malformed lines and traversal paths are ignored (never opened): every real file counts as new
            hostile = '# guardian manifest v1 sha256\nZZZ  svc00/pom.xml\n' + '0' * 64 + '  ../../etc/passwd\n' + '0' * 63 + '  short.java\n'
            p = run('contracts', d, '--since', write(m, 'h.txt', hostile), check=False)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertRegex(p.stdout, r'since: \d+ changed or new file\(s\), 0 unchanged, 1 deleted \(\.\./\.\./etc/passwd\)')
            self.assertRegex(p.stdout, r'(?m)^\s+OK\s+GET')

    def test_since_and_budget_combine(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as m:
            fleet(d, services=8, clients_per=5)
            man = write(m, 'm.txt', '# guardian manifest v1 sha256\n')   # empty manifest: everything is new
            p = run('contracts', d, '--since', man, '--budget', '400', check=False)
            self.assertIn('since: 91 changed or new file(s), 0 unchanged', p.stdout)
            self.assertRegex(p.stdout, r'MISSING\s+GET\s+/api/s0/r0/nope/\{id\}')
            self.assertIn('budget: ~', p.stdout)
            self.assertRegex(p.stdout, r'SUMMARY OK=\d+ METHOD_MISMATCH=0 MISSING=1')


class Stats(unittest.TestCase):
    def test_stats_go_to_stderr_and_stdout_is_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            fleet(d, services=3, clients_per=2)
            plain = run('contracts', d, check=False)
            p = run('contracts', d, '--stats', check=False)
            self.assertEqual(p.stdout, plain.stdout)
            self.assertEqual(p.returncode, plain.returncode)
            self.assertRegex(p.stderr, r'stats: command=contracts work=\d+ms jvm-uptime=\d+ms peak-heap=\d+MiB output=\d+ chars \(~\d+ tokens\)')
            j = run('contracts', d, '--json', '--stats', check=False)
            self.assertTrue(j.stdout.lstrip().startswith('{'))
            self.assertIn('stats: command=contracts', j.stderr)


if __name__ == '__main__':
    unittest.main()
