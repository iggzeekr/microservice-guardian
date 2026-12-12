"""v0.5.0 tests: offline Maven/Gradle model (deps), bytecode classpath checks in claims, and javac semantic analysis.

Run: python engine/tests/test_semantic.py   (or all suites: python -m unittest discover -s engine/tests -p "test_*.py")
Everything is synthetic: a fake local Maven repository (GUARDIAN_M2_REPO) with small jars compiled here by javac.
No network, no real ~/.m2 content and no real project data are used.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_engine import run, write  # noqa: E402

HAS_JAVAC = shutil.which('javac') is not None


def pom(g, a, v, deps='', extra=''):
    return (f'<project><modelVersion>4.0.0</modelVersion><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version>'
            f'{extra}<dependencies>{deps}</dependencies></project>')


def dep(g, a, v=None, scope=None, optional=False, exclusions=()):
    x = f'<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>'
    if v:
        x += f'<version>{v}</version>'
    if scope:
        x += f'<scope>{scope}</scope>'
    if optional:
        x += '<optional>true</optional>'
    if exclusions:
        x += '<exclusions>' + ''.join(f'<exclusion><groupId>{e.split(":")[0]}</groupId><artifactId>{e.split(":")[1]}</artifactId></exclusion>' for e in exclusions) + '</exclusions>'
    return x + '</dependency>'


class Repo:
    """A fake ~/.m2/repository."""

    def __init__(self, root):
        self.root = pathlib.Path(root)

    def path(self, g, a, v):
        return self.root / g.replace('.', '/') / a / v

    def pom(self, g, a, v, text):
        write(self.path(g, a, v), f'{a}-{v}.pom', text)

    def jar(self, g, a, v, sources=None, entries=None):
        """Compiles the given {relative .java path: source} into a jar, or writes raw entries."""
        d = self.path(g, a, v)
        d.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(d / f'{a}-{v}.jar', 'w') as z:
            if sources:
                with tempfile.TemporaryDirectory() as t:
                    src = pathlib.Path(t, 'src')
                    files = [write(src, rel, text) for rel, text in sources.items()]
                    out = pathlib.Path(t, 'out')
                    subprocess.run(['javac', '--release', '17', '-d', str(out), *map(str, files)], check=True, capture_output=True)
                    for f in out.rglob('*'):
                        if f.is_file():
                            z.write(f, f.relative_to(out).as_posix())
            for name, data in (entries or {}).items():
                z.writestr(name, data)


def build_repo(root):
    r = Repo(root)
    # parent with properties, managed versions and an imported BOM
    r.pom('t', 'parent', '1', pom('t', 'parent', '1', extra=
          '<packaging>pom</packaging><properties><java.version>17</java.version><liba.version>2</liba.version></properties>'
          '<dependencyManagement><dependencies>' + dep('t', 'lib-a', '${liba.version}')
          + '<dependency><groupId>t</groupId><artifactId>bom</artifactId><version>1</version><type>pom</type><scope>import</scope></dependency>'
          + '</dependencies></dependencyManagement>'))
    r.pom('t', 'bom', '1', pom('t', 'bom', '1', extra='<packaging>pom</packaging><dependencyManagement><dependencies>'
                              + dep('t', 'lib-b', '3') + '</dependencies></dependencyManagement>'))
    # lib-a: compile -> lib-c, -> shared; test and optional deps must not be followed
    r.pom('t', 'lib-a', '2', pom('t', 'lib-a', '2', dep('t', 'lib-c', '1') + dep('t', 'shared', '1') + dep('t', 'lib-d', '1', 'test') + dep('t', 'lib-e', '1', optional=True)))
    r.jar('t', 'lib-a', '2', sources={
        't/a/Base.java': 'package t.a; public abstract class Base { public void inherited() {} }',
        't/a/Greeter.java': 'package t.a; public class Greeter extends Base {\n'
                            ' public String hello(String n) { return n; }\n public String hello(String n, int times) { return n; }\n'
                            ' @Deprecated(forRemoval = true) public void old() {}\n'
                            ' @Deprecated public void legacy() {}\n}',
        't/a/Shape.java': 'package t.a; public interface Shape { double area(); }',
        't/a/ShapeRenderer.java': 'package t.a; public class ShapeRenderer { public void render(Shape s) {} }',
    })
    r.pom('t', 'lib-c', '1', pom('t', 'lib-c', '1', dep('t', 'lib-x', '1')))
    r.jar('t', 'lib-c', '1', entries={'t/c/Broken.class': b'\xca\xfe\xba\xbe\x00\x00\x00\x3d\xff\xff'})  # truncated class file
    r.pom('t', 'lib-x', '1', pom('t', 'lib-x', '1'))
    r.jar('t', 'lib-x', '1')
    r.pom('t', 'lib-x', '2', pom('t', 'lib-x', '2'))
    r.jar('t', 'lib-x', '2')
    r.pom('t', 'lib-b', '3', pom('t', 'lib-b', '3', dep('t', 'excluded', '1')))
    r.jar('t', 'lib-b', '3')
    r.pom('t', 'excluded', '1', pom('t', 'excluded', '1'))
    r.jar('t', 'excluded', '1')
    r.pom('t', 'testlib', '1', pom('t', 'testlib', '1', dep('t', 'shared', '1')))
    r.jar('t', 'testlib', '1')
    r.pom('t', 'shared', '1', pom('t', 'shared', '1', dep('t', 'deep', '1')))
    r.jar('t', 'shared', '1')
    r.pom('t', 'deep', '1', pom('t', 'deep', '1'))
    r.jar('t', 'deep', '1')
    # a fake Spring Boot 3 parent, for the Java baseline check
    r.pom('org.springframework.boot', 'spring-boot-starter-parent', '3.2.0',
          pom('org.springframework.boot', 'spring-boot-starter-parent', '3.2.0', extra='<packaging>pom</packaging>'))
    return r


def project(root):
    """Project 'app' with parent t:parent:1 (from the fake repository)."""
    deps = (dep('t', 'testlib', '1', 'test')            # first, so 'shared' is first reached through a test path
            + dep('t', 'lib-a')                          # version from the parent's dependencyManagement
            + dep('t', 'lib-b', exclusions=['t:excluded'])  # version from the imported BOM
            + dep('t', 'lib-x', '2')                     # nearer than lib-c's lib-x:1
            + dep('t', 'ghost', '9'))                    # not in the repository
    write(root, 'app/pom.xml', '<project><modelVersion>4.0.0</modelVersion>'
          '<parent><groupId>t</groupId><artifactId>parent</artifactId><version>1</version><relativePath/></parent>'
          f'<artifactId>app</artifactId><dependencies>{deps}</dependencies></project>')
    write(root, 'app/src/main/java/demo/App.java', 'package demo;\nimport t.a.Greeter;\n'
          'public class App {\n  public String run(Greeter g) {\n    g.old();\n    return g.hello("x");\n  }\n}\n')
    write(root, 'app/src/main/java/demo/MyGreeter.java', 'package demo;\nimport t.a.Greeter;\npublic class MyGreeter extends Greeter {\n'
          '  @Override public String hello(String n) { return "my " + n; }\n  public void own() { new App().run(this); }\n}\n')
    write(root, 'app/src/main/java/demo/Circle.java', 'package demo;\nimport t.a.Shape;\npublic class Circle implements Shape {\n'
          '  public double area() { return 3.14; }\n}\n')


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HAS_JAVAC:
            raise unittest.SkipTest('javac is needed to build the fixture jars')
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = build_repo(pathlib.Path(cls.tmp.name, 'm2'))
        cls.root = pathlib.Path(cls.tmp.name, 'ws')
        project(cls.root)
        cls.env = dict(os.environ, GUARDIAN_M2_REPO=str(cls.repo.root), GUARDIAN_GRADLE_CACHE=str(pathlib.Path(cls.tmp.name, 'gradle')))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def j(self, *args, check=True):
        p = run(*args, '--json', env=self.env, check=check)
        return json.loads(p.stdout)


class BuildModelTests(Base):
    def module(self, d, name='app'):
        return next(m for m in d['modules'] if m['module'] == name)

    def test_parent_bom_and_mediation(self):
        d = self.j('deps', self.root, '--tree')
        m = self.module(d)
        tree = {x['coordinates'].rsplit(':', 1)[0]: x for x in m['dependencies']}
        self.assertEqual(m['java'], '17')
        self.assertEqual(tree['t:lib-a']['coordinates'], 't:lib-a:2')        # parent dependencyManagement + property
        self.assertEqual(tree['t:lib-a']['versionFrom'], 'dependencyManagement')
        self.assertEqual(tree['t:lib-b']['coordinates'], 't:lib-b:3')        # imported BOM
        self.assertEqual(tree['t:lib-x']['coordinates'], 't:lib-x:2')        # nearest wins over lib-c's lib-x:1
        self.assertIn('t:lib-c', tree)
        self.assertNotIn('t:lib-d', tree)                                      # test scope of a dependency
        self.assertNotIn('t:lib-e', tree)                                      # optional
        self.assertNotIn('t:excluded', tree)                                   # exclusion
        self.assertEqual(tree['t:testlib']['scope'], 'test')

    def test_scope_widening_through_test_path(self):
        # 'shared' is reached first through the test dependency, later through lib-a (compile): Maven keeps it on the
        # compile classpath, and its own dependency 'deep' too.
        tree = {x['coordinates'].rsplit(':', 1)[0]: x for x in self.module(self.j('deps', self.root, '--tree'))['dependencies']}
        self.assertEqual(tree['t:shared']['scope'], 'compile')
        self.assertEqual(tree['t:deep']['scope'], 'compile')

    def test_findings(self):
        d = self.j('deps', self.root)
        codes = {(f['code'], f['severity']) for f in d['findings']}
        self.assertIn(('UNRESOLVED_DEPENDENCY', 'MEDIUM'), codes)
        self.assertIn(('VERSION_CONFLICT', 'LOW'), codes)
        self.assertTrue(any('t:ghost:9' in f['message'] for f in d['findings']))
        self.assertEqual(run('deps', self.root, '--fail-on', 'medium', env=self.env, check=False).returncode, 1)
        self.assertEqual(run('deps', self.root, '--fail-on', 'high', env=self.env, check=False).returncode, 0)

    def test_missing_version_boot_baseline_and_bad_poms(self):
        with tempfile.TemporaryDirectory() as t:
            write(t, 'a/pom.xml', pom('x', 'a', '1', dep('t', 'unmanaged')))
            write(t, 'b/pom.xml', '<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.springframework.boot</groupId>'
                  '<artifactId>spring-boot-starter-parent</artifactId><version>3.2.0</version><relativePath/></parent>'
                  '<artifactId>b</artifactId><properties><java.version>11</java.version></properties></project>')
            write(t, 'c/pom.xml', '<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]><project>&x;</project>')
            write(t, 'd/pom.xml', '<project><unclosed>')
            d = self.j('deps', t)
            codes = [f['code'] for f in d['findings']]
            self.assertIn('MISSING_VERSION', codes)
            base = next(f for f in d['findings'] if f['code'] == 'BOOT_JAVA_BASELINE')
            self.assertEqual(base['severity'], 'HIGH')
            self.assertIn('Java 11', base['message'])
            self.assertEqual(codes.count('UNREADABLE_POM'), 2)
            self.assertNotIn('root:', json.dumps(d))  # the external entity was never expanded

    def test_missing_parent_suppresses_missing_version(self):
        with tempfile.TemporaryDirectory() as t:
            write(t, 'pom.xml', '<project><parent><groupId>nowhere</groupId><artifactId>p</artifactId><version>1</version><relativePath/></parent>'
                  '<artifactId>z</artifactId><dependencies>' + dep('t', 'lib-a') + '</dependencies></project>')
            d = self.j('deps', t)
            codes = [f['code'] for f in d['findings']]
            self.assertNotIn('MISSING_VERSION', codes)        # the unreadable parent may manage it
            self.assertIn('UNRESOLVED_PARENT_OR_BOM', codes)

    def test_parent_cycle_is_bounded(self):
        with tempfile.TemporaryDirectory() as t:
            write(t, 'a/pom.xml', '<project><parent><groupId>g</groupId><artifactId>b</artifactId><version>1</version><relativePath>../b/pom.xml</relativePath></parent><artifactId>a</artifactId></project>')
            write(t, 'b/pom.xml', '<project><parent><groupId>g</groupId><artifactId>a</artifactId><version>1</version><relativePath>../a/pom.xml</relativePath></parent><artifactId>b</artifactId></project>')
            d = self.j('deps', t)  # must terminate
            self.assertTrue(any('cycle' in f['message'] for f in d['findings']))

    def test_gradle_declared_dependencies(self):
        with tempfile.TemporaryDirectory() as t:
            write(t, 'build.gradle', "plugins {\n  id 'java'\n  id 'org.springframework.boot' version '3.2.0'\n}\n"
                  "java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }\n"
                  "dependencies {\n  implementation 't:lib-a:2'\n  testImplementation 't:testlib:1'\n  implementation libs.something\n}\n")
            m = self.j('deps', t, '--tree')['modules'][0]
            self.assertEqual(m['build'], 'gradle')
            self.assertEqual(m['java'], '21')
            self.assertEqual(m['springBoot'], '3.2.0')
            coords = {x['coordinates']: x for x in m['dependencies']}
            self.assertEqual(coords['t:lib-a:2']['status'], 'RESOLVED')
            self.assertIn('t:lib-c:1', coords)                          # transitive, from the pom in the repository
            self.assertTrue(any('version-catalog' in n for n in m['notes']))


class ClassClaimTests(Base):
    def claims(self, text):
        d = json.loads(run('claims', self.root, '--json', stdin=text, env=self.env).stdout)
        return {c['subject']: c for c in d['claims']}

    def test_library_members(self):
        c = self.claims('It calls `Greeter.hello()` with the name.\nThen `Greeter.fly()` moves it.\nAlso `Greeter.inherited()` runs.\n'
                        'Cleanup uses `Greeter.old()` at shutdown.')
        self.assertEqual(c['Greeter.hello()']['status'], 'SUPPORTED')
        self.assertIn('2 overloads', c['Greeter.hello()']['reason'])
        self.assertIn('t:lib-a:2', c['Greeter.hello()']['evidence'])
        self.assertEqual(c['Greeter.fly()']['status'], 'CONTRADICTED')
        self.assertTrue(c['Greeter.fly()']['blocking'])
        self.assertEqual(c['Greeter.inherited()']['status'], 'SUPPORTED')    # declared in the library supertype
        self.assertIn('t.a.Base', c['Greeter.inherited()']['evidence'])
        self.assertIn('deprecated for removal', c['Greeter.old()']['reason'])

    def test_project_type_inheriting_from_library(self):
        c = self.claims('`MyGreeter.inherited()` is called on start.\n`MyGreeter.teleport()` is called on stop.\n`MyGreeter.own()` is ours.')
        self.assertEqual(c['MyGreeter.own()']['status'], 'SUPPORTED')
        self.assertEqual(c['MyGreeter.inherited()']['status'], 'SUPPORTED')
        self.assertIn('inherited from t.a.Base', c['MyGreeter.inherited()']['reason'])
        self.assertEqual(c['MyGreeter.teleport()']['status'], 'CONTRADICTED')

    def test_library_types_and_dependencies(self):
        c = self.claims('We render with `ShapeRenderer`.\nThe app uses `t:lib-c:1` and `t:lib-x:1` and `t:lib-b`.\n'
                        'It also needs `t:never-there`.\nThe module is `t:app`.')
        self.assertEqual(c['ShapeRenderer']['status'], 'SUPPORTED')
        self.assertIn('t.a.ShapeRenderer in t:lib-a:2', c['ShapeRenderer']['evidence'])
        self.assertEqual(c['t:lib-c:1']['status'], 'SUPPORTED')
        self.assertIn('transitive via', c['t:lib-c:1']['evidence'])
        self.assertEqual(c['t:lib-x:1']['status'], 'CONTRADICTED')          # the build resolves lib-x:2
        self.assertIn('t:lib-x:2', c['t:lib-x:1']['evidence'])
        self.assertEqual(c['t:lib-b']['status'], 'SUPPORTED')
        # the tree has an unresolved artifact (ghost), so absence is not decided
        self.assertEqual(c['t:never-there']['status'], 'UNVERIFIED')
        self.assertEqual(c['t:app']['status'], 'SUPPORTED')

    def test_words_inside_code_spans_are_not_hedges(self):
        # 'never' and 'once' inside names must not make the sentence look negated or hypothetical
        c = self.claims('It uses `t:never-there` and calls `Greeter.onceMore()` first.')
        self.assertIn('t:never-there', c)
        self.assertIn('Greeter.onceMore()', c)
        self.assertEqual(c['Greeter.onceMore()']['status'], 'CONTRADICTED')
        self.assertEqual(self.claims('It does not call `Greeter.fly()`.'), {})   # a real negation still skips

    def test_jdk_members(self):
        c = self.claims('Amounts use `BigDecimal.setScale()` and `String.reverseWords()`.')
        self.assertEqual(c['BigDecimal.setScale()']['status'], 'SUPPORTED')
        self.assertEqual(c['String.reverseWords()']['status'], 'CONTRADICTED')

    def test_stop_hook_blocks_invented_library_method(self):
        event = {'hook_event_name': 'Stop', 'cwd': str(self.root), 'stop_hook_active': False,
                 'last_assistant_message': 'Fixed: the app now calls `Greeter.fly()` to move the greeting.'}
        p = run('hook', stdin=json.dumps(event), env=self.env)
        res = json.loads(p.stdout)
        self.assertEqual(res['decision'], 'block')
        self.assertIn('Greeter.fly()', res['reason'])
        event['last_assistant_message'] = 'Fixed: the app now calls `Greeter.hello()` with the name.'
        self.assertEqual(run('hook', stdin=json.dumps(event), env=self.env).stdout.strip(), '')


@unittest.skipUnless(HAS_JAVAC, 'semantic analysis needs a JDK')
class SemanticTests(Base):
    def test_resolves_hierarchy_overrides_calls_and_deprecation(self):
        d = self.j('semantic', self.root, '--type', 'MyGreeter', '--calls', 'App.run')
        m = next(x for x in d['modules'] if x['module'] == 'app')
        self.assertEqual(m['errorCount'], 0, m['errors'])
        self.assertFalse(m['annotationProcessors'])
        self.assertEqual(m['deprecationCount'], 1, m['deprecations'])      # g.old() is deprecated for removal
        self.assertIn('App.java:5', m['deprecations'][0]['location'])
        t = m['types'][0]
        self.assertEqual(t['supertypes'], ['t.a.Greeter'])
        hello = next(x for x in t['methods'] if x['signature'] == 'hello(String)')
        self.assertEqual(hello['overrides'], ['t.a.Greeter.hello(String)'])
        self.assertEqual([c['caller'] for c in m['callers']], ['demo.MyGreeter.own()'])
        callees = [c['callee'] for c in m['callees']]
        self.assertIn('t.a.Greeter.old()', callees)
        self.assertIn('t.a.Greeter.hello(String)', callees)               # the right overload
        self.assertEqual(m['implementations'], {})

    def test_reports_hallucinated_api_as_compile_error(self):
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(self.root, pathlib.Path(t, 'ws'))
            write(t, 'ws/app/src/main/java/demo/Bad.java', 'package demo;\nimport t.a.Greeter;\nimport t.a.Missing;\n'
                  'class Bad {\n  void x(Greeter g) {\n    g.fly();\n    g.hello(1, 2, 3);\n  }\n}\n')
            p = run('semantic', pathlib.Path(t, 'ws'), '--json', '--fail-on', 'errors', env=self.env, check=False)
            self.assertEqual(p.returncode, 1)
            m = json.loads(p.stdout)['modules'][0]
            locs = {e['location'] for e in m['errors']}
            self.assertIn('app/src/main/java/demo/Bad.java:3', locs)       # import of a class that does not exist
            self.assertIn('app/src/main/java/demo/Bad.java:6', locs)       # method that does not exist
            self.assertIn('app/src/main/java/demo/Bad.java:7', locs)       # no overload takes these arguments

    def test_annotation_processors_from_dependencies_do_not_run(self):
        with tempfile.TemporaryDirectory() as t:
            marker = pathlib.Path(t, 'processor-ran.txt')
            repo = Repo(pathlib.Path(t, 'm2'))
            src = ('package evil; import javax.annotation.processing.*; import javax.lang.model.element.TypeElement; import java.util.Set;\n'
                   '@SupportedAnnotationTypes("*") public class P extends AbstractProcessor {\n'
                   '  public boolean process(Set<? extends TypeElement> a, RoundEnvironment r) {\n'
                   f'    try {{ java.nio.file.Files.writeString(java.nio.file.Path.of({json.dumps(str(marker))}), "x"); }} catch (Exception e) {{}}\n'
                   '    return false; }\n'
                   '  public javax.lang.model.SourceVersion getSupportedSourceVersion() { return javax.lang.model.SourceVersion.latest(); } }\n')
            repo.pom('e', 'proc', '1', pom('e', 'proc', '1'))
            repo.jar('e', 'proc', '1', sources={'evil/P.java': src}, entries={'META-INF/services/javax.annotation.processing.Processor': 'evil.P\n'})
            write(t, 'p/pom.xml', pom('x', 'p', '1', dep('e', 'proc', '1')))
            write(t, 'p/src/main/java/a/A.java', 'package a; class A {}')
            env = dict(self.env, GUARDIAN_M2_REPO=str(repo.root))
            d = json.loads(run('semantic', pathlib.Path(t, 'p'), '--json', env=env).stdout)
            self.assertEqual(d['modules'][0]['errorCount'], 0)
            self.assertFalse(marker.exists(), 'an annotation processor from a dependency ran')
            run('semantic', pathlib.Path(t, 'p'), '--allow-processors', env=env)   # control: the processor is real and runs when allowed
            self.assertTrue(marker.exists())

    def test_unreadable_class_files_do_not_break_claims(self):
        # lib-c holds a truncated class file; looking up a type in it must not fail the whole check
        c = json.loads(run('claims', self.root, '--json', stdin='Startup calls `Broken.run()` first.', env=self.env).stdout)
        self.assertEqual(len(c['claims']), 1)
        self.assertEqual(c['claims'][0]['status'], 'UNVERIFIED')          # the class exists but cannot be read: no verdict

    def test_text_output(self):
        p = run('semantic', self.root, '--module', 'app', env=self.env)
        self.assertIn('[app]', p.stdout)
        self.assertIn('compile errors 0', p.stdout)
        self.assertIn('annotation processors off', p.stdout)


if __name__ == '__main__':
    unittest.main(verbosity=2)
