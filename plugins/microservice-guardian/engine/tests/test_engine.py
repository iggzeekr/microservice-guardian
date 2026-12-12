"""End-to-end tests for guardian.jar. Run: python engine/tests/test_engine.py (needs Java 17+ on PATH)."""
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

PLUGIN = pathlib.Path(__file__).resolve().parents[2]
JAR = PLUGIN / 'engine' / 'guardian.jar'
DEMO = PLUGIN / 'examples' / 'demo'
CONTRACTS = PLUGIN / 'examples' / 'contracts-demo'
AUDIT = PLUGIN / 'examples' / 'audit-demo'


def run(*args, stdin=None, env=None, check=True):
    p = subprocess.run(['java', '-jar', str(JAR), *map(str, args)], input=stdin, capture_output=True,
                       env=env, encoding='utf-8')
    if check and p.returncode != 0:
        raise AssertionError(f'exit {p.returncode}: {p.stderr}\n{p.stdout}')
    return p


def out(*args):
    return run(*args).stdout


def jout(*args):
    return json.loads(out(*args, '--json'))


def write(root, rel, text, encoding='utf-8'):
    p = pathlib.Path(root, rel)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode(encoding) if encoding else text)
    return p


class Logs(unittest.TestCase):
    def test_chain_dedup_and_root_cause(self):
        s = out('logs', DEMO)
        self.assertIn('SocketTimeoutException count=2 service=payment-service', s)
        self.assertIn('RetryableException -> root cause SocketTimeoutException', s)
        self.assertIn('first app frame: example.PaymentClient.transfer(PaymentClient.java:31)', s)
        self.assertIn('payment-service/payment.log:3 | Caused by', s)

    def test_cross_service_timeline(self):
        s = out('logs', DEMO)
        self.assertIn('trace abc12345 | services: account-service, order-service, payment-service', s)
        self.assertIn('tied with payment-service at the same timestamp', s)
        lines = [l for l in s.splitlines() if l.startswith('  2026-12-01')]
        self.assertTrue(lines[0].startswith('  2026-12-01T09:59:59.900Z'), lines[0])  # JSON record sorted first

    def test_masking_keeps_ids(self):
        s = out('logs', DEMO)
        for secret in ('example-secret', 'user@example.test', '4111 1111 1111 1111', 'eyJhbGci', '998877'):
            self.assertNotIn(secret, s)
        self.assertIn('[REDACTED]', s)
        self.assertIn('[CARD]', s)
        self.assertIn('order 1734012345678', s)  # order id / epoch-like numbers stay readable

    def test_trace_filter(self):
        d = jout('logs', DEMO, '--trace', 'other1234')
        self.assertEqual(d['summary']['events'], 1)
        self.assertNotIn('SocketTimeoutException', json.dumps(d))
        self.assertEqual(out('logs', DEMO, 'other1234').count('[1] WARN'), 1)  # positional form still works

    def test_empty_dir(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn('absence of evidence is not proof of absence', out('logs', d))

    def test_windows_1254_file(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'svc/tr.log', '2026-12-01 10:00:00 ERROR traceId=xyz98765 Ödeme başarısız java.lang.IllegalStateException: hata\n',
                  'cp1254')
            s = out('logs', d, '--charset', 'windows-1254')
            self.assertIn('windows-1254', s)
            self.assertIn('Ödeme başarısız', s)
            self.assertIn('IllegalStateException', s)

    def test_utf16_bom_file(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'svc/app.log', '\ufeff2026-12-01 10:00:00 ERROR boom java.lang.IllegalArgumentException: bad\n', 'utf-16-le')
            self.assertIn('IllegalArgumentException', out('logs', d))

    def test_message_lines_before_stack_keep_root_cause(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'svc/m.log', '2026-12-01 10:00:00.123 ERROR traceId=m1m2m3m4 Request failed\nrequest body: {...}\n'
                                  '\tat com.acme.Repo.save(Repo.java:9)\nCaused by: java.sql.SQLException: deadlock\n'
                                  '2026-12-01 10:00:01.000 INFO next record\n')
            g = jout('logs', d)['groups'][0]
            self.assertEqual(g['rootCause'], 'SQLException')
            self.assertEqual(g['rootMessage'], 'deadlock')
            self.assertEqual(g['firstAppFrame'], 'com.acme.Repo.save(Repo.java:9)')

    def test_logback_two_line_exception(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'svc/a.log', '2026-12-01 10:00:00.000  ERROR 1 --- [nio-8080-exec-1] c.a.Web : Request failed\n'
                                  'java.lang.IllegalStateException: boom\n\tat org.springframework.X.y(X.java:1)\n'
                                  '\tat com.acme.Svc.run(Svc.java:42)\n')
            g = jout('logs', d)['groups'][0]
            self.assertEqual(g['rootCause'], 'IllegalStateException')
            self.assertEqual(g['firstAppFrame'], 'com.acme.Svc.run(Svc.java:42)')

    def test_json_log_root_cause_and_service(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'x/app.jsonl', json.dumps({'@timestamp': '2026-12-01T10:00:00Z', 'level': 'ERROR', 'service': {'name': 'billing'},
                                               'mdc': {'traceId': 'j1j2j3j4'}, 'message': 'fail password=hunter2',
                                               'stack_trace': 'feign.FeignException: 500\n\tat x.Y\nCaused by: java.net.ConnectException: refused'}) + '\n')
            g = jout('logs', d)['groups'][0]
            self.assertEqual((g['service'], g['outerException'], g['rootCause']), ('billing', 'FeignException', 'ConnectException'))
            self.assertEqual(g['traces'], ['j1j2j3j4'])
            self.assertNotIn('hunter2', json.dumps(g))

    def test_compose_prefix_and_boot_trace(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'all.log', 'payment-1  | 2026-12-01T10:00:00.000Z ERROR 1 --- [main] [4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7] c.P : x '
                                'java.lang.RuntimeException: y\n')
            g = jout('logs', d)['groups'][0]
            self.assertEqual(g['service'], 'payment')
            self.assertEqual(g['traces'], ['4bf92f3577b34da6a3ce929d0e0e4736'])

    def test_redaction_rules(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 's/r.log', '2026-12-01 10:00:00 ERROR x Authorization: Bearer abcdefghijklmnop tckn 10000000146 iban '
                                'TR330006100519786457841326 url jdbc:postgresql://admin:s3cret@db/x csrfToken=zz9 tokenCount=5 '
                                'phoneLike 10000000147 card 4111111111111112 java.lang.RuntimeException: z\n')
            s = out('logs', d)
            for gone in ('abcdefghijklmnop', '10000000146', 'TR3300061005', 's3cret', 'zz9'):
                self.assertNotIn(gone, s)
            for kept in ('[TCKN]', '[IBAN]', 'admin:[REDACTED]@', 'tokenCount=5', '10000000147', '4111111111111112'):
                self.assertIn(kept, s)


class VerifyTests(unittest.TestCase):
    def test_declared(self):
        s = out('verify', CONTRACTS, 'InventoryClient')
        self.assertTrue(s.startswith('DECLARED'), s)
        self.assertIn('InventoryClient.java:9', s)

    def test_method_declaration_vs_call(self):
        d = jout('verify', CONTRACTS, 'reserve')
        kinds = {h['kind'] for h in d['hits']}
        self.assertEqual(d['verdict'], 'DECLARED')
        self.assertIn('MAPPING', kinds)

    def test_comment_only(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'A.java', 'class A {\n  // call ghostMethod() here\n  String s = "ghostMethod";\n}\n')
            self.assertTrue(out('verify', d, 'ghostMethod').startswith('ONLY_IN_STRINGS_OR_COMMENTS'))

    def test_partial_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'A.java', 'class A { void transferAll() {} }\n')
            self.assertTrue(out('verify', d, 'transfer').startswith('ONLY_PARTIAL_IDENTIFIER_MATCHES'))
            self.assertTrue(out('verify', d, 'imaginaryFunction').startswith('NOT_FOUND_IN_SCAN'))

    def test_config_and_reference(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'src/main/resources/application.yml', 'spring:\n  application:\n    name: x\n')
            write(d, 'B.java', 'import java.util.List;\nclass B { void m() { List.of(); } }\n')
            self.assertTrue(out('verify', d, 'application').startswith('FOUND_IN_CONFIG'))
            self.assertTrue(out('verify', d, 'List').startswith('REFERENCED_NO_DECLARATION_IN_SCAN'))


class ContractTests(unittest.TestCase):
    def test_statuses(self):
        d = jout('contracts', CONTRACTS)
        ops = {o['client']: o for c in d['clients'] for o in c['operations']}
        self.assertEqual(ops['InventoryClient.item()']['status'], 'OK')
        self.assertEqual(ops['InventoryClient.reserve()']['status'], 'METHOD_MISMATCH')
        self.assertEqual(ops['InventoryClient.history()']['status'], 'MISSING')
        self.assertIn('declares no @RequestBody', ops['InventoryClient.create()']['notes'][0])
        self.assertIn("'q'", ops['InventoryClient.search()']['notes'][0])
        self.assertEqual(d['clients'][0]['via'], 'url port 8092')
        self.assertEqual(ops['InventoryClient.item()']['path'], '/inv/items/{sku}')  # context path + constant + url path

    def test_fail_on_mismatch_exit_code(self):
        self.assertEqual(run('contracts', CONTRACTS, '--fail-on-mismatch', check=False).returncode, 1)
        self.assertEqual(run('contracts', CONTRACTS, check=False).returncode, 0)

    def test_wrong_target_and_shared_api_interface(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'a/pom.xml', '<project/>')
            write(d, 'a/src/main/resources/application.properties', 'spring.application.name=alpha-service\nserver.port=9001\n')
            write(d, 'a/src/main/java/a/AlphaApi.java', 'package a;\ninterface AlphaApi {\n  @GetMapping("/ping") String ping();\n}\n')
            write(d, 'a/src/main/java/a/AlphaController.java', 'package a;\n@RestController\n@RequestMapping("/alpha")\n'
                                                            'class AlphaController implements AlphaApi {\n  public String ping() { return "x"; }\n}\n')
            write(d, 'b/pom.xml', '<project/>')
            write(d, 'b/src/main/resources/application.yml', 'spring:\n  application:\n    name: beta\nserver:\n  port: 9002\n')
            write(d, 'b/src/main/java/b/BetaController.java', 'package b;\n@RestController\nclass BetaController {\n'
                                                          '  @GetMapping("/beta/only") String only() { return ""; }\n}\n')
            write(d, 'c/pom.xml', '<project/>')
            write(d, 'c/src/main/java/c/Clients.java', 'package c;\n@FeignClient(name = "alpha", path = "/alpha")\ninterface AlphaClient extends a.AlphaApi {}\n'
                                                       '@FeignClient(value = "beta")\ninterface BetaClient {\n'
                                                       '  @GetMapping("/alpha/ping") String misrouted();\n}\n')
            data = jout('contracts', d)
            res = {c['client']: c for c in data['clients']}
            self.assertEqual(res['AlphaClient']['target'], ['a'])
            self.assertEqual(res['AlphaClient']['operations'][0]['status'], 'OK')
            self.assertEqual(res['BetaClient']['operations'][0]['status'], 'WRONG_TARGET')

    def test_demo_project_endpoints(self):
        s = out('endpoints', CONTRACTS)
        self.assertIn('SERVER  PUT    /inv/items/{sku}/reserve', s)
        self.assertIn('FEIGN   POST   /inv/items/{sku}/reserve', s)


class HookTests(unittest.TestCase):
    def decide(self, tool, tool_input, env=None):
        p = run('hook', stdin=json.dumps({'tool_name': tool, 'tool_input': tool_input}), env=env)
        return json.loads(p.stdout)['hookSpecificOutput']['permissionDecision'] if p.stdout.strip() else 'allow'

    def test_decisions(self):
        cases = [
            ('Read', {'file_path': r'C:\app\logs\payment.log'}, 'deny'),
            ('Read', {'file_path': '/srv/app/app.log.3'}, 'deny'),
            ('Read', {'file_path': r'C:\app\src\Payment.java'}, 'allow'),
            ('Grep', {'pattern': 'ERROR', 'path': 'logs'}, 'deny'),
            ('Grep', {'pattern': 'ERROR', 'glob': '*.log'}, 'deny'),
            ('Grep', {'pattern': 'ERROR', 'path': 'src'}, 'allow'),
            ('Bash', {'command': 'tail -n 200 logs/app.log | grep ERROR'}, 'deny'),
            ('PowerShell', {'command': r'Get-Content .\logs\app.log -Tail 50'}, 'deny'),
            ('Bash', {'command': 'java -jar "/p/engine/guardian.jar" logs logs'}, 'allow'),
            ('Bash', {'command': 'ls logs/*.log'}, 'allow'),
            ('Edit', {'file_path': 'a.log'}, 'allow'),
        ]
        for tool, inp, expected in cases:
            with self.subTest(tool=tool, inp=inp):
                self.assertEqual(self.decide(tool, inp), expected)

    def test_escape_hatch_and_fail_open(self):
        env = dict(os.environ, GUARDIAN_ALLOW_RAW_LOGS='1')
        self.assertEqual(self.decide('Read', {'file_path': 'a.log'}, env=env), 'allow')
        p = run('hook', stdin='not json')
        self.assertEqual((p.returncode, p.stdout), (0, ''))


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = jout('audit', AUDIT)
        cls.by_code = {}
        for f in cls.d['findings']:
            cls.by_code.setdefault(f['code'], []).append(f)

    def codes(self):
        return sorted(self.by_code)

    def test_expected_findings_exactly(self):
        self.assertEqual(self.d['totals'], {'HIGH': 6, 'MEDIUM': 5, 'LOW': 1})
        self.assertEqual(self.codes(), sorted([
            'COMPOSE_LOCALHOST_CONFIG', 'COMPOSE_MISSING_DOCKERFILE', 'CONFIG_SECRET', 'GATEWAY_SENSITIVE_PUBLIC',
            'HARDCODED_HOST', 'TX_REMOTE_CALL', 'COMPOSE_BYPASSES_GATEWAY', 'GATEWAY_OWNER_ID_IN_PATH',
            'GATEWAY_SENSITIVE_NO_ROLE', 'GATEWAY_UNKNOWN_SERVICE', 'TX_MESSAGE_IN_TX', 'COMPOSE_SECRET']))

    def test_compose_dockerfile_and_localhost(self):
        [f] = self.by_code['COMPOSE_MISSING_DOCKERFILE']
        self.assertIn('registry (registry/Dockerfile)', f['message'])
        self.assertNotIn('shop', f['message'])  # build.dockerfile that exists
        [f] = self.by_code['COMPOSE_LOCALHOST_CONFIG']
        self.assertIn('spring.kafka.bootstrap-servers', f['message'])
        self.assertIn('SPRING_KAFKA_BOOTSTRAPSERVERS', f['fix'])
        # overridden by env, by a ${VAR:localhost} placeholder, or a standalone Eureka server: not reported
        text = json.dumps(self.d)
        for quiet in ('spring.datasource.url', 'spring.data.redis.host', 'eureka.instance.hostname', 'eureka.client.service-url'):
            self.assertNotIn(quiet, text)

    def test_hardcoded_host_ignores_comments_and_value_defaults(self):
        [f] = self.by_code['HARDCODED_HOST']
        self.assertEqual(f['location'], 'gateway/src/main/java/demo/gateway/RedisConfig.java:6')
        self.assertEqual(f['severity'], 'HIGH')  # the module runs in Compose

    def test_secrets_masked_and_placeholders_ignored(self):
        [f] = self.by_code['CONFIG_SECRET']
        self.assertIn('payment.api-key', f['message'])
        self.assertNotIn('sk_demo', json.dumps(self.d))
        self.assertIn('value hidden (24 chars)', f['evidence'])
        for quiet in ('jwt.secret', 'test-only-password', 'change-me'):
            self.assertNotIn(quiet, json.dumps(self.d))  # ${VAR}, src/test and compose values never printed
        [c] = self.by_code['COMPOSE_SECRET']
        self.assertEqual(c['severity'], 'LOW')
        self.assertIn('POSTGRES_PASSWORD (db)', c['message'])

    def test_transactions(self):
        [f] = self.by_code['TX_REMOTE_CALL']
        self.assertIn('OrderService.placeOrder()', f['message'])
        self.assertIn('paymentClient.charge()', f['message'])
        [m] = self.by_code['TX_MESSAGE_IN_TX']
        self.assertIn('kafkaTemplate.send()', m['message'])
        text = json.dumps(self.d)
        self.assertNotIn('chargeOutside', text)  # propagation NOT_SUPPORTED
        self.assertNotIn('localOnly', text)  # call only in a comment

    def test_gateway_exposure(self):
        [pub] = self.by_code['GATEWAY_SENSITIVE_PUBLIC']
        self.assertIn('PUT /shop/public/stock/{sku}/update', pub['message'])  # StripPrefix=1 restored, public prefix
        [role] = self.by_code['GATEWAY_SENSITIVE_NO_ROLE']
        self.assertIn('POST /shop/orders/{id}/refund', role['message'])
        [own] = self.by_code['GATEWAY_OWNER_ID_IN_PATH']
        self.assertIn('/shop/orders/user/{userId}', own['message'])
        text = json.dumps(self.d)
        for quiet in ('ShopController.delete()', 'ShopController.mine()', 'ShopController.create()'):
            self.assertNotIn(quiet, text)  # @PreAuthorize, X-Username header, not sensitive
        [ghost] = self.by_code['GATEWAY_UNKNOWN_SERVICE']
        self.assertIn('lb://ghost-service', ghost['message'])
        [bypass] = self.by_code['COMPOSE_BYPASSES_GATEWAY']
        self.assertIn('shop (8082:8082)', bypass['message'])
        self.assertNotIn('gateway (', bypass['message'])

    def test_fail_on_threshold(self):
        self.assertEqual(run('audit', AUDIT, '--fail-on', 'high', check=False).returncode, 1)
        self.assertEqual(run('audit', CONTRACTS, '--fail-on', 'low', check=False).returncode, 0)
        self.assertEqual(run('audit', AUDIT, '--fail-on', 'nope', check=False).returncode, 2)

    def test_properties_routes_and_no_auth(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'gw/pom.xml', '<project/>')
            write(d, 'gw/src/main/resources/application.properties',
                  'spring.application.name=gw\n'
                  'spring.cloud.gateway.routes[0].id=acc\n'
                  'spring.cloud.gateway.routes[0].uri=lb://accounts\n'
                  'spring.cloud.gateway.routes[0].predicates[0]=Path=/acc/**\n')
            write(d, 'accounts/pom.xml', '<project/>')
            write(d, 'accounts/src/main/resources/application.properties', 'spring.application.name=accounts\n')
            write(d, 'accounts/src/main/java/a/Api.java',
                  'package a;\n@RestController\n@RequestMapping("/acc")\nclass Api {\n'
                  '    @DeleteMapping("/{id}")\n    public void delete(@PathVariable Long id) {}\n}\n')
            r = jout('audit', d)
            codes = sorted(f['code'] for f in r['findings'])
            self.assertEqual(codes, ['GATEWAY_NO_AUTH', 'GATEWAY_SENSITIVE_PUBLIC'])

    def test_compose_list_and_map_forms(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, 'compose.yaml', 'services:\n  api:\n    build: { context: ./api }\n    environment:\n'
                                     '    - SPRING_DATASOURCE_URL=jdbc:postgresql://db/x  # comment\n')
            write(d, 'api/pom.xml', '<project/>')
            write(d, 'api/Dockerfile', 'FROM x\n')
            write(d, 'api/src/main/resources/application.properties',
                  'spring.datasource.url=jdbc:postgresql://localhost:5432/x\nmy.cache.url=redis://127.0.0.1:6379\n')
            r = jout('audit', d)
            msgs = [f['message'] for f in r['findings']]
            self.assertEqual(len(msgs), 1, msgs)
            self.assertIn('my.cache.url', msgs[0])


class Cli(unittest.TestCase):
    def test_version_and_usage(self):
        self.assertIn('0.4.0', out('version'))
        p = run('nope', check=False)
        self.assertEqual(p.returncode, 2)
        self.assertIn('Usage', p.stderr)
        self.assertIn('audit <dir>', p.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
