"""v0.7.0 tests: `graph` (service dependency graph), `impact` (change impact) and `rca` (root-cause analysis over logs).

Run: python engine/tests/test_impact.py   (or all suites: python -m unittest discover -s engine/tests -p "test_*.py")
Every project and log here is synthetic and written to a temporary folder. Each defect fixture has a corrected twin
that must produce no finding, so the checks are tested for false positives as well as hits.
"""
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_engine import run, write, PLUGIN  # noqa: E402

HAS_JAVAC = shutil.which('javac') is not None
POM = '<project><modelVersion>4.0.0</modelVersion><groupId>demo</groupId><artifactId>{a}</artifactId><version>1</version><dependencies>{d}</dependencies></project>'
WEB = '<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>'
FEIGN = '<dependency><groupId>org.springframework.cloud</groupId><artifactId>spring-cloud-starter-openfeign</artifactId></dependency>'
KAFKA = '<dependency><groupId>org.springframework.kafka</groupId><artifactId>spring-kafka</artifactId></dependency>'
WEBI = ('import org.springframework.web.bind.annotation.*;\nimport org.springframework.cloud.openfeign.FeignClient;\n'
        'import org.springframework.stereotype.Service;\nimport java.math.BigDecimal;\nimport demo.api.*;')


def java(root, module, pkg, name, body, imports=WEBI):
    write(root, f'{module}/src/main/java/{pkg.replace(".", "/")}/{name}.java', f'package {pkg};\n{imports}\n{body}\n')


def system(root, clean=False):
    """order-service → inventory-service ⇄ pricing-service, order ⇢ notification over Kafka, gateway in front."""
    write(root, 'shop-api/pom.xml', POM.format(a='shop-api', d=''))
    for name, body in {
        'Reservation': 'public record Reservation(String sku, int qty, BigDecimal price) {}',
        'ReserveRequest': 'public record ReserveRequest(int qty) {}',
        'OrderView': 'public record OrderView(long id, String status) {}',
        'PlaceOrder': 'public record PlaceOrder(String sku, int qty) {}',
        'OrderPlaced': 'public record OrderPlaced(long id, String sku) {}',
    }.items():
        java(root, 'shop-api', 'demo.api', name, body, 'import java.math.BigDecimal;')

    # order-service
    write(root, 'order-service/pom.xml', POM.format(a='order-service', d=WEB + FEIGN + KAFKA))
    write(root, 'order-service/src/main/resources/application.properties',
          'spring.application.name=order-service\nserver.port=8091\ninventory.url=http://localhost:8092\n'
          f'spring.cloud.openfeign.client.config.default.connect-timeout=500\n'
          f'spring.cloud.openfeign.client.config.default.read-timeout={5000 if clean else 2000}\n'
          + ('spring.cloud.openfeign.circuitbreaker.enabled=true\n' if clean else '')
          + 'order.max-items=10\n')
    java(root, 'order-service', 'demo.order', 'InventoryClient', '''@FeignClient(name = "inventory", url = "${inventory.url}")
public interface InventoryClient {
    @PostMapping("/inv/{sku}/reserve")
    Reservation reserve(@PathVariable("sku") String sku, @RequestBody ReserveRequest request);
}''')
    java(root, 'order-service', 'demo.order', 'OrderService', '''@Service
public class OrderService {
    private final InventoryClient inventory;
    private final org.springframework.kafka.core.KafkaTemplate<String, OrderPlaced> kafka;
    @org.springframework.beans.factory.annotation.Value("${order.max-items}")
    int maxItems;
    public OrderService(InventoryClient inventory, org.springframework.kafka.core.KafkaTemplate<String, OrderPlaced> kafka) {
        this.inventory = inventory; this.kafka = kafka;
    }
    public Reservation place(PlaceOrder order) {
        Reservation r = inventory.reserve(order.sku(), new ReserveRequest(order.qty()));
        kafka.send("order-placed", new OrderPlaced(1L, order.sku()));
        return r;
    }
}''')
    java(root, 'order-service', 'demo.order', 'OrderController', '''@RestController
@RequestMapping("/orders")
public class OrderController {
    private final OrderService orders;
    public OrderController(OrderService orders) { this.orders = orders; }
    @PostMapping
    public Reservation place(@RequestBody PlaceOrder order) { return orders.place(order); }
    @GetMapping("/{id}")
    public OrderView get(@PathVariable("id") long id) { return new OrderView(id, "NEW"); }
}''')

    # inventory-service
    write(root, 'inventory-service/pom.xml', POM.format(a='inventory-service', d=WEB + FEIGN))
    write(root, 'inventory-service/src/main/resources/application.properties',
          'spring.application.name=inventory-service\nserver.port=8092\npricing.url=http://localhost:8093\n'
          f'spring.cloud.openfeign.client.config.default.read-timeout={2000 if clean else 3000}\n'
          'spring.cloud.openfeign.client.config.default.connect-timeout=500\n'
          + ('spring.cloud.openfeign.circuitbreaker.enabled=true\n' if clean else ''))
    java(root, 'inventory-service', 'demo.inventory', 'PricingClient', '''@FeignClient(name = "pricing", url = "${pricing.url}")
public interface PricingClient {
    @GetMapping("/prices/{sku}")
    BigDecimal price(@PathVariable("sku") String sku);
}''')
    java(root, 'inventory-service', 'demo.inventory', 'InventoryController', '''@RestController
@RequestMapping("/inv")
public class InventoryController {
    private final PricingClient pricing;
    public InventoryController(PricingClient pricing) { this.pricing = pricing; }
    @PostMapping("/{sku}/reserve")
    public Reservation reserve(@PathVariable("sku") String sku, @RequestBody ReserveRequest request) {
        return new Reservation(sku, request.qty(), pricing.price(sku));
    }
    @GetMapping("/{sku}/stock")
    public int stock(@PathVariable("sku") String sku) { return 1; }
}''')

    # pricing-service (calls back into inventory unless clean: a synchronous cycle)
    write(root, 'pricing-service/pom.xml', POM.format(a='pricing-service', d=WEB + FEIGN))
    write(root, 'pricing-service/src/main/resources/application.properties',
          'spring.application.name=pricing-service\nserver.port=8093\ninventory.url=http://localhost:8092\n'
          'spring.cloud.openfeign.client.config.default.read-timeout=1000\nspring.cloud.openfeign.client.config.default.connect-timeout=500\n'
          + ('spring.cloud.openfeign.circuitbreaker.enabled=true\n' if clean else ''))
    if not clean:
        java(root, 'pricing-service', 'demo.pricing', 'StockClient', '''@FeignClient(name = "stock", url = "${inventory.url}")
public interface StockClient {
    @GetMapping("/inv/{sku}/stock")
    int stock(@PathVariable("sku") String sku);
}''')
    java(root, 'pricing-service', 'demo.pricing', 'PricingService', '''@Service
public class PricingService {
    ''' + ('''private final StockClient stock;
    public PricingService(StockClient stock) { this.stock = stock; }
    public BigDecimal price(String sku) { return stock.stock(sku) > 0 ? BigDecimal.TEN : BigDecimal.ONE; }''' if not clean else
           '''public BigDecimal price(String sku) { return BigDecimal.TEN; }''') + '''
}''')
    java(root, 'pricing-service', 'demo.pricing', 'PricingController', '''@RestController
public class PricingController {
    private final PricingService prices;
    public PricingController(PricingService prices) { this.prices = prices; }
    @GetMapping("/prices/{sku}")
    public BigDecimal price(@PathVariable("sku") String sku) { return prices.price(sku); }
}''')

    # notification-service consumes order-placed
    write(root, 'notification-service/pom.xml', POM.format(a='notification-service', d=KAFKA))
    write(root, 'notification-service/src/main/resources/application.properties', 'spring.application.name=notification-service\nserver.port=8094\n')
    java(root, 'notification-service', 'demo.notify', 'OrderEvents', '''@Service
public class OrderEvents {
    @org.springframework.kafka.annotation.KafkaListener(topics = "order-placed", groupId = "notify")
    public void on(OrderPlaced event) { }
}''')

    # gateway
    write(root, 'gateway/pom.xml', POM.format(a='gateway', d=''))
    java(root, 'gateway', 'demo.gateway', 'GatewayApplication', '@org.springframework.boot.autoconfigure.SpringBootApplication\npublic class GatewayApplication { }', '')
    target = '/inv/$\\{segment}' if clean else '/stock/$\\{segment}'
    write(root, 'gateway/src/main/resources/application.properties',
          'spring.application.name=gateway\nserver.port=8080\n'
          'spring.cloud.gateway.routes[0].id=orders\nspring.cloud.gateway.routes[0].uri=http://localhost:8091\n'
          'spring.cloud.gateway.routes[0].predicates[0]=Path=/api/orders/**\nspring.cloud.gateway.routes[0].filters[0]=StripPrefix=1\n'
          'spring.cloud.gateway.routes[1].id=stock\nspring.cloud.gateway.routes[1].uri=http://localhost:8092\n'
          'spring.cloud.gateway.routes[1].predicates[0]=Path=/api/stock/**\n'
          f'spring.cloud.gateway.routes[1].filters[0]=RewritePath=/api/stock/(?<segment>.*), {target}\n'
          + ('' if clean else 'spring.cloud.gateway.routes[2].id=ghost\nspring.cloud.gateway.routes[2].uri=lb://ghost-service\n'
                              'spring.cloud.gateway.routes[2].predicates[0]=Path=/ghost/**\n'))


def graph(root, *extra, check=True):
    p = run('graph', root, '--json', *extra, check=check)
    return json.loads(p.stdout), p.returncode


def edges(g):
    return {(e['from'], e['to'], e['kind']) for e in g['edges']}


def codes(g):
    return [f['code'] for f in g['findings']]


@unittest.skipUnless(HAS_JAVAC, 'needs a JDK (javac)')
class Graph(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.bad = pathlib.Path(cls.tmp.name, 'bad')
        cls.good = pathlib.Path(cls.tmp.name, 'good')
        system(cls.bad)
        system(cls.good, clean=True)
        cls.g, cls.rc = graph(cls.bad)
        cls.clean, _ = graph(cls.good)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_services_and_libraries(self):
        names = {s['name'] for s in self.g['services']}
        self.assertEqual(names, {'order-service', 'inventory-service', 'pricing-service', 'notification-service', 'gateway'})
        self.assertNotIn('shop-api', names)   # a DTO library is not a service

    def test_edges_of_every_kind(self):
        e = edges(self.g)
        for want in [('order-service', 'inventory-service', 'http'), ('inventory-service', 'pricing-service', 'http'),
                     ('pricing-service', 'inventory-service', 'http'), ('order-service', 'notification-service', 'kafka'),
                     ('gateway', 'order-service', 'gateway'), ('gateway', 'inventory-service', 'gateway')]:
            self.assertIn(want, e)
        http = next(x for x in self.g['edges'] if x['from'] == 'order-service' and x['kind'] == 'http')
        self.assertEqual(http['operations'], ['POST /inv/{sku}/reserve'])
        self.assertIn('read 2000 ms', http['resilience']['timeout'])

    def test_findings(self):
        c = codes(self.g)
        self.assertIn('SYNC_CYCLE', c)
        self.assertIn('TIMEOUT_BUDGET', c)
        self.assertIn('GATEWAY_ROUTE_NO_ENDPOINT', c)
        self.assertIn('CALL_WITHOUT_CIRCUIT_BREAKER', c)
        budget = next(f for f in self.g['findings'] if f['code'] == 'TIMEOUT_BUDGET')
        self.assertEqual(budget['location'], 'order-service → inventory-service → pricing-service')
        route = next(f for f in self.g['findings'] if f['code'] == 'GATEWAY_ROUTE_NO_ENDPOINT')
        self.assertIn('/stock', route['message'])
        cycle = next(f for f in self.g['findings'] if f['code'] == 'SYNC_CYCLE')
        self.assertIn('inventory-service', cycle['message'])
        self.assertIn('pricing-service', cycle['message'])

    def test_unresolved_is_listed_not_guessed(self):
        self.assertTrue(any('ghost' in u for u in self.g['unresolved']))
        self.assertFalse(any(s['name'].startswith('ghost') for s in self.g['services']))

    def test_clean_twin_has_no_findings(self):
        self.assertEqual(self.clean['findings'], [], json.dumps(self.clean['findings'], indent=1))
        self.assertEqual(self.clean['unresolved'], [])
        self.assertIn(('gateway', 'inventory-service', 'gateway'), edges(self.clean))

    def test_mermaid_and_fail_on(self):
        m = run('graph', self.bad, '--format', 'mermaid').stdout
        self.assertTrue(m.startswith('flowchart LR'))
        self.assertIn('order_service -.->', m)   # asynchronous edge drawn dashed
        self.assertIn('order_service -->', m)
        self.assertEqual(run('graph', self.bad, '--fail-on', 'medium', check=False).returncode, 1)
        self.assertEqual(run('graph', self.good, '--fail-on', 'low', check=False).returncode, 0)

    def test_text_output(self):
        t = run('graph', self.bad).stdout
        self.assertIn('UNRESOLVED (not guessed)', t)
        self.assertIn('order-service ⇢ notification-service', t)


def impact(root, *extra, check=True):
    p = run('impact', root, '--json', *extra, check=check)
    return json.loads(p.stdout), p.returncode


def change(report, code):
    hits = [c for c in report['changes'] if c['code'] == code]
    if not hits:
        raise AssertionError(f'{code} not in {json.dumps(report["changes"], indent=1)}')
    return hits[0]


def edit(root, rel, old, new):
    p = pathlib.Path(root, rel)
    text = p.read_text(encoding='utf-8')
    assert old in text, (rel, old)
    p.write_text(text.replace(old, new), encoding='utf-8')


@unittest.skipUnless(HAS_JAVAC, 'needs a JDK (javac)')
class Impact(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name, 'base')
        self.cur = pathlib.Path(self.tmp.name, 'cur')
        system(self.base, clean=True)
        system(self.cur, clean=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_identical_trees_have_no_changes(self):
        r, code = impact(self.cur, '--base', self.base, '--fail-on', 'breaking')
        self.assertEqual(code, 0)
        self.assertEqual(r['changes'], [])
        self.assertEqual(r['affectedServices'], {})

    def test_removed_response_field_reaches_the_caller(self):
        edit(self.cur, 'shop-api/src/main/java/demo/api/Reservation.java', ', BigDecimal price)', ')')
        r, code = impact(self.cur, '--base', self.base, '--fail-on', 'breaking', check=False)
        self.assertEqual(code, 1)
        c = change(r, 'FIELD_REMOVED')
        self.assertEqual(c['class'], 'BREAKING')
        self.assertTrue(any(a.startswith('order-service via InventoryClient.reserve()') for a in c['affected']))
        self.assertIn('order-service', r['affectedServices'])

    def test_moved_endpoint_and_added_required_parameter(self):
        edit(self.cur, 'inventory-service/src/main/java/demo/inventory/InventoryController.java', '@PostMapping("/{sku}/reserve")', '@PostMapping("/{sku}/reservations")')
        edit(self.cur, 'pricing-service/src/main/java/demo/pricing/PricingController.java',
             'price(@PathVariable("sku") String sku)', 'price(@PathVariable("sku") String sku, @RequestParam("currency") String currency)')
        r, _ = impact(self.cur, '--base', self.base)
        moved = change(r, 'ENDPOINT_REMOVED')
        self.assertEqual(moved['class'], 'BREAKING')
        self.assertIn('moved to /inv/{}/reservations', moved['message'])
        self.assertTrue(any(a.startswith('order-service') for a in moved['affected']))
        param = change(r, 'REQUIRED_PARAMETER_ADDED')
        self.assertEqual(param['class'], 'BREAKING')
        self.assertTrue(any(a.startswith('inventory-service') for a in param['affected']))

    def test_renamed_topic_and_removed_config_key(self):
        edit(self.cur, 'order-service/src/main/java/demo/order/OrderService.java', 'kafka.send("order-placed"', 'kafka.send("orders-placed"')
        edit(self.cur, 'order-service/src/main/resources/application.properties', 'order.max-items=10\n', '')
        r, _ = impact(self.cur, '--base', self.base)
        gone = change(r, 'DEPENDENCY_REMOVED')
        self.assertEqual(gone['class'], 'BREAKING')
        self.assertIn('notification-service', gone['location'])
        key = change(r, 'CONFIG_KEY_REMOVED')
        self.assertEqual(key['class'], 'BREAKING')
        self.assertTrue(any('OrderService.java' in a for a in key['affected']))

    def test_compatible_additions(self):
        edit(self.cur, 'shop-api/src/main/java/demo/api/OrderView.java', 'String status)', 'String status, String note)')
        r, code = impact(self.cur, '--base', self.base, '--fail-on', 'breaking', check=False)
        self.assertEqual(code, 0)
        self.assertEqual(change(r, 'FIELD_ADDED')['class'], 'COMPATIBLE')

    def test_changed_method_propagates_across_services(self):
        r, _ = impact(self.cur, '--changed', 'PricingService.price')
        self.assertEqual(set(r['affectedServices']), {'pricing-service', 'inventory-service', 'order-service', 'notification-service'})
        self.assertTrue(any('PricingController.price() [GET /prices/{}]' in p and 'order-service OrderController.place() [POST /orders]' in p for p in r['impactPaths']),
                        json.dumps(r['impactPaths'], indent=1))

    def test_changed_topic_and_unknown_item(self):
        r, _ = impact(self.cur, '--changed', 'topic:order-placed,NoSuchType')
        self.assertIn('notification-service', r['affectedServices'])
        self.assertTrue(any('NoSuchType' in n for n in r['notes']))

    def test_needs_base_or_changed(self):
        p = run('impact', self.cur, check=False)
        self.assertEqual(p.returncode, 2)


DEMO_LOGS = PLUGIN / 'examples' / 'demo'


def rca(root, *extra):
    return json.loads(run('rca', root, '--json', *extra).stdout)


def leading(incident):
    return [h for h in incident['hypotheses'] if h['label'] == 'LEADING']


class RootCauseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_chain_database_pool_behind_two_timeouts(self):
        r = rca(DEMO_LOGS)
        self.assertEqual(len(r['incidents']), 1)
        i = r['incidents'][0]
        lead = leading(i)
        self.assertEqual([h['service'] for h in lead], ['account-service'])
        self.assertIn('DB_POOL_EXHAUSTED', ' '.join(lead[0]['supporting']))
        self.assertTrue(lead[0]['toConfirm'])
        self.assertIn({'from': 'order-service', 'to': 'payment-service'}, [{'from': l['from'], 'to': l['to']} for l in i['links']])
        self.assertTrue(any('repeated attempts' in d for d in i['duplicates']))
        text = json.dumps(r)
        for secret in ['example-secret', '4111 1111', 'eyJhbGci', 'user@example.test']:
            self.assertNotIn(secret, text)
        self.assertNotIn('[REDACTED]]', text)
        self.assertNotIn('confirmed root cause', run('rca', DEMO_LOGS).stdout.lower())

    def test_feign_reference_links_caller_to_oracle_deadlock(self):
        write(self.root, 'order-service/app.log',
              '2026-12-01T10:00:00.400Z ERROR traceId=trace-0001 feign.FeignException$ServiceUnavailable: [503 Service Unavailable] during [GET] to '
              '[http://inventory-service/inv/1] [InventoryClient#get(String)]: [busy]\n    at demo.order.OrderService.place(OrderService.java:10)\n')
        write(self.root, 'inventory-service/app.log',
              '2026-12-01T10:00:00.100Z ERROR traceId=trace-0001 org.springframework.dao.CannotAcquireLockException: could not execute statement\n'
              '    at demo.inventory.StockRepository.save(StockRepository.java:5)\n'
              'Caused by: java.sql.SQLException: ORA-00060: deadlock detected while waiting for resource\n')
        i = rca(self.root)['incidents'][0]
        self.assertEqual([h['service'] for h in leading(i)], ['inventory-service'])
        self.assertIn('Oracle', i['evidenceStrategies'])
        self.assertIn('OpenFeign', i['evidenceStrategies'])
        ev = {e['service']: e for e in i['events']}
        self.assertEqual(ev['inventory-service']['signature'], 'DB_LOCK')
        self.assertEqual(ev['order-service']['target'], 'inventory-service')
        self.assertTrue(any('consistent with inventory-service failing first' in t for t in i['timing']))

    def test_clock_skew_when_answer_precedes_the_failure(self):
        write(self.root, 'order-service/app.log',
              '2026-12-01T10:00:00.000Z ERROR traceId=trace-0002 feign.FeignException$InternalServerError: [500 Internal Server Error] during [POST] to '
              '[http://payment-service/pay] [PaymentClient#pay(String)]: []\n')
        write(self.root, 'payment-service/app.log',
              '2026-12-01T10:00:03.000Z ERROR traceId=trace-0002 java.lang.IllegalStateException: ledger closed\n    at demo.pay.Ledger.post(Ledger.java:9)\n')
        i = rca(self.root)['incidents'][0]
        self.assertTrue(any('clock skew' in t for t in i['timing']), i['timing'])
        self.assertEqual([h['service'] for h in leading(i)], ['payment-service'])

    def test_without_ids_only_time_window_and_no_leading(self):
        write(self.root, 'a-service/app.log', '2026-12-01T10:00:00Z ERROR java.lang.NullPointerException: x\n    at demo.A.run(A.java:3)\n')
        write(self.root, 'b-service/app.log', '2026-12-01T10:00:05Z ERROR java.net.SocketTimeoutException: Read timed out\n    at demo.B.call(B.java:4)\n')
        i = rca(self.root)['incidents'][0]
        self.assertIn('time window only', i['basis'])
        self.assertEqual(leading(i), [])
        self.assertTrue(any('grouped only because' in m for m in i['missingEvidence']))

    def test_async_thread_span_and_correlation_id(self):
        write(self.root, 'billing/app.log',
              '2026-12-01T10:00:00.000Z ERROR 4242 --- [billing] [task-3] d.b.InvoiceJob : failed correlationId=c-77 [0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331]\n'
              'java.lang.OutOfMemoryError: Java heap space\n    at demo.billing.InvoiceJob.run(InvoiceJob.java:12)\n')
        i = rca(self.root)['incidents'][0]
        self.assertIn('correlation id', i['basis'])
        self.assertTrue(any('asynchronous threads' in t and 'task-3' in t for t in i['timing']), i['timing'])
        self.assertTrue(any('span id' in t for t in i['timing']))
        self.assertTrue(any('set by the application' in m for m in i['missingEvidence']))
        self.assertEqual(i['events'][0]['category'], 'JVM_RESOURCE')
        self.assertIn('JVM', i['evidenceStrategies'])

    def test_info_only_logs_have_no_incident(self):
        write(self.root, 'svc/app.log', '2026-12-01T10:00:00Z INFO traceId=trace-0009 started\n2026-12-01T10:00:01Z WARN traceId=trace-0009 slow request\n')
        r = rca(self.root)
        self.assertEqual(r['incidents'], [])
        self.assertIn('No error incidents', run('rca', self.root).stdout)

    def test_trace_filter(self):
        r = rca(DEMO_LOGS, '--trace', 'nope')
        self.assertEqual(r['incidents'], [])

    @unittest.skipUnless(HAS_JAVAC, 'needs a JDK (javac)')
    def test_project_graph_supplies_the_unnamed_downstream(self):
        project = pathlib.Path(self.tmp.name, 'project')
        system(project)
        logs = pathlib.Path(self.tmp.name, 'logs')
        write(logs, 'order-service/app.log', '2026-12-01T10:00:02Z ERROR traceId=trace-0005 feign.RetryableException: Read timed out\n'
                                            'Caused by: java.net.SocketTimeoutException: Read timed out\n')
        write(logs, 'inventory-service/app.log', '2026-12-01T10:00:00Z ERROR traceId=trace-0005 java.sql.SQLTransientConnectionException: HikariPool-1 - Connection is not available, request timed out after 30000ms.\n')
        i = rca(logs, '--project', project)['incidents'][0]
        self.assertEqual([h['service'] for h in leading(i)], ['inventory-service'])
        self.assertTrue(any(l['from'] == 'order-service' and l['to'] == 'inventory-service' for l in i['links']))
        self.assertTrue(any('read 2000 ms' in s for s in i['resilience']), i['resilience'])


if __name__ == '__main__':
    unittest.main()
