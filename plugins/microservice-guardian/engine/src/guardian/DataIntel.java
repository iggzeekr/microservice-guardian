package guardian;

import com.sun.source.tree.ExpressionTree;
import com.sun.source.tree.IdentifierTree;
import com.sun.source.tree.MemberSelectTree;
import com.sun.source.tree.NewClassTree;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.lang.model.element.Modifier;

/**
 * Spring data and messaging checks over a {@link JavaIndex}: JPA/Hibernate mappings, transactions and locking, the
 * database schema in SQL scripts, Spring cache usage, and Kafka / RabbitMQ / Spring Cloud Stream producers and consumers.
 * Each finding is a DEFECT (decided from the code and configuration alone) or a RISK (depends on runtime data, load or
 * infrastructure the scan cannot see). Nothing is executed.
 */
final class DataIntel {
    enum Sev { HIGH, MEDIUM, LOW }

    record Finding(Sev sev, String kind, String area, String code, String where, String message, String evidence, String fix) {}

    static final Set<String> PROXY_ANNS = Set.of("Transactional", "Cacheable", "CachePut", "CacheEvict", "Caching", "Async", "Retryable");
    static final Set<String> REPO_BASES = Set.of("Repository", "CrudRepository", "ListCrudRepository", "PagingAndSortingRepository", "ListPagingAndSortingRepository",
            "JpaRepository", "JpaSpecificationExecutor", "QuerydslPredicateExecutor", "MongoRepository", "R2dbcRepository", "ReactiveCrudRepository");
    static final Pattern REPO_READ = Pattern.compile("^(find|get|read|query|search|stream|count|exists)\\w*");
    static final Pattern REPO_WRITE = Pattern.compile("^(save|saveAll|saveAndFlush|saveAllAndFlush|delete|deleteAll|deleteById|deleteAllById|deleteInBatch|deleteAllInBatch|persist|merge|insert|update)\\w*");
    static final Pattern NUMERIC_STATE = Pattern.compile("(?i).*(balance|amount|quantity|qty|stock|count|total|available|reserved|credit|debit|seats|inventory|points).*");
    static final Set<String> NUMERIC_TYPES = Set.of("BigDecimal", "BigInteger", "int", "long", "double", "float", "short", "Integer", "Long", "Double", "Float", "Short");
    static final Pattern IDEMPOTENCY = Pattern.compile("(?i).*(idempot|dedup|processed|alreadyhandled|alreadyprocessed|existsby|inbox|eventid|messageid|isduplicate|seen).*");
    static final Pattern COMPENSATION = Pattern.compile("(?i).*(cancel|compensat|refund|release|rollback|revert|undo|void|unreserve|reverse).*");
    static final Pattern MUTATING = Pattern.compile("(?i)^(create|process|reserve|charge|debit|credit|pay|book|allocate|deduct|withdraw|deposit|transfer|confirm|ship|place|submit|capture|decrease|increase|update|save|register|add|remove|delete)\\w*");
    static final Set<String> KNOWN_CHECKED = Set.of("Exception", "IOException", "SQLException", "InterruptedException", "TimeoutException", "ExecutionException",
            "URISyntaxException", "GeneralSecurityException", "ClassNotFoundException", "CloneNotSupportedException", "FileNotFoundException", "ParseException",
            "MessagingException", "JMSException", "ReflectiveOperationException", "NoSuchMethodException", "InstantiationException", "IllegalAccessException");
    static final Set<String> KNOWN_UNCHECKED = Set.of("RuntimeException", "IllegalArgumentException", "IllegalStateException", "NullPointerException",
            "UnsupportedOperationException", "DataAccessException", "EntityNotFoundException", "ResponseStatusException", "ErrorResponseException",
            "NoSuchElementException", "ArithmeticException", "IndexOutOfBoundsException", "ConcurrentModificationException", "UncheckedIOException");

    private final JavaIndex ix;
    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> notes = new LinkedHashSet<>();
    private final Map<String, String> allIdentifiers = new HashMap<>();   // lower-case identifier -> location (for presence checks)
    private final Set<String> allStrings = new HashSet<>();
    private final Map<JavaIndex.Method, Boolean> txMemo = new HashMap<>(), lockMemo = new HashMap<>();
    private final Set<String> reported = new HashSet<>();

    private DataIntel(JavaIndex ix) { this.ix = ix; }

    static DataIntel analyze(JavaIndex ix) {
        DataIntel d = new DataIntel(ix);
        d.collectPresence();
        d.jpa();
        d.schema();
        d.transactions();
        d.enablement();
        d.cache();
        d.messaging();
        d.findings.sort((a, b) -> a.sev() != b.sev() ? a.sev().compareTo(b.sev()) : a.where().compareTo(b.where()));
        return d;
    }

    List<Finding> findings() { return findings; }
    Set<String> notes() { return notes; }

    private void add(Sev s, String kind, String area, String code, String where, String message, String evidence, String fix) {
        if (reported.add(code + "|" + where + "|" + message)) findings.add(new Finding(s, kind, area, code, where, message, evidence, fix));
    }

    private void collectPresence() {
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            allIdentifiers.putIfAbsent(t.name.toLowerCase(Locale.ROOT), t.loc());
            for (String a : t.anns.keySet()) allIdentifiers.putIfAbsent(a.toLowerCase(Locale.ROOT), t.loc());
            for (JavaIndex.Method m : t.methods) {
                allIdentifiers.putIfAbsent(m.name.toLowerCase(Locale.ROOT), m.loc());
                for (String a : m.anns.keySet()) allIdentifiers.putIfAbsent(a.toLowerCase(Locale.ROOT), m.loc());
                for (String i : m.identifiers) allIdentifiers.putIfAbsent(i.toLowerCase(Locale.ROOT), m.loc());
                for (String n : m.newTypes) allIdentifiers.putIfAbsent(n.toLowerCase(Locale.ROOT), m.loc());
                for (JavaIndex.Call c : m.calls) for (ExpressionTree a : c.args) { String s = ix.string(a, t); if (s != null) allStrings.add(s); }
            }
            for (JavaIndex.Field f : t.fields) {
                allIdentifiers.putIfAbsent(f.name.toLowerCase(Locale.ROOT), t.file + ":" + f.line);
                allIdentifiers.putIfAbsent(JavaIndex.stripGenerics(f.type).toLowerCase(Locale.ROOT), t.file + ":" + f.line);
                String s = f.init == null ? null : ix.string(f.init, t);
                if (s != null) allStrings.add(s);
            }
        }
    }

    private String present(String... ids) {
        for (String id : ids) { String w = allIdentifiers.get(id.toLowerCase(Locale.ROOT)); if (w != null) return w; }
        return null;
    }

    private boolean anyConfig(String... keyFragments) {
        for (JavaIndex.ModuleConfig c : ix.configs.values()) for (Map.Entry<String, String> e : c.props.entrySet()) {
            String k = Claims.canonicalKey(e.getKey()), v = e.getValue() == null ? "" : e.getValue().toLowerCase(Locale.ROOT);
            for (String f : keyFragments) if (k.contains(Claims.canonicalKey(f)) || v.contains(f.toLowerCase(Locale.ROOT))) return true;
        }
        return false;
    }

    private String config(Path module, String key) {
        JavaIndex.ModuleConfig c = ix.configs.get(module);
        return c == null ? null : c.get(key);
    }

    // ------------------------------------------------------------------ JPA model helpers

    private boolean isEntity(JavaIndex.Type t) { return t != null && t.ann("Entity") != null; }

    private List<JavaIndex.Field> persistentFields(JavaIndex.Type t) {
        List<JavaIndex.Field> r = new ArrayList<>();
        Set<JavaIndex.Type> seen = new HashSet<>();
        for (JavaIndex.Type x = t; x != null && seen.add(x); x = x.superclass == null ? null : ix.type(x.superclass, x.module)) {
            if (x != t && x.ann("MappedSuperclass") == null && x.ann("Entity") == null) break;
            for (JavaIndex.Field f : x.fields) if (!f.isStatic && !f.isTransient && f.ann("Transient") == null) r.add(f);
        }
        return r;
    }

    private static String assoc(JavaIndex.Field f) {
        for (String a : List.of("OneToMany", "ManyToMany", "ManyToOne", "OneToOne")) if (f.ann(a) != null) return a;
        return null;
    }

    private static String fetch(JavaIndex.Field f) {
        String a = assoc(f);
        if (a == null) return null;
        JavaIndex.Ann ann = f.ann(a);
        if (ann.has("fetch")) return JavaIndex.enums(ann.args().get("fetch"));
        return a.equals("OneToMany") || a.equals("ManyToMany") ? "LAZY(default)" : "EAGER(default)";
    }

    private static boolean lazy(JavaIndex.Field f) { String x = fetch(f); return x != null && x.startsWith("LAZY"); }

    private static String cap(String s) { return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1); }

    private static boolean isGetterOf(String method, JavaIndex.Field f) {
        return method.equals("get" + cap(f.name)) || method.equals("is" + cap(f.name)) || method.equals(f.name);
    }

    /** Would Jackson serialize this field? Public getter, Lombok getters, or a public field; not @JsonIgnore'd. */
    private static boolean serialized(JavaIndex.Type owner, JavaIndex.Field f) {
        if (f.ann("JsonIgnore") != null || f.ann("JsonBackReference") != null) return false;
        if (owner.ann("JsonIgnoreProperties") != null && owner.ann("JsonIgnoreProperties").args().values().stream().anyMatch(e -> e.toString().contains("\"" + f.name + "\""))) return false;
        if (owner.ann("Getter") != null || owner.ann("Data") != null || owner.ann("Value") != null || f.ann("Getter") != null || f.ann("JsonProperty") != null) return true;
        if (owner.kind.equals("record")) return true;
        for (JavaIndex.Method m : owner.methods) if (m.isPublic() && m.params.isEmpty() && (m.name.equals("get" + cap(f.name)) || m.name.equals("is" + cap(f.name)))) return true;
        return false;
    }

    private JavaIndex.Type target(JavaIndex.Field f, JavaIndex.Type owner) {
        String el = f.elementType;
        if (el != null && f.type.startsWith("Map")) el = JavaIndex.elementOfText(f.type.replaceFirst("^Map<[^,]+,", "List<"));
        return el == null ? null : ix.type(el, owner.module);
    }

    // ------------------------------------------------------------------ JPA mapping and usage

    private void jpa() {
        int entities = 0;
        Map<String, JavaIndex.Method> lockMethods = lockingRepositoryMethods();
        for (JavaIndex.Type t : ix.types) {
            if (t.test || !isEntity(t)) continue;
            entities++;
            for (JavaIndex.Field f : persistentFields(t)) {
                String a = assoc(f);
                if (a == null) continue;
                JavaIndex.Ann ann = f.ann(a);
                String where = t.file + ":" + f.line;
                JavaIndex.Type target = target(f, t);
                // mappedBy must name a field of the target entity
                if (ann.has("mappedBy") && target != null && isEntity(target)) {
                    String mb = ix.string(ann.args().get("mappedBy"), t);
                    if (mb != null && persistentFields(target).stream().noneMatch(x -> x.name.equals(mb)))
                        add(Sev.HIGH, "DEFECT", "JPA", "JPA_MAPPEDBY_UNKNOWN", where, t.name + "." + f.name + " has mappedBy=\"" + mb + "\" but " + target.name + " has no field " + mb,
                                "@" + a + "(mappedBy = \"" + mb + "\") -> " + target.loc(), "name the field of " + target.name + " that owns the relationship; Hibernate fails at startup otherwise");
                }
                String cascade = ann.has("cascade") ? JavaIndex.enums(ann.args().get("cascade")) : "";
                if ((a.equals("ManyToMany") || a.equals("ManyToOne")) && (cascade.contains("ALL") || cascade.contains("REMOVE")))
                    add(Sev.HIGH, "RISK", "JPA", "JPA_CASCADE_REMOVE_SHARED", where, t.name + "." + f.name + " is @" + a + " with cascade " + cascade
                            + ": removing one " + t.name + " deletes a " + (target == null ? f.elementType : target.name) + " that other rows still reference",
                            "@" + a + "(cascade = " + cascade + ")", "cascade only PERSIST/MERGE on shared (many-side) associations, or none");
                boolean orphan = ann.has("orphanRemoval") && JavaIndex.enums(ann.args().get("orphanRemoval")).equals("true");
                if (orphan && JavaIndex.CONTAINERS.contains(JavaIndex.stripGenerics(f.type))) {
                    for (JavaIndex.Method m : t.methods) {
                        if (m.constructor) continue;
                        for (String[] as : m.assignments) if (as[0].equals(f.name) || as[0].equals("this." + f.name))
                            add(Sev.MEDIUM, "DEFECT", "JPA", "JPA_ORPHAN_COLLECTION_REPLACED", t.file + ":" + as[2], t.name + "." + m.name + "() replaces the orphanRemoval collection " + f.name
                                    + ": Hibernate throws \"A collection with cascade=all-delete-orphan was no longer referenced\" on flush",
                                    as[0] + " = …", "clear() the existing collection and addAll() the new elements instead of assigning a new one");
                    }
                }
                if ((a.equals("ManyToOne") || a.equals("OneToOne")) && fetch(f).equals("EAGER(default)") && !ann.has("mappedBy"))
                    add(Sev.LOW, "RISK", "JPA", "JPA_EAGER_TO_ONE", where, t.name + "." + f.name + " is @" + a + " with the default EAGER fetch: every query for " + t.name
                            + " also loads it, one extra select per row unless the query joins it", "@" + a + " without fetch", "fetch = FetchType.LAZY, and JOIN FETCH where it is needed");
            }
        }
        if (entities == 0) return;
        // usage: lazy associations in loops, queries in loops, entities returned by controllers
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            boolean controller = t.ann("RestController") != null || t.ann("Controller") != null;
            for (JavaIndex.Method m : t.methods) {
                boolean fetchJoined = usesFetchPlan(m);
                for (JavaIndex.Call c : m.calls) {
                    if (c.loopDepth == 0) continue;
                    String rootType = c.receiverRoot == null ? null : m.loopVars.get(c.receiverRoot);
                    JavaIndex.Type e = rootType == null ? null : ix.type(rootType, t.module);
                    if (isEntity(e) && c.receiver != null && c.receiver.equals(c.receiverRoot)) {
                        for (JavaIndex.Field f : persistentFields(e)) {
                            if (assoc(f) == null || !lazy(f) || !isGetterOf(c.name, f)) continue;
                            if (f.ann("BatchSize") != null || f.ann("Fetch") != null || e.ann("BatchSize") != null) continue;
                            if (fetchJoined) { notes.add(m.loc() + ": lazy access in a loop, but the method uses a repository method with @EntityGraph or JOIN FETCH; not reported"); continue; }
                            add(Sev.MEDIUM, "RISK", "JPA", "JPA_N_PLUS_ONE", t.file + ":" + c.line, t.name + "." + m.name + "() reads the lazy association " + e.name + "." + f.name
                                    + " once per " + e.name + " in a loop: one extra query per element (N+1)", c.receiver + "." + c.name + "() inside a loop over " + e.name,
                                    "load it with JOIN FETCH or @EntityGraph in the query that returns the list, or @BatchSize on the association");
                        }
                    }
                    String rt = JavaIndex.receiverType(m, c);
                    if (rt != null && isRepository(rt, t.module)) {
                        boolean read = REPO_READ.matcher(c.name).matches(), write = REPO_WRITE.matcher(c.name).matches();
                        if (read) add(Sev.MEDIUM, "RISK", "JPA", "JPA_QUERY_IN_LOOP", t.file + ":" + c.line, t.name + "." + m.name + "() calls " + rt + "." + c.name + "() inside a loop: one query per element",
                                c.receiver + "." + c.name + "(…) in a loop", "query once for all ids (findAllById, an IN query or a join) and look the results up in a map");
                        else if (write) add(Sev.LOW, "RISK", "JPA", "JPA_WRITE_IN_LOOP", t.file + ":" + c.line, t.name + "." + m.name + "() calls " + rt + "." + c.name + "() inside a loop",
                                c.receiver + "." + c.name + "(…) in a loop", "collect the entities and use saveAll/deleteAllInBatch, with hibernate.jdbc.batch_size set");
                    }
                }
                if (controller && (m.ann("GetMapping") != null || m.ann("RequestMapping") != null || m.ann("PostMapping") != null || m.ann("PutMapping") != null || m.ann("PatchMapping") != null)) {
                    JavaIndex.Type e = m.returnElementType == null ? null : ix.type(m.returnElementType, t.module);
                    if (isEntity(e)) entityInApi(t, m, e);
                }
            }
        }
        // lock and lost-update checks need the transaction model
        for (JavaIndex.Type t : ix.types) {
            if (t.test || !ix.isBean(t)) continue;
            for (JavaIndex.Method m : t.methods) {
                for (JavaIndex.Call c : m.calls) {
                    String rt = JavaIndex.receiverType(m, c);
                    JavaIndex.Method lm = rt == null ? null : lockMethods.get(rt + "." + c.name);
                    if (lm == null || effectiveTx(m)) continue;
                    add(Sev.HIGH, "RISK", "JPA", "JPA_LOCK_WITHOUT_TRANSACTION", t.file + ":" + c.line, t.name + "." + m.name + "() calls " + rt + "." + c.name + "() (@Lock "
                            + JavaIndex.enums(lm.ann("Lock").args().get("value")) + ") without a surrounding transaction: the lock is released when the repository call returns, so the update that follows is not protected",
                            lm.loc() + " @Lock; no @Transactional on " + m.name + "() or on all of its callers in " + t.name, "make the calling method @Transactional so the lock is held until commit");
                }
            }
        }
        lostUpdates(lockMethods);
    }

    private boolean usesFetchPlan(JavaIndex.Method m) {
        for (JavaIndex.Call c : m.calls) {
            String rt = JavaIndex.receiverType(m, c);
            JavaIndex.Type repo = rt == null ? null : ix.type(rt, m.owner.module);
            if (repo == null) continue;
            for (JavaIndex.Method rm : repo.methods(c.name)) {
                if (rm.ann("EntityGraph") != null) return true;
                JavaIndex.Ann q = rm.ann("Query");
                String qs = q == null ? null : ix.string(q.args().get("value"), repo);
                if (qs != null && qs.toLowerCase(Locale.ROOT).contains("fetch")) return true;
            }
        }
        return false;
    }

    private void entityInApi(JavaIndex.Type controller, JavaIndex.Method m, JavaIndex.Type e) {
        String osiv = config(controller.module, "spring.jpa.open-in-view");
        boolean closed = "false".equalsIgnoreCase(osiv);
        for (JavaIndex.Field f : persistentFields(e)) {
            String a = assoc(f);
            if (a == null || !serialized(e, f)) continue;
            JavaIndex.Type target = target(f, e);
            if (isEntity(target)) {
                for (JavaIndex.Field back : persistentFields(target)) {
                    if (assoc(back) == null || !e.name.equals(back.elementType) || !serialized(target, back)) continue;
                    add(Sev.HIGH, "DEFECT", "JPA", "JPA_JSON_CYCLE", controller.file + ":" + m.line, controller.name + "." + m.name + "() returns " + e.name + ", whose " + f.name
                            + " points to " + target.name + " and back through " + target.name + "." + back.name + ": Jackson recurses until it fails",
                            e.loc() + " ↔ " + target.loc(), "return a DTO, or break the cycle with @JsonIgnore / @JsonManagedReference + @JsonBackReference");
                }
            }
            if (!lazy(f)) continue;
            if (closed) add(Sev.MEDIUM, "RISK", "JPA", "JPA_LAZY_SERIALIZATION", controller.file + ":" + m.line, controller.name + "." + m.name + "() returns the entity " + e.name
                    + " with the lazy association " + f.name + ", and spring.jpa.open-in-view=false: serializing it after the transaction throws LazyInitializationException",
                    "open-in-view=false (" + ix.configs.get(controller.module).where.getOrDefault(Claims.canonicalKey("spring.jpa.open-in-view"), "config") + "); " + e.loc(),
                    "map to a DTO inside the transaction, or fetch the association before returning");
            else add(Sev.LOW, "RISK", "JPA", "JPA_ENTITY_IN_API", controller.file + ":" + m.line, controller.name + "." + m.name + "() returns the entity " + e.name
                    + " with the lazy association " + f.name + ": it is loaded during JSON serialization (open-in-view), one query per association, and the API is tied to the table layout",
                    e.loc(), "return a DTO; set spring.jpa.open-in-view=false once nothing relies on it");
        }
    }

    private Map<String, JavaIndex.Method> lockingRepositoryMethods() {
        Map<String, JavaIndex.Method> r = new HashMap<>();
        for (JavaIndex.Type t : ix.types) for (JavaIndex.Method m : t.methods) if (m.ann("Lock") != null) r.put(t.name + "." + m.name, m);
        return r;
    }

    private boolean isRepository(String simple, Path module) {
        JavaIndex.Type t = ix.type(simple, module);
        if (t == null) return simple.endsWith("Repository") || simple.endsWith("Repo");
        if (t.ann("Repository") != null) return true;
        for (String b : REPO_BASES) if (ix.extendsOrImplements(t, b, 0)) return true;
        return false;
    }

    /** Numeric state changed on an entity without @Version, in a method that runs under no pessimistic lock. */
    private void lostUpdates(Map<String, JavaIndex.Method> lockMethods) {
        for (JavaIndex.Type e : ix.types) {
            if (e.test || !isEntity(e)) continue;
            boolean versioned = persistentFields(e).stream().anyMatch(f -> f.ann("Version") != null);
            if (versioned) continue;
            Set<String> mutators = new HashSet<>();
            for (JavaIndex.Field f : persistentFields(e)) {
                if (!NUMERIC_TYPES.contains(JavaIndex.stripGenerics(f.type)) || !NUMERIC_STATE.matcher(f.name).matches()) continue;
                mutators.add("set" + cap(f.name));
                for (JavaIndex.Method m : e.methods) for (String[] as : m.assignments) if (!m.constructor && (as[0].equals(f.name) || as[0].equals("this." + f.name))) mutators.add(m.name);
            }
            if (mutators.isEmpty()) continue;
            for (JavaIndex.Type t : ix.types) {
                if (t.test || !ix.isBean(t)) continue;
                for (JavaIndex.Method m : t.methods) for (JavaIndex.Call c : m.calls) {
                    if (!mutators.contains(c.name)) continue;
                    String rt = JavaIndex.receiverType(m, c);
                    if (!e.name.equals(rt) || underLock(m, lockMethods, new HashSet<>())) continue;
                    add(Sev.LOW, "RISK", "JPA", "JPA_LOST_UPDATE", t.file + ":" + c.line, t.name + "." + m.name + "() changes " + e.name + " through " + c.name
                            + "() without optimistic (@Version) or pessimistic locking: two concurrent requests can overwrite each other's update", e.loc() + " has no @Version field",
                            "add a @Version field, or load the row with @Lock(PESSIMISTIC_WRITE) inside the transaction");
                }
            }
        }
    }

    /** The method, a same-class method it calls, or every same-class caller loads a row through a @Lock repository method. */
    private boolean underLock(JavaIndex.Method m, Map<String, JavaIndex.Method> lockMethods, Set<JavaIndex.Method> seen) {
        if (lockMemo.containsKey(m)) return lockMemo.get(m);
        if (!seen.add(m)) return false;
        boolean r = callsLock(m, lockMethods, 0);
        if (!r) {
            List<JavaIndex.Method> callers = internalCallers(m);
            r = !callers.isEmpty() && callers.stream().allMatch(x -> underLock(x, lockMethods, seen));
        }
        lockMemo.put(m, r);
        return r;
    }

    private boolean callsLock(JavaIndex.Method m, Map<String, JavaIndex.Method> lockMethods, int depth) {
        if (depth > 2) return false;
        for (JavaIndex.Call c : m.calls) {
            String rt = JavaIndex.receiverType(m, c);
            if (rt != null && lockMethods.containsKey(rt + "." + c.name)) return true;
            if (c.receiver == null || c.receiver.equals("this")) for (JavaIndex.Method x : m.owner.methods(c.name)) if (x != m && callsLock(x, lockMethods, depth + 1)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------ transactions and proxies

    private static boolean txAnnotated(JavaIndex.Method m) {
        JavaIndex.Ann a = m.ann("Transactional");
        if (a != null) {
            String p = a.has("propagation") ? JavaIndex.enums(a.args().get("propagation")) : "";
            return !p.equals("NOT_SUPPORTED") && !p.equals("NEVER");
        }
        return m.owner.ann("Transactional") != null && !m.mods.contains(Modifier.PRIVATE) && !m.mods.contains(Modifier.STATIC);
    }

    private List<JavaIndex.Method> internalCallers(JavaIndex.Method target) {
        List<JavaIndex.Method> r = new ArrayList<>();
        for (JavaIndex.Method m : target.owner.methods) {
            if (m == target) continue;
            for (JavaIndex.Call c : m.calls) if (c.name.equals(target.name) && (c.receiver == null || c.receiver.equals("this")) && c.args.size() == target.params.size()) { r.add(m); break; }
        }
        return r;
    }

    /** Runs inside a transaction: annotated itself, or (for a method only called from inside its class) every internal caller does. */
    boolean effectiveTx(JavaIndex.Method m) {
        Boolean memo = txMemo.get(m);
        if (memo != null) return memo;
        txMemo.put(m, false);   // cycle guard
        boolean r = txAnnotated(m);
        if (!r) {
            List<JavaIndex.Method> callers = internalCallers(m);
            boolean external = m.isPublic() && !callers.isEmpty() && externallyCalled(m);
            r = !callers.isEmpty() && !external && callers.stream().allMatch(this::effectiveTx);
        }
        txMemo.put(m, r);
        return r;
    }

    private boolean externallyCalled(JavaIndex.Method m) {
        for (JavaIndex.Type t : ix.types) {
            if (t == m.owner) continue;
            for (JavaIndex.Method x : t.methods) for (JavaIndex.Call c : x.calls) if (c.name.equals(m.name) && m.owner.name.equals(JavaIndex.receiverType(x, c))) return true;
        }
        return false;
    }

    private static String txAttrs(JavaIndex.Method m) {
        JavaIndex.Ann a = m.ann("Transactional");
        if (a == null) a = m.owner.ann("Transactional");
        if (a == null) return "";
        Map<String, String> r = new TreeMap<>();
        for (Map.Entry<String, ExpressionTree> e : a.args().entrySet()) r.put(e.getKey(), JavaIndex.enums(e.getValue()));
        r.remove("value");
        r.remove("transactionManager");
        if ("REQUIRED".equals(r.get("propagation"))) r.remove("propagation");
        if ("false".equals(r.get("readOnly"))) r.remove("readOnly");
        return r.toString();
    }

    private void transactions() {
        for (JavaIndex.Type t : ix.types) {
            if (t.test || !ix.isBean(t)) continue;
            for (JavaIndex.Method m : t.methods) {
                Set<String> proxy = new LinkedHashSet<>();
                for (String a : m.anns.keySet()) if (PROXY_ANNS.contains(a)) proxy.add(a);
                if (!proxy.isEmpty() && (m.mods.contains(Modifier.PRIVATE) || m.mods.contains(Modifier.STATIC) || m.mods.contains(Modifier.FINAL))) {
                    String mod = m.mods.contains(Modifier.PRIVATE) ? "private" : m.mods.contains(Modifier.STATIC) ? "static" : "final";
                    add(Sev.HIGH, "DEFECT", "TRANSACTION", "PROXY_ANNOTATION_IGNORED", m.loc(), "@" + String.join(", @", proxy) + " on the " + mod + " method " + t.name + "." + m.name
                            + "() has no effect: Spring's proxy cannot intercept " + mod + " methods", m.loc(), "make the method public (or protected) and call it through the bean, or move it to another bean");
                    continue;
                }
                // checked exceptions do not roll back by default
                if (txAnnotated(m) && m.ann("Transactional") != null || (m.ann("Transactional") == null && txAnnotated(m) && m.isPublic())) {
                    JavaIndex.Ann a = m.ann("Transactional") != null ? m.ann("Transactional") : t.ann("Transactional");
                    if (a != null && !a.has("rollbackFor") && !a.has("rollbackForClassName") && !a.has("rollbackOn")) {
                        for (String th : m.throwsTypes) if (checked(th, t.module)) {
                            add(Sev.MEDIUM, "RISK", "TRANSACTION", "TX_CHECKED_EXCEPTION_COMMITS", m.loc(), t.name + "." + m.name + "() is @Transactional and declares throws " + th
                                    + ": a checked exception does not roll back by default, so the work done before it is committed", "throws " + th,
                                    "add rollbackFor = " + th + ".class if the work must be undone");
                            break;
                        }
                    }
                }
            }
            // self-invocation: proxy annotations on the callee are skipped
            for (JavaIndex.Method caller : t.methods) {
                for (JavaIndex.Call c : caller.calls) {
                    if (c.receiver != null && !c.receiver.equals("this")) continue;
                    List<JavaIndex.Method> targets = new ArrayList<>();
                    for (JavaIndex.Method x : t.methods(c.name)) if (x != caller && x.params.size() == c.args.size() && !x.mods.contains(Modifier.PRIVATE)) targets.add(x);
                    if (targets.size() != 1) continue;
                    JavaIndex.Method callee = targets.get(0);
                    Set<String> skipped = new LinkedHashSet<>();
                    for (String a : callee.anns.keySet()) if (PROXY_ANNS.contains(a) && !a.equals("Transactional")) skipped.add("@" + a);
                    boolean calleeTx = callee.ann("Transactional") != null;
                    String why = null;
                    if (calleeTx && !effectiveTx(caller)) why = "runs without the transaction its @Transactional declares";
                    else if (calleeTx && !txAttrs(callee).equals(txAttrs(caller)) && !txAttrs(callee).equals("{}"))
                        why = "runs in the caller's transaction, so its own attributes " + txAttrs(callee) + " are ignored";
                    if (!skipped.isEmpty()) why = (why == null ? "" : why + "; ") + String.join(", ", skipped) + " is skipped";
                    if (why == null) continue;
                    add(skipped.isEmpty() && why.startsWith("runs in") ? Sev.MEDIUM : Sev.HIGH, "DEFECT", "TRANSACTION", "PROXY_SELF_INVOCATION", t.file + ":" + c.line,
                            t.name + "." + caller.name + "() calls " + callee.name + "() on this, bypassing the Spring proxy: " + callee.name + "() " + why,
                            callee.loc() + " " + annList(callee), "call it through another bean (or the injected self proxy), or move the annotation to the entry point");
                }
            }
        }
    }

    private static String annList(JavaIndex.Method m) {
        List<String> r = new ArrayList<>();
        for (String a : m.anns.keySet()) if (PROXY_ANNS.contains(a)) r.add("@" + a);
        return String.join(" ", r);
    }

    private boolean checked(String exception, Path module) {
        if (KNOWN_UNCHECKED.contains(exception)) return false;
        if (KNOWN_CHECKED.contains(exception)) return true;
        JavaIndex.Type t = ix.type(exception, module);
        for (int i = 0; t != null && i < 10; i++) {
            if (t.superclass == null) return false;
            if (KNOWN_UNCHECKED.contains(t.superclass) || t.superclass.equals("Error")) return false;
            if (KNOWN_CHECKED.contains(t.superclass)) return true;
            t = ix.type(t.superclass, t.module);
        }
        return false;   // unknown: not reported
    }

    /** Annotations that do nothing unless a matching @Enable… is present. */
    private void enablement() {
        Map<String, String> enablers = new LinkedHashMap<>();
        enablers.put("Async", "EnableAsync");
        enablers.put("Scheduled", "EnableScheduling");
        Map<String, String> firstUse = new LinkedHashMap<>();
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            for (JavaIndex.Method m : t.methods) for (String a : m.anns.keySet()) {
                if (enablers.containsKey(a)) firstUse.putIfAbsent(a, m.loc());
                if (Set.of("Cacheable", "CachePut", "CacheEvict", "Caching").contains(a)) firstUse.putIfAbsent("Cache", m.loc());
                if (a.equals("Retryable")) {
                    String imp = t.imported("Retryable");
                    firstUse.putIfAbsent(imp != null && imp.startsWith("org.springframework.resilience") ? "RetryableCore" : imp != null && imp.startsWith("org.springframework.retry") ? "RetryableLegacy" : "RetryableUnknown", m.loc());
                }
            }
            for (String a : t.anns.keySet()) if (Set.of("Cacheable", "CachePut", "CacheEvict", "CacheConfig").contains(a)) firstUse.putIfAbsent("Cache", t.loc());
        }
        check(firstUse.get("Async"), "EnableAsync", "@Async", "methods run synchronously on the caller's thread");
        check(firstUse.get("Scheduled"), "EnableScheduling", "@Scheduled", "the scheduled methods never run");
        check(firstUse.get("Cache"), "EnableCaching", "cache annotations", "Spring Boot only sets up caching when @EnableCaching is present, so nothing is cached or evicted");
        check(firstUse.get("RetryableLegacy"), "EnableRetry", "spring-retry @Retryable", "failures are not retried");
        if (firstUse.containsKey("RetryableCore") && present("EnableResilientMethods", "RetryAnnotationBeanPostProcessor") == null)
            add(Sev.HIGH, "DEFECT", "SPRING", "RETRY_NOT_ENABLED", firstUse.get("RetryableCore"), "@Retryable (Spring Framework 7) is used but neither @EnableResilientMethods nor a RetryAnnotationBeanPostProcessor bean is declared: failures are not retried",
                    firstUse.get("RetryableCore"), "add @EnableResilientMethods to a @Configuration class");
    }

    private void check(String use, String enabler, String what, String effect) {
        if (use == null || present(enabler) != null) return;
        add(Sev.HIGH, "DEFECT", "SPRING", enabler.replace("Enable", "").toUpperCase(Locale.ROOT) + "_NOT_ENABLED", use, what + (what.endsWith("s") ? " are" : " is") + " used but no @" + enabler + " is declared in the scanned code: " + effect,
                use, "add @" + enabler + " to a @Configuration class (not to the main class if tests should run without it)");
    }

    // ------------------------------------------------------------------ database schema (SQL scripts)

    static String snake(String name) {
        String s = name.replace('.', '_').replaceAll("([a-z0-9])([A-Z])", "$1_$2").replaceAll("([A-Z])([A-Z][a-z])", "$1_$2");
        return s.toLowerCase(Locale.ROOT);
    }

    private static final Pattern CREATE = Pattern.compile("(?is)create\\s+(?:(?:global\\s+|local\\s+)?(?:temporary\\s+|temp\\s+)?|(?:cached\\s+|memory\\s+)?)table\\s+(?:if\\s+not\\s+exists\\s+)?([\\w.\"`\\[\\]]+)\\s*\\(");
    private static final Pattern ALTER_ADD = Pattern.compile("(?is)alter\\s+table\\s+(?:if\\s+exists\\s+)?([\\w.\"`\\[\\]]+)\\s+add\\s+(?:column\\s+)?(?:if\\s+not\\s+exists\\s+)?([\\w\"`\\[\\]]+)");
    private static final Pattern ALTER_RENAME = Pattern.compile("(?is)alter\\s+table\\s+(?:if\\s+exists\\s+)?([\\w.\"`\\[\\]]+)\\s+rename\\s+column\\s+([\\w\"`\\[\\]]+)\\s+to\\s+([\\w\"`\\[\\]]+)");
    private static final Pattern ALTER_DROP = Pattern.compile("(?is)alter\\s+table\\s+(?:if\\s+exists\\s+)?([\\w.\"`\\[\\]]+)\\s+drop\\s+(?:column\\s+)?(?:if\\s+exists\\s+)?([\\w\"`\\[\\]]+)");
    private static final Pattern DROP_TABLE = Pattern.compile("(?is)drop\\s+table\\s+(?:if\\s+exists\\s+)?([\\w.\"`\\[\\]]+)");
    private static final Set<String> NOT_COLUMN = Set.of("constraint", "primary", "foreign", "unique", "check", "index", "key", "exclude", "period", "like");

    private static String ident(String s) {
        s = s.replaceAll("[\"`\\[\\]]", "");
        return s.substring(s.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
    }

    /** table -> columns, applying CREATE / ALTER ADD / RENAME / DROP in file order (Flyway versions sorted numerically). */
    static Map<String, Set<String>> parseDdl(List<Path> files) throws IOException {
        List<Path> ordered = new ArrayList<>(files);
        ordered.sort((a, b) -> {
            String x = a.getFileName().toString(), y = b.getFileName().toString();
            Matcher mx = Pattern.compile("^V(\\d+(?:[._]\\d+)*)__").matcher(x), my = Pattern.compile("^V(\\d+(?:[._]\\d+)*)__").matcher(y);
            if (mx.find() && my.find()) return BuildModel.compareVersions(mx.group(1).replace('_', '.'), my.group(1).replace('_', '.'));
            return x.compareTo(y);
        });
        Map<String, Set<String>> tables = new LinkedHashMap<>();
        for (Path f : ordered) {
            if (Files.size(f) > 20_000_000) continue;
            String sql = TextFiles.readAll(f, StandardCharsets.UTF_8).replaceAll("(?s)/\\*.*?\\*/", " ").replaceAll("--[^\\n]*", " ");
            for (String stmt : sql.split(";")) {
                Matcher m = CREATE.matcher(stmt);
                if (m.find()) {
                    String body = body(stmt, m.end() - 1);
                    Set<String> cols = new LinkedHashSet<>();
                    for (String item : topLevel(body)) {
                        String[] tok = item.strip().split("\\s+", 2);
                        if (tok[0].isEmpty() || NOT_COLUMN.contains(tok[0].toLowerCase(Locale.ROOT))) continue;
                        cols.add(ident(tok[0]));
                    }
                    tables.put(ident(m.group(1)), cols);
                    continue;
                }
                Matcher a = ALTER_RENAME.matcher(stmt);
                if (a.find()) { Set<String> c = tables.computeIfAbsent(ident(a.group(1)), k -> new LinkedHashSet<>()); c.remove(ident(a.group(2))); c.add(ident(a.group(3))); continue; }
                a = ALTER_ADD.matcher(stmt);
                if (a.find() && !NOT_COLUMN.contains(ident(a.group(2)))) { tables.computeIfAbsent(ident(a.group(1)), k -> new LinkedHashSet<>()).add(ident(a.group(2))); continue; }
                a = ALTER_DROP.matcher(stmt);
                if (a.find() && !NOT_COLUMN.contains(ident(a.group(2)))) { Set<String> c = tables.get(ident(a.group(1))); if (c != null) c.remove(ident(a.group(2))); continue; }
                a = DROP_TABLE.matcher(stmt);
                if (a.find()) tables.remove(ident(a.group(1)));
            }
        }
        return tables;
    }

    private static String body(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '(') depth++;
            else if (c == ')' && --depth == 0) return s.substring(open + 1, i);
        }
        return s.substring(open + 1);
    }

    private static List<String> topLevel(String body) {
        List<String> r = new ArrayList<>();
        int depth = 0, start = 0;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c == '(') depth++; else if (c == ')') depth--;
            else if (c == ',' && depth == 0) { r.add(body.substring(start, i)); start = i + 1; }
        }
        r.add(body.substring(start));
        return r;
    }

    private void schema() throws RuntimeException {
        Map<Path, List<JavaIndex.Type>> byModule = new LinkedHashMap<>();
        for (JavaIndex.Type t : ix.types) if (!t.test && isEntity(t)) byModule.computeIfAbsent(t.module, k -> new ArrayList<>()).add(t);
        for (Map.Entry<Path, List<JavaIndex.Type>> e : byModule.entrySet()) {
            JavaIndex.ModuleConfig cfg = ix.configs.get(e.getKey());
            String mod = TextFiles.rel(ix.root, e.getKey());
            if (cfg == null || cfg.sqlFiles.isEmpty()) { notes.add(mod + ": no SQL scripts under src/main/resources; table and column names were not checked"); continue; }
            String ddl = cfg.get("spring.jpa.hibernate.ddl-auto");
            if (ddl == null) ddl = cfg.get("spring.jpa.properties.hibernate.hbm2ddl.auto");
            if (ddl != null && Set.of("create", "create-drop", "update").contains(ddl.strip().toLowerCase(Locale.ROOT))) { notes.add(mod + ": ddl-auto=" + ddl + " lets Hibernate create the schema; SQL scripts not compared"); continue; }
            boolean migrations = cfg.buildText.stream().anyMatch(b -> b.contains("flyway") || b.contains("liquibase"));
            Map<String, Set<String>> tables;
            try { tables = parseDdl(cfg.sqlFiles); } catch (IOException ex) { notes.add(mod + ": SQL scripts unreadable"); continue; }
            boolean anyMatch = e.getValue().stream().anyMatch(t -> tables.containsKey(tableOf(t)));
            if (!anyMatch) { notes.add(mod + ": the SQL scripts define no entity table (" + tables.size() + " table(s)); not compared"); continue; }
            boolean validate = ddl != null && ddl.strip().equalsIgnoreCase("validate");
            Sev sev = validate || migrations || (ddl != null && ddl.strip().equalsIgnoreCase("none")) ? Sev.HIGH : Sev.MEDIUM;
            String effect = validate ? "the application fails at startup (ddl-auto=validate)" : "queries touching it fail at runtime";
            String scripts = cfg.sqlFiles.stream().map(p -> TextFiles.rel(ix.root, p)).reduce((a, b) -> a + ", " + b).orElse("");
            for (JavaIndex.Type t : e.getValue()) {
                if (t.superclass != null && isEntity(ix.type(t.superclass, t.module))) { notes.add(t.loc() + ": entity inheritance is not compared with the schema"); continue; }
                String table = tableOf(t);
                Set<String> cols = tables.get(table);
                if (cols == null) {
                    add(sev, "DEFECT", "JPA", "SCHEMA_TABLE_MISSING", t.loc(), "entity " + t.name + " maps to table " + table + ", which no SQL script creates: " + effect, scripts,
                            "create the table in a migration, or fix @Table(name)");
                    continue;
                }
                for (JavaIndex.Field f : persistentFields(t)) {
                    String col = columnOf(f);
                    if (col == null || cols.contains(col)) continue;
                    add(sev, "DEFECT", "JPA", "SCHEMA_COLUMN_MISSING", t.file + ":" + f.line, t.name + "." + f.name + " maps to column " + table + "." + col + ", which the SQL scripts do not define: " + effect,
                            table + "(" + String.join(", ", cols) + ") in " + scripts, "add the column in a migration, or set @Column/@JoinColumn(name) to the existing column");
                }
            }
        }
    }

    private String tableOf(JavaIndex.Type t) {
        JavaIndex.Ann table = t.ann("Table");
        String n = table == null ? null : ix.string(table.args().get("name"), t);
        if (n == null) { JavaIndex.Ann en = t.ann("Entity"); n = en == null ? null : ix.string(en.args().get("name"), t); }
        return snake(n == null ? t.name : n.replaceAll("[\"`]", ""));
    }

    private String columnOf(JavaIndex.Field f) {
        String a = assoc(f);
        if (f.ann("Embedded") != null || f.ann("EmbeddedId") != null || f.ann("ElementCollection") != null || f.ann("MapsId") != null) return null;
        if (a != null) {
            if (a.equals("OneToMany") || a.equals("ManyToMany") || f.ann(a).has("mappedBy") || f.ann("JoinTable") != null || f.ann("JoinColumns") != null) return null;
            JavaIndex.Ann jc = f.ann("JoinColumn");
            String n = jc == null ? null : ix.string(jc.args().get("name"), null);
            return n != null ? snake(n) : snake(f.name) + "_id";
        }
        JavaIndex.Ann c = f.ann("Column");
        String n = c == null ? null : ix.string(c.args().get("name"), null);
        return snake(n != null ? n.replaceAll("[\"`]", "") : f.name);
    }

    // ------------------------------------------------------------------ cache

    private record CacheOp(String kind, JavaIndex.Method m, List<String> names, boolean explicitKey, boolean sync) {}

    private void cache() {
        List<CacheOp> ops = new ArrayList<>();
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            JavaIndex.Ann cfg = t.ann("CacheConfig");
            List<String> defaults = cfg == null ? List.of() : ix.strings(cfg.args().getOrDefault("cacheNames", cfg.args().get("value")), t);
            boolean classKeyGen = cfg != null && cfg.has("keyGenerator");
            for (JavaIndex.Method m : t.methods) for (String k : List.of("Cacheable", "CachePut", "CacheEvict")) {
                JavaIndex.Ann a = m.ann(k);
                if (a == null) continue;
                List<String> names = a.has("cacheNames") ? ix.strings(a.args().get("cacheNames"), t) : a.has("value") ? ix.strings(a.args().get("value"), t) : defaults;
                ops.add(new CacheOp(k, m, names, a.has("key") || a.has("keyGenerator") || classKeyGen, a.has("sync") && JavaIndex.enums(a.args().get("sync")).equals("true")));
            }
            for (JavaIndex.Method m : t.methods) if (m.ann("Caching") != null) notes.add(m.loc() + ": @Caching is not analysed");
        }
        if (ops.isEmpty()) return;
        Set<String> readNames = new LinkedHashSet<>(), writeNames = new LinkedHashSet<>();
        for (CacheOp o : ops) (o.kind().equals("Cacheable") ? readNames : writeNames).addAll(o.names());
        Set<String> configured = new HashSet<>();
        for (JavaIndex.ModuleConfig c : ix.configs.values()) { String n = c.get("spring.cache.cache-names"); if (n != null) for (String x : n.split(",")) configured.add(x.strip()); }
        String ttl = present("entryTtl", "expireAfterWrite", "expireAfterAccess", "withCacheConfiguration", "timeToLive", "setTimeToLive");
        boolean ttlConfig = anyConfig("spring.cache.redis.time-to-live", "expireAfterWrite", "expireAfterAccess", "spring.cache.couchbase.expiration");
        boolean redis = ix.configs.values().stream().anyMatch(c -> c.buildText.stream().anyMatch(b -> b.contains("spring-boot-starter-data-redis")) || "redis".equalsIgnoreCase(c.get("spring.cache.type")))
                || present("RedisCacheManager", "RedisCacheConfiguration") != null;
        // 1. default keys colliding inside one cache
        Map<String, List<CacheOp>> byName = new LinkedHashMap<>();
        for (CacheOp o : ops) if (!o.kind().equals("CacheEvict") && !o.explicitKey()) for (String n : o.names()) byName.computeIfAbsent(n, k -> new ArrayList<>()).add(o);
        for (Map.Entry<String, List<CacheOp>> e : byName.entrySet()) {
            List<CacheOp> l = e.getValue();
            for (int i = 0; i < l.size(); i++) for (int j = i + 1; j < l.size(); j++) {
                JavaIndex.Method a = l.get(i).m(), b = l.get(j).m();
                if (!paramTypes(a).equals(paramTypes(b))) continue;
                boolean typesDiffer = !String.valueOf(a.returnType).equals(String.valueOf(b.returnType));
                boolean bothReads = l.get(i).kind().equals("Cacheable") && l.get(j).kind().equals("Cacheable");
                if (!typesDiffer && !bothReads) continue;
                add(typesDiffer ? Sev.HIGH : Sev.MEDIUM, "DEFECT", "CACHE", "CACHE_KEY_COLLISION", b.loc(), "cache \"" + e.getKey() + "\": " + a.owner.name + "." + a.name + paramTypes(a) + " and "
                        + b.owner.name + "." + b.name + paramTypes(b) + " use the default key (the arguments only), so equal arguments read each other's entries"
                        + (typesDiffer ? " and return the wrong type (" + a.returnType + " vs " + b.returnType + ")" : ""), a.loc() + " / " + b.loc(),
                        "use separate cache names, or a key that includes the method (key = \"'" + b.name + ":' + #" + (b.params.isEmpty() ? "root.methodName" : b.params.get(0).name) + "\")");
            }
        }
        // 2. eviction or put on a cache that nothing reads
        for (CacheOp o : ops) {
            if (o.kind().equals("Cacheable")) continue;
            for (String n : o.names()) {
                if (readNames.contains(n) || configured.contains(n) || n.startsWith("?")) continue;
                String near = nearest(n, readNames);
                add(Sev.MEDIUM, "DEFECT", "CACHE", "CACHE_NAME_UNKNOWN", o.m().loc(), "@" + o.kind() + " on " + o.m().owner.name + "." + o.m().name + "() targets cache \"" + n + "\", which no @Cacheable reads"
                        + (near == null ? "" : "; did you mean \"" + near + "\"?") + " The cache that is read stays stale", "@Cacheable caches: " + readNames, "use the same cache name as the @Cacheable method");
            }
        }
        // 3. caches nothing invalidates
        for (String n : readNames) {
            if (writeNames.contains(n) || n.startsWith("?") || ttl != null || ttlConfig || allStrings.contains(n) && present("evict", "evictIfPresent", "clear", "invalidate") != null) continue;
            CacheOp o = ops.stream().filter(x -> x.kind().equals("Cacheable") && x.names().contains(n)).findFirst().orElseThrow();
            add(Sev.MEDIUM, "RISK", "CACHE", "CACHE_NEVER_INVALIDATED", o.m().loc(), "cache \"" + n + "\" is filled by " + o.m().owner.name + "." + o.m().name + "() but no @CacheEvict/@CachePut and no time-to-live covers it: "
                    + "changes to the underlying data are not seen until the cache is cleared or the application restarts", "no eviction, no TTL in configuration or code",
                    "evict or update it where the data changes, or configure a time-to-live");
        }
        if (redis && ttl == null && !ttlConfig)
            add(Sev.LOW, "RISK", "CACHE", "CACHE_NO_TTL", ops.get(0).m().loc(), "Redis caching without a time-to-live (spring.cache.redis.time-to-live or RedisCacheConfiguration.entryTtl): entries never expire",
                    "no TTL found", "set spring.cache.redis.time-to-live");
        // 4. JDK serialization of non-Serializable values in Redis
        String jsonSerializer = present("GenericJackson2JsonRedisSerializer", "Jackson2JsonRedisSerializer", "GenericJacksonJsonRedisSerializer", "JacksonJsonRedisSerializer", "serializeValuesWith", "json");
        if (redis && jsonSerializer == null) {
            for (CacheOp o : ops) {
                if (o.kind().equals("CacheEvict")) continue;
                JavaIndex.Type v = o.m().returnElementType == null ? null : ix.type(o.m().returnElementType, o.m().owner.module);
                if (v == null || v.kind.equals("enum") || v.kind.equals("interface") || serializable(v)) continue;
                add(Sev.HIGH, "DEFECT", "CACHE", "CACHE_VALUE_NOT_SERIALIZABLE", o.m().loc(), o.m().owner.name + "." + o.m().name + "() caches " + v.name
                        + " in Redis with the default JDK serializer, but " + v.name + " does not implement Serializable: the first cache write fails with SerializationException",
                        v.loc() + "; no JSON RedisSerializer configured", "implement Serializable, or configure RedisCacheConfiguration with a JSON serializer");
            }
        }
        // 5. cache writes inside a transaction
        if (present("transactionAware", "TransactionAwareCacheManagerProxy") == null) {
            for (CacheOp o : ops) {
                if (o.kind().equals("Cacheable") || !txAnnotated(o.m())) continue;
                add(Sev.MEDIUM, "RISK", "CACHE", "CACHE_CHANGED_BEFORE_COMMIT", o.m().loc(), "@" + o.kind() + " on the @Transactional method " + o.m().owner.name + "." + o.m().name
                        + "() changes the cache when the method returns, before the commit: a rollback leaves the cache " + (o.kind().equals("CachePut") ? "holding data that was never committed" : "evicted while a concurrent read can reload the old row before the commit"),
                        o.m().loc(), "make the cache manager transaction-aware (RedisCacheManager.builder(...).transactionAware()), or evict after commit with @TransactionalEventListener");
            }
        }
        // 6. stampede
        List<String> unsync = new ArrayList<>();
        for (CacheOp o : ops) if (o.kind().equals("Cacheable") && !o.sync() && expensive(o.m())) unsync.add(o.m().owner.name + "." + o.m().name + "()");
        if (!unsync.isEmpty())
            add(Sev.LOW, "RISK", "CACHE", "CACHE_STAMPEDE", ops.get(0).m().loc(), unsync.size() + " @Cacheable method(s) load from a database or remote service without sync = true: "
                    + "concurrent misses for the same key all run the load (cache stampede) — " + String.join(", ", unsync.subList(0, Math.min(4, unsync.size()))),
                    "sync not set", "set sync = true on hot keys, or pre-warm the cache");
    }

    private static String paramTypes(JavaIndex.Method m) {
        List<String> r = new ArrayList<>();
        for (JavaIndex.Param p : m.params) r.add(JavaIndex.stripGenerics(p.type).replace("long", "Long").replace("int", "Integer"));
        return "(" + String.join(", ", r) + ")";
    }

    private boolean serializable(JavaIndex.Type t) {
        for (int i = 0; t != null && i < 10; i++) {
            if (t.interfaces.contains("Serializable") || t.interfaces.contains("Externalizable")) return true;
            for (String s : t.interfaces) { JavaIndex.Type it = ix.type(s, t.module); if (it != null && serializable(it)) return true; }
            if (t.superclass == null) return false;
            JavaIndex.Type sup = ix.type(t.superclass, t.module);
            if (sup == null) return true;   // a library superclass may be Serializable: not decided
            t = sup;
        }
        return false;
    }

    private boolean expensive(JavaIndex.Method m) {
        for (JavaIndex.Call c : m.calls) {
            String rt = JavaIndex.receiverType(m, c);
            if (rt == null) continue;
            if (isRepository(rt, m.owner.module) || rt.endsWith("Client") || rt.equals("RestTemplate") || rt.equals("RestClient") || rt.equals("WebClient") || rt.equals("JdbcTemplate")) return true;
        }
        return false;
    }

    static String nearest(String n, Set<String> candidates) {
        String best = null;
        int bd = Integer.MAX_VALUE;
        for (String c : candidates) {
            if (c.startsWith("?")) continue;
            int d = distance(norm(n), norm(c));
            if (d < bd) { bd = d; best = c; }
        }
        return best != null && bd <= Math.max(1, Math.min(3, n.length() / 4)) ? best : null;
    }

    static String norm(String s) { return s.toLowerCase(Locale.ROOT).replaceAll("[-_.]", ""); }

    static int distance(String a, String b) {
        int[] prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1));
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }

    // ------------------------------------------------------------------ messaging

    record Endpoint(String broker, String destination, String role, JavaIndex.Method method, long line, String payloadType, Path module) {
        String loc() { return method.owner.file + ":" + line; }
    }

    final List<Endpoint> endpoints = new ArrayList<>();

    private void messaging() {
        collectEndpoints();
        if (endpoints.isEmpty()) return;
        boolean hasKafka = endpoints.stream().anyMatch(e -> e.broker().equals("kafka"));
        boolean hasRabbit = endpoints.stream().anyMatch(e -> e.broker().equals("rabbit"));
        topics();
        schemas();
        if (hasKafka) kafkaConfig();
        if (hasRabbit) rabbitConfig();
        consumers();
        dualWrites();
        sagas();
    }

    private void collectEndpoints() {
        for (JavaIndex.Type t : ix.types) {
            if (t.test) continue;
            JavaIndex.Ann classKafka = t.ann("KafkaListener"), classRabbit = t.ann("RabbitListener");
            for (JavaIndex.Method m : t.methods) {
                JavaIndex.Ann kl = m.ann("KafkaListener") != null ? m.ann("KafkaListener") : m.ann("KafkaHandler") != null ? classKafka : null;
                if (kl != null) for (String topic : listenerTopics(kl, t)) endpoints.add(new Endpoint("kafka", topic, "consumer", m, m.line, payload(m), t.module));
                JavaIndex.Ann rl = m.ann("RabbitListener") != null ? m.ann("RabbitListener") : m.ann("RabbitHandler") != null ? classRabbit : null;
                if (rl != null) for (String q : rabbitQueues(rl, t)) endpoints.add(new Endpoint("rabbit", q, "consumer", m, m.line, payload(m), t.module));
                for (JavaIndex.Call c : m.calls) {
                    String rt = JavaIndex.receiverType(m, c);
                    String recv = c.receiver == null ? "" : c.receiver.toLowerCase(Locale.ROOT);
                    boolean kafka = rt != null && (rt.startsWith("KafkaTemplate") || rt.equals("KafkaOperations") || rt.equals("ReplyingKafkaTemplate")) || recv.contains("kafkatemplate");
                    boolean rabbit = rt != null && (rt.equals("RabbitTemplate") || rt.equals("AmqpTemplate") || rt.equals("RabbitOperations")) || recv.contains("rabbittemplate") || recv.contains("amqptemplate");
                    boolean bridge = rt != null && rt.equals("StreamBridge") || recv.equals("streambridge");
                    if (kafka && (c.name.equals("send") || c.name.equals("sendAndReceive")) && c.args.size() >= 2) {
                        String topic = destination(c.args.get(0), t);
                        if (topic != null) endpoints.add(new Endpoint("kafka", topic, "producer", m, c.line, valueType(m, c.args.get(c.args.size() - 1)), t.module));
                    } else if (rabbit && (c.name.equals("convertAndSend") || c.name.equals("convertSendAndReceive")) && c.args.size() >= 2) {
                        String ex = c.args.size() >= 3 ? destination(c.args.get(0), t) : "";
                        String rk = destination(c.args.get(c.args.size() >= 3 ? 1 : 0), t);
                        if (rk != null) endpoints.add(new Endpoint("rabbit", (ex == null ? "?" : ex) + "/" + rk, "producer", m, c.line, valueType(m, c.args.get(c.args.size() - 1)), t.module));
                    } else if (bridge && c.name.equals("send") && c.args.size() >= 2) {
                        String binding = destination(c.args.get(0), t);
                        if (binding == null) continue;
                        String dest = config(t.module, "spring.cloud.stream.bindings." + binding + ".destination");
                        endpoints.add(new Endpoint(streamBroker(t.module), dest != null ? dest : binding, "producer", m, c.line, valueType(m, c.args.get(1)), t.module));
                    }
                }
            }
        }
        // Spring Cloud Stream functional consumers: spring.cloud.stream.bindings.<fn>-in-<n>.destination
        for (Map.Entry<Path, JavaIndex.ModuleConfig> e : ix.configs.entrySet()) for (Map.Entry<String, String> p : e.getValue().props.entrySet()) {
            Matcher m = Pattern.compile("spring\\.cloud\\.stream\\.bindings\\.([\\w-]+)-in-\\d+\\.destination").matcher(p.getKey());
            if (!m.matches()) continue;
            JavaIndex.Method fn = null;
            for (JavaIndex.Type t : ix.types) if (t.module.equals(e.getKey())) for (JavaIndex.Method x : t.methods) if (x.name.equals(m.group(1))) fn = x;
            if (fn != null) for (String d : p.getValue().split(",")) endpoints.add(new Endpoint(streamBroker(e.getKey()), d.strip(), "consumer", fn, fn.line, functionInput(fn), e.getKey()));
        }
    }

    private String streamBroker(Path module) {
        JavaIndex.ModuleConfig c = ix.configs.get(module);
        if (c != null && c.buildText.stream().anyMatch(b -> b.contains("spring-cloud-stream-binder-rabbit") || b.contains("spring-cloud-starter-stream-rabbit"))) return "rabbit";
        return "kafka";
    }

    private List<String> listenerTopics(JavaIndex.Ann a, JavaIndex.Type t) {
        List<String> r = new ArrayList<>();
        for (String key : List.of("topics", "value")) if (a.has(key)) for (String s : ix.strings(a.args().get(key), t)) r.add(resolve(s, t.module));
        if (a.has("topicPattern")) for (String s : ix.strings(a.args().get("topicPattern"), t)) r.add("pattern:" + resolve(s, t.module));
        if (a.has("topicPartitions")) r.add("?topicPartitions");
        return r;
    }

    private List<String> rabbitQueues(JavaIndex.Ann a, JavaIndex.Type t) {
        List<String> r = new ArrayList<>();
        for (String key : List.of("queues", "value")) if (a.has(key)) for (String s : ix.strings(a.args().get(key), t)) r.add(resolve(s, t.module));
        if (a.has("queuesToDeclare") || a.has("bindings")) {
            Matcher m = Pattern.compile("@?(?:Queue)\\s*\\(\\s*(?:value\\s*=\\s*|name\\s*=\\s*)?\"([^\"]+)\"").matcher(String.valueOf(a.args().getOrDefault("bindings", a.args().get("queuesToDeclare"))));
            while (m.find()) r.add("declared:" + resolve(m.group(1), t.module));
        }
        return r;
    }

    private String resolve(String s, Path module) {
        if (s == null) return "?";
        if (s.startsWith("?")) return s;
        if (s.contains("#{")) return "?" + s;
        String v = ix.placeholders(s, module);
        return v == null ? "?" + s : v;
    }

    private String destination(ExpressionTree e, JavaIndex.Type t) {
        String s = ix.string(e, t);
        if (s != null) return resolve(s, t.module);
        // a field holding the topic, injected with @Value("${...}")
        String name = e instanceof IdentifierTree ? e.toString() : e instanceof MemberSelectTree && ((MemberSelectTree) e).getExpression().toString().equals("this") ? ((MemberSelectTree) e).getIdentifier().toString() : null;
        JavaIndex.Field f = name == null ? null : t.field(name);
        if (f != null && f.ann("Value") != null) return resolve(ix.string(f.ann("Value").args().get("value"), t), t.module);
        return "?" + e;
    }

    private String valueType(JavaIndex.Method m, ExpressionTree e) {
        if (e instanceof NewClassTree) return JavaIndex.simple(((NewClassTree) e).getIdentifier());
        if (e instanceof IdentifierTree) { String t = JavaIndex.typeOf(m, e.toString()); return t == null ? null : JavaIndex.stripGenerics(t); }
        return null;
    }

    private static final Set<String> NOT_PAYLOAD = Set.of("Acknowledgment", "Consumer", "ConsumerRecordMetadata", "Channel", "MessageHeaders", "Message", "String[]");

    private String payload(JavaIndex.Method m) {
        for (JavaIndex.Param p : m.params) {
            if (p.anns.containsKey("Header") || p.anns.containsKey("Headers")) continue;
            String raw = JavaIndex.stripGenerics(p.type);
            if (NOT_PAYLOAD.contains(raw)) continue;
            if (raw.equals("ConsumerRecord") || raw.equals("Message") || raw.equals("List")) {
                int lt = p.type.indexOf('<');
                if (lt < 0) return null;
                String inner = p.type.substring(lt + 1, p.type.lastIndexOf('>'));
                String last = inner.contains(",") ? inner.substring(inner.lastIndexOf(',') + 1) : inner;
                return JavaIndex.elementOfText(last.strip());
            }
            return raw;
        }
        return null;
    }

    private String functionInput(JavaIndex.Method fn) {
        String r = fn.returnType == null ? "" : fn.returnType;
        Matcher m = Pattern.compile("^(?:java\\.util\\.function\\.)?(?:Consumer|Function)<\\s*([\\w.]+)").matcher(r);
        return m.find() ? JavaIndex.stripGenerics(m.group(1)) : null;
    }

    private void topics() {
        for (String broker : List.of("kafka", "rabbit")) {
            Map<String, List<Endpoint>> prod = new LinkedHashMap<>(), cons = new LinkedHashMap<>();
            for (Endpoint e : endpoints) if (e.broker().equals(broker)) (e.role().equals("producer") ? prod : cons).computeIfAbsent(e.destination(), k -> new ArrayList<>()).add(e);
            if (broker.equals("rabbit")) { rabbitTopology(prod, cons); continue; }
            for (String d : prod.keySet()) if (d.startsWith("?")) notes.add(prod.get(d).get(0).loc() + ": producer topic " + d.substring(1) + " is computed at runtime; not matched");
            for (String d : cons.keySet()) if (d.startsWith("?")) notes.add(cons.get(d).get(0).loc() + ": listener topic " + d.substring(1) + " is not resolvable statically; not matched");
            if (prod.isEmpty() || cons.isEmpty()) {
                notes.add("kafka: only " + (prod.isEmpty() ? "consumers" : "producers") + " in the scan; the other side is outside it, so topics were not matched");
                continue;
            }
            Set<String> unmatchedProd = new LinkedHashSet<>(), unmatchedCons = new LinkedHashSet<>();
            for (String p : prod.keySet()) if (!p.startsWith("?") && !consumed(p, cons.keySet())) unmatchedProd.add(p);
            for (String c : cons.keySet()) if (!c.startsWith("?") && !c.startsWith("pattern:") && !prod.containsKey(c)) unmatchedCons.add(c);
            for (String p : unmatchedProd) {
                String near = nearest(p, unmatchedCons);
                Endpoint e = prod.get(p).get(0);
                if (near != null) add(Sev.HIGH, "DEFECT", "MESSAGING", "TOPIC_NAME_MISMATCH", e.loc(), e.method().owner.name + "." + e.method().name + "() publishes to \"" + p + "\" but the listener at "
                        + cons.get(near).get(0).loc() + " reads \"" + near + "\": the events are never consumed", "producer \"" + p + "\" / consumer \"" + near + "\"", "use one topic name, ideally from a shared constant or property");
                else add(Sev.LOW, "RISK", "MESSAGING", "TOPIC_WITHOUT_CONSUMER", e.loc(), "topic \"" + p + "\" is published by " + e.method().owner.name + "." + e.method().name + "() and consumed by nothing in the scan (a service outside it may consume it)",
                        e.loc(), "check the consuming service, or remove the publication");
            }
            for (String c : unmatchedCons) {
                if (nearest(c, unmatchedProd) != null) continue;
                Endpoint e = cons.get(c).get(0);
                add(Sev.LOW, "RISK", "MESSAGING", "TOPIC_WITHOUT_PRODUCER", e.loc(), e.method().owner.name + "." + e.method().name + "() listens to \"" + c + "\", which nothing in the scan publishes (a service outside it may)",
                        e.loc(), "check the producing service and the topic name");
            }
        }
    }

    private static boolean consumed(String topic, Set<String> consumers) {
        if (consumers.contains(topic)) return true;
        for (String c : consumers) if (c.startsWith("pattern:")) try { if (topic.matches(c.substring(8))) return true; } catch (RuntimeException ignored) { /* invalid pattern */ }
        return false;
    }

    private void rabbitTopology(Map<String, List<Endpoint>> prod, Map<String, List<Endpoint>> cons) {
        // queues declared as beans (new Queue("x"), QueueBuilder.durable("x")) or by the listener itself
        Set<String> declared = new LinkedHashSet<>(), exchanges = new LinkedHashSet<>();
        for (JavaIndex.Type t : ix.types) for (JavaIndex.Method m : t.methods) for (JavaIndex.Call c : m.calls) {
            if (c.args.isEmpty()) continue;
            String s = ix.string(c.args.get(0), t);
            if (s == null) continue;
            if (Set.of("durable", "nonDurable").contains(c.name) && String.valueOf(c.receiver).endsWith("QueueBuilder")) declared.add(resolve(s, t.module));
            if (Set.of("topicExchange", "directExchange", "fanoutExchange", "headersExchange").contains(c.name)) exchanges.add(resolve(s, t.module));
        }
        for (JavaIndex.Type t : ix.types) for (JavaIndex.Method m : t.methods) new com.sun.source.util.TreeScanner<Void, Void>() {
            @Override public Void visitNewClass(NewClassTree n, Void p) {
                String type = JavaIndex.simple(n.getIdentifier());
                String s = n.getArguments().isEmpty() ? null : ix.string(n.getArguments().get(0), t);
                if (s != null && type.equals("Queue")) declared.add(resolve(s, t.module));
                if (s != null && type.endsWith("Exchange")) exchanges.add(resolve(s, t.module));
                return super.visitNewClass(n, p);
            }
        }.scan(m.tree, null);
        for (Map.Entry<String, List<Endpoint>> e : cons.entrySet()) {
            String q = e.getKey();
            if (q.startsWith("declared:") || q.startsWith("?")) continue;
            if (declared.contains(q) || declared.isEmpty() && exchanges.isEmpty()) continue;
            Endpoint x = e.getValue().get(0);
            String near = nearest(q, declared);
            add(near != null ? Sev.HIGH : Sev.MEDIUM, near != null ? "DEFECT" : "RISK", "MESSAGING", "RABBIT_QUEUE_NOT_DECLARED", x.loc(), x.method().owner.name + "." + x.method().name + "() listens to queue \"" + q
                    + "\", which no Queue bean declares" + (near != null ? "; a queue \"" + near + "\" is declared" : "") + ": the listener container fails to start unless the queue exists on the broker",
                    "declared queues: " + declared, "declare the queue (Queue bean or queuesToDeclare), or fix the name");
        }
        for (Map.Entry<String, List<Endpoint>> e : prod.entrySet()) {
            String ex = e.getKey().substring(0, e.getKey().indexOf('/'));
            if (ex.isEmpty() || ex.startsWith("?") || exchanges.isEmpty() || exchanges.contains(ex)) continue;
            Endpoint x = e.getValue().get(0);
            String near = nearest(ex, exchanges);
            add(near != null ? Sev.HIGH : Sev.MEDIUM, near != null ? "DEFECT" : "RISK", "MESSAGING", "RABBIT_EXCHANGE_NOT_DECLARED", x.loc(), x.method().owner.name + "." + x.method().name + "() publishes to exchange \""
                    + ex + "\", which no Exchange bean declares" + (near != null ? "; \"" + near + "\" is declared" : "") + ": the broker closes the channel (404 NOT_FOUND) and the message is lost",
                    "declared exchanges: " + exchanges, "declare the exchange, or fix the name");
        }
    }

    private void schemas() {
        Map<String, List<Endpoint>> byDest = new LinkedHashMap<>();
        for (Endpoint e : endpoints) if (!e.destination().startsWith("?") && e.payloadType() != null) byDest.computeIfAbsent(e.broker() + ":" + e.destination(), k -> new ArrayList<>()).add(e);
        for (Map.Entry<String, List<Endpoint>> d : byDest.entrySet()) {
            for (Endpoint p : d.getValue()) {
                if (!p.role().equals("producer")) continue;
                JavaIndex.Type pt = ix.type(p.payloadType(), p.module());
                for (Endpoint c : d.getValue()) {
                    if (!c.role().equals("consumer") || c.payloadType().equals("String") || c.payloadType().equals("byte[]") || c.payloadType().equals("Object")) continue;
                    JavaIndex.Type ct = ix.type(c.payloadType(), c.module());
                    if (pt == null || ct == null) continue;
                    Map<String, String> pf = props(pt), cf = props(ct);
                    List<String> missing = new ArrayList<>(), typeDiff = new ArrayList<>();
                    for (Map.Entry<String, String> f : cf.entrySet()) {
                        if (!pf.containsKey(f.getKey())) missing.add(f.getKey());
                        else if (!boxed(pf.get(f.getKey())).equals(boxed(f.getValue()))) typeDiff.add(f.getKey() + " (" + pf.get(f.getKey()) + " -> " + f.getValue() + ")");
                    }
                    String dest = d.getKey().substring(d.getKey().indexOf(':') + 1);
                    if (!missing.isEmpty() || !typeDiff.isEmpty())
                        add(Sev.MEDIUM, "RISK", "MESSAGING", "EVENT_SCHEMA_MISMATCH", c.loc(), "\"" + dest + "\": the consumer reads " + ct.name + " but the producer at " + p.loc() + " sends " + pt.name
                                + (missing.isEmpty() ? "" : "; fields never sent (null or default after JSON): " + String.join(", ", missing))
                                + (typeDiff.isEmpty() ? "" : "; fields with another type (deserialization fails or truncates): " + String.join(", ", typeDiff)),
                                pt.loc() + " / " + ct.loc(), "share one event type (or a schema), or align the field names and types");
                    if (!pt.fqn().equals(ct.fqn()) && typeHeadersUsed(c.module()) && jsonDeserializer(c.module()) && addsTypeHeaders(p.module()))
                        add(Sev.MEDIUM, "DEFECT", "MESSAGING", "KAFKA_TYPE_HEADER_MISMATCH", c.loc(), "\"" + dest + "\": the producer's JsonSerializer adds the type header " + pt.fqn()
                                + ", and the consumer's JsonDeserializer uses it, but the consumer expects " + ct.fqn() + ": the class in the header is missing or not trusted there",
                                pt.loc() + " / " + ct.loc(), "set spring.json.use.type.headers=false with spring.json.value.default.type on the consumer, or map types with spring.json.type.mapping");
                }
            }
        }
    }

    private Map<String, String> props(JavaIndex.Type t) {
        Map<String, String> r = new LinkedHashMap<>();
        for (JavaIndex.Field f : t.fields) if (!f.isStatic) r.put(f.name, JavaIndex.stripGenerics(f.type));
        if (t.kind.equals("record")) for (JavaIndex.Method m : t.methods) if (m.constructor) for (JavaIndex.Param p : m.params) r.putIfAbsent(p.name, JavaIndex.stripGenerics(p.type));
        return r;
    }

    private static String boxed(String t) {
        switch (t) {
            case "int": return "Integer"; case "long": return "Long"; case "double": return "Double"; case "boolean": return "Boolean";
            case "float": return "Float"; case "short": return "Short"; case "byte": return "Byte"; case "char": return "Character";
            default: return t;
        }
    }

    private boolean jsonDeserializer(Path module) {
        String v = config(module, "spring.kafka.consumer.value-deserializer");
        String delegate = config(module, "spring.kafka.consumer.properties.spring.deserializer.value.delegate.class");
        return v != null && v.contains("Json") || delegate != null && delegate.contains("Json") || present("JsonDeserializer", "JacksonJsonDeserializer") != null;
    }

    /** The producer module is configured with a JSON serializer that adds type headers (the JsonSerializer default). */
    private boolean addsTypeHeaders(Path module) {
        JavaIndex.ModuleConfig c = ix.configs.get(module);
        if (c == null) return false;
        String v = c.get("spring.kafka.producer.value-serializer");
        if (v == null || !v.contains("Json")) return false;
        for (Map.Entry<String, String> e : c.props.entrySet())
            if (e.getKey().endsWith("spring.json.add.type.headers") && "false".equalsIgnoreCase(e.getValue().strip())) return false;
        return true;
    }

    private boolean typeHeadersUsed(Path module) {
        JavaIndex.ModuleConfig c = ix.configs.get(module);
        if (c == null) return true;
        for (Map.Entry<String, String> e : c.props.entrySet()) {
            String k = e.getKey();
            if (k.endsWith("spring.json.use.type.headers") && "false".equalsIgnoreCase(e.getValue().strip())) return false;
            if (k.endsWith("spring.json.type.mapping")) return false;
        }
        return present("setUseTypeHeaders", "ignoreTypeHeaders", "setTypeMapper", "typeMapper") == null;
    }

    /** A Spring Kafka listener (not a Spring Cloud Stream binding, whose error handling and conversion are the binder's). */
    private static boolean kafkaListener(Endpoint e) {
        return e.broker().equals("kafka") && e.role().equals("consumer") && (e.method().ann("KafkaListener") != null || e.method().ann("KafkaHandler") != null);
    }

    private void kafkaConfig() {
        Set<Path> consumerModules = new LinkedHashSet<>();
        for (Endpoint e : endpoints) if (kafkaListener(e)) consumerModules.add(e.module());
        for (Endpoint e : endpoints) if (e.role().equals("consumer") && !kafkaListener(e) && e.method().ann("RabbitListener") == null && e.method().ann("RabbitHandler") == null)
            notes.add(e.loc() + ": Spring Cloud Stream consumer; binder retry, DLQ and deserialization settings are not checked");
        for (Path mod : consumerModules) {
            Endpoint first = endpoints.stream().filter(e -> e.module().equals(mod) && kafkaListener(e)).findFirst().orElseThrow();
            if (!jsonDeserializer(mod)) continue;
            JavaIndex.ModuleConfig c = ix.configs.get(mod);
            boolean trusted = c != null && c.props.keySet().stream().anyMatch(k -> k.endsWith("spring.json.trusted.packages")) || present("addTrustedPackages", "setTrustedPackages", "TRUSTED_PACKAGES", "trustedPackages") != null;
            String payloadPkg = null;
            JavaIndex.Type pt = first.payloadType() == null ? null : ix.type(first.payloadType(), mod);
            if (pt != null) payloadPkg = pt.pkg;
            if (!trusted && typeHeadersUsed(mod) && pt != null)
                add(Sev.HIGH, "DEFECT", "MESSAGING", "KAFKA_UNTRUSTED_PACKAGE", first.loc(), "the Kafka consumer deserializes JSON with type headers, but no trusted packages are configured: "
                        + pt.fqn() + " is outside the default trusted packages (java.lang, java.util, …), so deserialization fails", "no spring.json.trusted.packages",
                        "set spring.kafka.consumer.properties.spring.json.trusted.packages=" + payloadPkg);
            String v = c == null ? null : c.get("spring.kafka.consumer.value-deserializer");
            boolean ehd = v != null && v.contains("ErrorHandlingDeserializer") || present("ErrorHandlingDeserializer") != null;
            if (!ehd) add(Sev.MEDIUM, "RISK", "MESSAGING", "KAFKA_POISON_PILL", first.loc(), "the Kafka consumer uses a JSON deserializer without ErrorHandlingDeserializer: one malformed record fails every poll and blocks the partition",
                    "value-deserializer: " + (v == null ? "set in code" : v), "wrap it: value-deserializer=ErrorHandlingDeserializer with spring.deserializer.value.delegate.class");
        }
        if (!consumerModules.isEmpty() && present("DeadLetterPublishingRecoverer", "RetryableTopic", "DltHandler", "setCommonErrorHandler", "CommonErrorHandler") == null) {
            Endpoint first = endpoints.stream().filter(DataIntel::kafkaListener).findFirst().orElseThrow();
            add(Sev.MEDIUM, "RISK", "MESSAGING", "KAFKA_NO_DEAD_LETTER", first.loc(), "Kafka listeners have no dead-letter handling (DeadLetterPublishingRecoverer, @RetryableTopic): with the default error handler a record that keeps failing is logged after 10 attempts and skipped, so the event is lost",
                    "no recoverer found in the scanned code", "configure a DefaultErrorHandler with a DeadLetterPublishingRecoverer, or @RetryableTopic");
        }
    }

    private void rabbitConfig() {
        Endpoint first = endpoints.stream().filter(e -> e.broker().equals("rabbit") && e.role().equals("consumer")).findFirst().orElse(null);
        if (first == null) return;
        boolean dlx = present("deadLetterExchange", "RejectAndDontRequeueRecoverer", "AmqpRejectAndDontRequeueException", "RepublishMessageRecoverer", "ImmediateRequeueAmqpException") != null
                || allStrings.stream().anyMatch(s -> s.contains("x-dead-letter-exchange")) || anyConfig("x-dead-letter-exchange");
        String requeue = config(first.module(), "spring.rabbitmq.listener.simple.default-requeue-rejected");
        if (!dlx && !"false".equalsIgnoreCase(requeue))
            add(Sev.MEDIUM, "RISK", "MESSAGING", "RABBIT_REQUEUE_LOOP", first.loc(), "RabbitMQ listeners requeue a message whose processing throws (default-requeue-rejected=true) and no dead-letter exchange is configured: a message that always fails is redelivered forever",
                    "no DLX, no reject recoverer", "declare the queue with x-dead-letter-exchange and set default-requeue-rejected=false (or retry with RejectAndDontRequeueRecoverer)");
    }

    /** Side effects a method performs directly or through one level of calls into project beans. */
    private Set<String> effects(JavaIndex.Method m, int depth, Set<JavaIndex.Method> seen) {
        Set<String> r = new LinkedHashSet<>();
        if (!seen.add(m) || depth > 2) return r;
        for (JavaIndex.Call c : m.calls) {
            String rt = JavaIndex.receiverType(m, c);
            if (rt != null && isRepository(rt, m.owner.module) && REPO_WRITE.matcher(c.name).matches()) r.add("db:" + rt + "." + c.name);
            if (rt != null && (rt.startsWith("KafkaTemplate") || rt.equals("RabbitTemplate") || rt.equals("AmqpTemplate") || rt.equals("StreamBridge") || rt.equals("KafkaOperations"))
                    && Set.of("send", "convertAndSend", "sendDefault").contains(c.name)) r.add("publish:" + rt + "." + c.name);
            if (rt != null && ix.type(rt, m.owner.module) != null && ix.type(rt, m.owner.module).ann("FeignClient") != null && MUTATING.matcher(c.name).matches()) r.add("remote:" + rt + "." + c.name);
            if (rt != null && JavaIndex.CONTAINERS.contains(rt)) continue;
            JavaIndex.Type target = rt == null ? (c.receiver == null || c.receiver.equals("this") ? m.owner : null) : ix.type(rt, m.owner.module);
            if (target != null && !target.kind.equals("interface")) for (JavaIndex.Method x : target.methods(c.name)) r.addAll(effects(x, depth + 1, seen));
            else if (target != null) for (JavaIndex.Type impl : ix.types) if (impl.interfaces.contains(target.name)) for (JavaIndex.Method x : impl.methods(c.name)) r.addAll(effects(x, depth + 1, seen));
        }
        return r;
    }

    private boolean idempotencyEvidence(JavaIndex.Method m, int depth, Set<JavaIndex.Method> seen) {
        if (!seen.add(m) || depth > 2) return false;
        for (String i : m.identifiers) if (IDEMPOTENCY.matcher(i).matches()) return true;
        for (JavaIndex.Call c : m.calls) {
            String rt = JavaIndex.receiverType(m, c);
            JavaIndex.Type target = rt == null ? (c.receiver == null || c.receiver.equals("this") ? m.owner : null) : ix.type(rt, m.owner.module);
            if (target == null) continue;
            List<JavaIndex.Method> ms = new ArrayList<>(target.methods(c.name));
            if (target.kind.equals("interface")) for (JavaIndex.Type impl : ix.types) if (impl.interfaces.contains(target.name)) ms.addAll(impl.methods(c.name));
            for (JavaIndex.Method x : ms) if (idempotencyEvidence(x, depth + 1, seen)) return true;
        }
        return false;
    }

    private void consumers() {
        Set<JavaIndex.Method> done = new HashSet<>();
        for (Endpoint e : endpoints) {
            if (!e.role().equals("consumer") || !done.add(e.method())) continue;
            Set<String> fx = effects(e.method(), 0, new HashSet<>());
            if (fx.isEmpty() || idempotencyEvidence(e.method(), 0, new HashSet<>())) continue;
            add(Sev.MEDIUM, "RISK", "MESSAGING", "CONSUMER_NOT_IDEMPOTENT", e.loc(), e.method().owner.name + "." + e.method().name + "() handles " + e.broker() + " messages from \"" + e.destination()
                    + "\" with side effects (" + String.join(", ", new ArrayList<>(fx).subList(0, Math.min(3, fx.size()))) + ") and no duplicate check: brokers deliver at least once, so a redelivery repeats them",
                    "no processed-id check, unique event id or inbox table found in the handler or the methods it calls", "record processed message ids (inbox table or unique constraint) and skip duplicates");
        }
    }

    private void dualWrites() {
        boolean outbox = ix.types.stream().anyMatch(t -> t.name.toLowerCase(Locale.ROOT).contains("outbox")) || allStrings.stream().anyMatch(s -> s.toLowerCase(Locale.ROOT).contains("outbox"));
        if (outbox) { notes.add("an outbox type or table exists; dual writes were not reported"); return; }
        for (JavaIndex.Type t : ix.types) {
            if (t.test || !ix.isBean(t)) continue;
            for (JavaIndex.Method m : t.methods) {
                if (m.ann("TransactionalEventListener") != null) continue;
                Set<String> fx = effects(m, 1, new HashSet<>());   // own calls plus one level
                boolean db = fx.stream().anyMatch(x -> x.startsWith("db:")), pub = fx.stream().anyMatch(x -> x.startsWith("publish:"));
                if (!db || !pub || !directly(m, fx)) continue;
                boolean tx = effectiveTx(m);
                add(Sev.MEDIUM, "RISK", "MESSAGING", "DUAL_WRITE", m.loc(), t.name + "." + m.name + "() writes to the database and publishes a message in one method without an outbox: "
                        + (tx ? "the message leaves before the transaction commits, so a rollback leaves consumers acting on data that never existed"
                              : "the two writes are not atomic, so a failure between them loses the message or leaves it without the row"),
                        String.join(", ", fx), "write the event to an outbox table in the same transaction and publish it from there (or publish after commit with @TransactionalEventListener)");
            }
        }
    }

    /** Only report the method that does both itself, or whose own calls do: not every caller up the chain. */
    private boolean directly(JavaIndex.Method m, Set<String> fx) {
        Set<String> own = new HashSet<>();
        for (JavaIndex.Call c : m.calls) {
            String rt = JavaIndex.receiverType(m, c);
            if (rt != null) own.add(rt + "." + c.name);
        }
        return fx.stream().anyMatch(x -> own.contains(x.substring(x.indexOf(':') + 1)));
    }

    private void sagas() {
        for (JavaIndex.Type t : ix.types) {
            if (t.test || !ix.isBean(t)) continue;
            boolean classCompensates = t.methods.stream().anyMatch(m -> COMPENSATION.matcher(m.name).matches() || m.calls.stream().anyMatch(c -> COMPENSATION.matcher(c.name).matches()));
            for (JavaIndex.Method m : t.methods) {
                List<String> remote = new ArrayList<>();
                for (JavaIndex.Call c : m.calls) {
                    String rt = JavaIndex.receiverType(m, c);
                    JavaIndex.Type target = rt == null ? null : ix.type(rt, t.module);
                    boolean client = target != null && (target.ann("FeignClient") != null || target.methods.stream().anyMatch(x -> x.anns.keySet().stream().anyMatch(a -> a.endsWith("Exchange"))));
                    if (client && MUTATING.matcher(c.name).matches()) remote.add(rt + "." + c.name + "()");
                }
                if (remote.size() < 2 || classCompensates) continue;
                add(Sev.MEDIUM, "RISK", "MESSAGING", "SAGA_NO_COMPENSATION", m.loc(), t.name + "." + m.name + "() changes state in " + remote.size() + " remote services (" + String.join(", ", remote)
                        + ") and the class has no compensating step (cancel, refund, release, …): if a later call fails, the earlier ones stay applied",
                        String.join(", ", remote), "add compensating calls for each completed step on failure, or model the flow as a saga with explicit compensation");
            }
        }
    }

    // ------------------------------------------------------------------ CLI

    static final String NOTE = "Static analysis of source and configuration (javac parse trees, no classpath). DEFECT: decided from the code and configuration. "
            + "RISK: depends on data, load or infrastructure the scan cannot see; confirm before calling it a bug. Profiles, environment variables and code outside the scan are not evaluated.";

    static int command(Path root, Charset fallback, boolean json, String failOn, PrintStream out) throws IOException {
        if (!JavaIndex.available()) {
            out.println(json ? "{\"available\":false,\"reason\":\"no system Java compiler: run the engine with a JDK, not a JRE\"}"
                    : "Data/messaging analysis is not available: no system Java compiler (run the engine with a JDK, not a JRE).");
            return 4;
        }
        JavaIndex ix = JavaIndex.load(root, fallback == null ? StandardCharsets.UTF_8 : fallback);
        long t0 = System.nanoTime();
        DataIntel d = analyze(ix);
        long ms = ix.millis + (System.nanoTime() - t0) / 1_000_000;
        int h = 0, md = 0, l = 0;
        for (Finding f : d.findings) { if (f.sev() == Sev.HIGH) h++; else if (f.sev() == Sev.MEDIUM) md++; else l++; }
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "data-messaging-analysis");
            o.put("files", ix.files);
            o.put("types", ix.types.size());
            o.put("elapsedMillis", ms);
            o.put("capped", ix.capped);
            o.put("totals", Map.of("HIGH", h, "MEDIUM", md, "LOW", l));
            List<Object> fs = new ArrayList<>();
            for (Finding f : d.findings) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("severity", f.sev().name()); x.put("kind", f.kind()); x.put("area", f.area()); x.put("code", f.code()); x.put("location", f.where());
                x.put("message", Redactor.clean(f.message())); x.put("evidence", Redactor.clean(f.evidence())); x.put("fix", f.fix());
                fs.add(x);
            }
            o.put("findings", fs);
            List<Object> eps = new ArrayList<>();
            for (Endpoint e : d.endpoints) eps.add(Map.of("broker", e.broker(), "role", e.role(), "destination", e.destination(), "location", e.loc(), "payload", String.valueOf(e.payloadType())));
            o.put("messaging", eps);
            o.put("notes", new ArrayList<>(d.notes));
            o.put("parseErrors", ix.parseErrors);
            o.put("note", NOTE);
            out.println(Json.write(o));
        } else {
            out.println("GUARDIAN DATA & MESSAGING CHECK v" + Guardian.VERSION + " | files=" + ix.files + " types=" + ix.types.size() + " findings=" + d.findings.size()
                    + " (HIGH " + h + ", MEDIUM " + md + ", LOW " + l + ") " + ms + " ms" + (ix.capped ? " capped=true" : ""));
            int i = 0;
            for (Finding f : d.findings) {
                out.println();
                out.println("[" + (++i) + "] " + f.sev() + " " + f.kind() + " " + f.code() + "  " + f.where());
                out.println("    " + Redactor.clean(f.message()));
                out.println("    evidence: " + Redactor.shorten(Redactor.clean(f.evidence()), 400));
                out.println("    fix: " + f.fix());
            }
            if (!d.endpoints.isEmpty()) {
                out.println();
                out.println("Messaging map:");
                for (Endpoint e : d.endpoints) out.println("  " + e.broker() + " " + e.role() + " " + e.destination() + (e.payloadType() == null ? "" : " <" + e.payloadType() + ">") + "  " + e.loc());
            }
            if (!d.notes.isEmpty()) {
                out.println();
                out.println("Notes:");
                for (String n : d.notes) out.println("  - " + n);
            }
            if (!ix.parseErrors.isEmpty()) out.println("Parse errors (files partly analysed): " + ix.parseErrors.size());
            out.println(NOTE);
        }
        return failCode(failOn, d.findings.stream().map(f -> f.sev().ordinal()).toList());
    }

    /** Exit code for --fail-on high|medium|low over severity ordinals (0 = HIGH, 1 = MEDIUM, 2 = LOW). */
    static int failCode(String failOn, List<Integer> severities) {
        if (failOn == null) return 0;
        int limit = switch (failOn.toLowerCase(Locale.ROOT)) { case "high" -> 0; case "medium" -> 1; case "low" -> 2; default -> throw new IllegalArgumentException("--fail-on must be high, medium or low"); };
        for (int s : severities) if (s <= limit) return 1;
        return 0;
    }
}
