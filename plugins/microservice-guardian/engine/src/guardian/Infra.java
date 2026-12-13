package guardian;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deployment checks: Kubernetes and OpenShift manifests (workloads, Services, Ingresses, Routes, HPAs, Secrets,
 * ConfigMaps), Dockerfiles and Compose hardening, each linked to the Spring Boot module it runs so that ports, probe
 * paths, heap sizes and environment overrides are compared with the application's effective configuration. Static and
 * read-only: Helm templates are not rendered, Kustomize overlays are not merged, nothing is applied to a cluster.
 */
final class Infra {
    record Finding(String sev, String kind, String code, String where, String message, String evidence, String fix) {}

    /** A Kubernetes/OpenShift object from a manifest file. */
    record Res(String kind, String name, String apiVersion, MiniYaml.Node node, String file, int line) {
        String where() { return file + ":" + line; }
        String label() { return kind + "/" + name; }
    }

    static final Set<String> WORKLOADS = Set.of("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "DeploymentConfig", "Job", "CronJob", "Pod");
    static final Pattern DOCKERFILE = Pattern.compile("dockerfile(\\.[\\w.-]+)?|[\\w.-]+\\.dockerfile|containerfile");
    static final Pattern COMPOSE = Pattern.compile("(docker-)?compose(\\.[\\w-]+)?\\.ya?ml");
    static final Pattern XMX = Pattern.compile("-Xmx(\\d+)([kKmMgGtT]?)\\b");
    static final Pattern MAX_RAM = Pattern.compile("-XX:MaxRAMPercentage=(\\d+(?:\\.\\d+)?)");
    static final Pattern SECRET_NAME = Pattern.compile("(?i).*(password|passwd|pwd|secret|token|api[-_]?key|apikey|credentials?|private[-_]?key|access[-_]?key)");
    static final Pattern SECRET_FILE = Pattern.compile("(?i)(^|[/\\s])(\\.env|id_rsa|id_ed25519|[\\w.-]*\\.pem|[\\w.-]*\\.key|[\\w.-]*\\.p12|[\\w.-]*\\.jks|credentials(\\.json)?|\\.npmrc|\\.netrc|settings\\.xml)(\\s|$)");

    final Path root;
    final Charset fallback;
    final ConfigModel config;
    final List<Res> resources = new ArrayList<>();
    final List<ConfigModel.Target> targets = new ArrayList<>();
    final List<Finding> findings = new ArrayList<>();
    final List<String> unresolved = new ArrayList<>();
    final Set<String> notes = new LinkedHashSet<>();
    final Map<Path, String> heapFromImage = new LinkedHashMap<>();   // module dir -> JVM options from its Dockerfile
    final Map<ConfigModel.Target, Res> targetWorkload = new LinkedHashMap<>();
    final Map<ConfigModel.Target, MiniYaml.Node> targetContainer = new LinkedHashMap<>();
    final Map<ConfigModel.Target, MiniYaml.Node> targetCompose = new LinkedHashMap<>();
    int manifests, dockerfiles, composeFiles;
    boolean openshift;

    private Infra(Path root, Charset fallback, ConfigModel config) { this.root = root; this.fallback = fallback; this.config = config; }

    static Infra scan(Path root, Charset fallback) throws IOException {
        Infra in = new Infra(root, fallback, ConfigModel.load(root, fallback));
        in.dockerfiles();
        in.manifests();
        in.compose();
        return in;
    }

    private void add(String sev, String kind, String code, String where, String message, String evidence, String fix) {
        findings.add(new Finding(sev, kind, code, where, message, evidence, fix));
    }

    // ------------------------------------------------------------------ quantities

    /** Kubernetes memory quantity in bytes, or -1. */
    static long bytes(String q) {
        if (q == null) return -1;
        Matcher m = Pattern.compile("(\\d+(?:\\.\\d+)?)\\s*(Ki|Mi|Gi|Ti|k|K|M|G|T)?").matcher(q.strip());
        if (!m.matches()) return -1;
        double v = Double.parseDouble(m.group(1));
        String u = m.group(2) == null ? "" : m.group(2);
        double f = switch (u) {
            case "Ki" -> 1024; case "Mi" -> 1024.0 * 1024; case "Gi" -> 1024.0 * 1024 * 1024; case "Ti" -> 1024.0 * 1024 * 1024 * 1024;
            case "k", "K" -> 1e3; case "M" -> 1e6; case "G" -> 1e9; case "T" -> 1e12; default -> 1;
        };
        return (long) (v * f);
    }

    /** CPU quantity in millicores, or -1. */
    static long millicores(String q) {
        if (q == null) return -1;
        String s = q.strip();
        try { return s.endsWith("m") ? Long.parseLong(s.substring(0, s.length() - 1)) : (long) (Double.parseDouble(s) * 1000); } catch (NumberFormatException e) { return -1; }
    }

    /** Compose memory like 512m / 1g / 1.5G, in bytes, or -1. */
    static long composeBytes(String q) {
        if (q == null) return -1;
        Matcher m = Pattern.compile("(?i)(\\d+(?:\\.\\d+)?)\\s*([kmgt]?)b?").matcher(q.strip());
        if (!m.matches()) return -1;
        double v = Double.parseDouble(m.group(1));
        int p = "kmgt".indexOf(m.group(2).toLowerCase(Locale.ROOT)) + 1;
        return (long) (v * Math.pow(1024, p));
    }

    static long xmx(String opts) {
        if (opts == null) return -1;
        Matcher m = XMX.matcher(opts);
        long r = -1;
        while (m.find()) {
            long v = Long.parseLong(m.group(1));
            int p = "kmgt".indexOf(m.group(2).toLowerCase(Locale.ROOT)) + 1;
            r = m.group(2).isEmpty() ? v : (long) (v * Math.pow(1024, p));
        }
        return r;
    }

    static String mib(long b) { return b < 0 ? "?" : (b % (1024L * 1024 * 1024) == 0 ? b / (1024L * 1024 * 1024) + " GiB" : Math.round(b / (1024.0 * 1024)) + " MiB"); }

    // ------------------------------------------------------------------ Dockerfiles

    private void dockerfiles() throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> DOCKERFILE.matcher(n).matches(), true, 300);
        for (Path p : scan.files()) {
            dockerfiles++;
            String rel = TextFiles.rel(root, p);
            List<String[]> ins = instructions(TextFiles.readAll(p, fallback));   // {INSTR, args, line}
            Set<String> stages = new LinkedHashSet<>();
            int lastFrom = -1;
            for (int i = 0; i < ins.size(); i++) if (ins.get(i)[0].equals("FROM")) lastFrom = i;
            String user = null;
            List<String> exposed = new ArrayList<>();
            StringBuilder jvm = new StringBuilder();
            for (int i = 0; i < ins.size(); i++) {
                String[] x = ins.get(i);
                String where = rel + ":" + x[2];
                switch (x[0]) {
                    case "FROM": {
                        String[] parts = x[1].replaceAll("--platform=\\S+\\s*", "").strip().split("\\s+");
                        String image = parts[0];
                        if (parts.length >= 3 && parts[1].equalsIgnoreCase("AS")) stages.add(parts[2].toLowerCase(Locale.ROOT));
                        if (stages.contains(image.toLowerCase(Locale.ROOT)) && !(parts.length >= 3 && parts[2].equalsIgnoreCase(image)) || image.equals("scratch") || image.contains("$")) break;
                        if (!image.contains("@sha256:") && (!tagOf(image).isPresent() || tagOf(image).get().equals("latest")))
                            add("MEDIUM", "RISK", "DOCKER_IMAGE_NOT_PINNED", where, "FROM " + image + " uses " + (tagOf(image).isPresent() ? "the latest tag" : "no tag (latest)")
                                    + ": every build can pull a different base image (new JDK, new OS packages)", "FROM " + image, "pin a version tag (for example eclipse-temurin:21-jre) or a digest");
                        if (i == lastFrom) user = null;
                        break;
                    }
                    case "USER": if (i > lastFrom) user = x[1].strip(); break;
                    case "EXPOSE": if (i > lastFrom) for (String s : x[1].split("\\s+")) exposed.add(s.replaceAll("/.*", "")); break;
                    case "ENV": case "ARG": {
                        for (String[] kv : envPairs(x[1])) {
                            if (kv[0].matches("(?i)JAVA_TOOL_OPTIONS|JAVA_OPTS|JDK_JAVA_OPTIONS")) jvm.append(' ').append(kv[1]);
                            if (!SECRET_NAME.matcher(kv[0]).matches() || kv[1] == null || kv[1].isBlank() || kv[1].startsWith("$")) continue;
                            add("HIGH", "DEFECT", "DOCKER_SECRET_IN_IMAGE", where, x[0] + " " + kv[0] + " has a literal value: it is stored in the image " + (x[0].equals("ARG") ? "history" : "configuration")
                                    + " and readable by anyone who can pull the image", kv[0] + " -> value hidden (" + kv[1].length() + " chars)",
                                    "pass it at runtime from a secret (Kubernetes Secret, Compose secret) or use RUN --mount=type=secret during the build");
                        }
                        break;
                    }
                    case "COPY": case "ADD": {
                        String args = x[1].replaceAll("--\\S+\\s*", "");
                        Matcher sf = SECRET_FILE.matcher(" " + args.replaceAll("\\s+\\S+$", "") + " ");
                        if (sf.find()) add("HIGH", "DEFECT", "DOCKER_SECRET_FILE_COPIED", where, x[0] + " copies " + sf.group(2).strip() + " into the image: keys and credentials become part of every layer pushed to a registry",
                                x[0] + " " + Redactor.clean(x[1]), "mount it at runtime or use a build secret; add it to .dockerignore");
                        if (x[0].equals("ADD") && args.matches("(?s).*https?://.*"))
                            add("LOW", "RISK", "DOCKER_ADD_REMOTE_URL", where, "ADD downloads a remote file without checksum verification", "ADD " + Redactor.clean(x[1]), "use RUN curl with a checksum check, or ADD --checksum=sha256:...");
                        break;
                    }
                    case "ENTRYPOINT": case "CMD": if (i > lastFrom) jvm.append(' ').append(x[1]); break;
                    default: break;
                }
            }
            if (lastFrom >= 0 && (user == null || user.matches("(?i)root|0(:0)?")))
                add("MEDIUM", "RISK", "DOCKER_RUNS_AS_ROOT", rel + ":" + ins.get(lastFrom)[2], "the final image runs as root" + (user == null ? " (no USER instruction after the last FROM)" : " (USER " + user + ")")
                        + ": a remote-code-execution bug in the application gets root inside the container", user == null ? "no USER" : "USER " + user,
                        "add a non-root user and USER <uid> after the last FROM (Kubernetes runAsNonRoot needs a numeric UID)");
            ConfigModel.Module m = config.moduleOf(p.getParent());
            if (m == null && p.getParent().getParent() != null) m = config.moduleOf(p.getParent().getParent());
            if (m != null) {
                if (jvm.length() > 0) heapFromImage.put(m.dir, jvm.toString());
                ConfigModel.Effective ef = config.effective(m, null, List.of());
                String port = config.resolve(ef, null, ef.value("server.port"), 0);
                if (port == null) port = "8080";
                if (!exposed.isEmpty() && port.matches("\\d+") && !exposed.contains(port) && !port.equals("0"))
                    add("LOW", "RISK", "DOCKER_EXPOSE_MISMATCH", rel, "the image EXPOSEs " + exposed + " but " + m.name + " listens on " + port + " (server.port" + (ef.get("server.port") == null ? " default" : ", " + ef.get("server.port").where()) + ")"
                            + ": EXPOSE is documentation only, but tools that read it (and readers) get the wrong port", "EXPOSE " + String.join(" ", exposed), "EXPOSE " + port);
            }
        }
    }

    static java.util.Optional<String> tagOf(String image) {
        String last = image.substring(image.lastIndexOf('/') + 1);
        int c = last.indexOf(':');
        return c < 0 ? java.util.Optional.empty() : java.util.Optional.of(last.substring(c + 1));
    }

    /** Dockerfile instructions with continuation lines joined: {INSTRUCTION, arguments, line}. */
    static List<String[]> instructions(String text) {
        List<String[]> out = new ArrayList<>();
        String[] lines = text.split("\\r?\\n", -1);
        StringBuilder cur = null;
        int start = 0;
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i];
            if (cur == null && (l.isBlank() || l.strip().startsWith("#"))) continue;
            if (cur == null) { cur = new StringBuilder(); start = i + 1; }
            else if (l.strip().startsWith("#")) continue;
            boolean more = l.stripTrailing().endsWith("\\");
            cur.append(more ? l.stripTrailing().substring(0, l.stripTrailing().length() - 1) : l).append(' ');
            if (!more) {
                String s = cur.toString().strip();
                int sp = s.indexOf(' ');
                out.add(new String[] {(sp < 0 ? s : s.substring(0, sp)).toUpperCase(Locale.ROOT), sp < 0 ? "" : s.substring(sp + 1).strip(), String.valueOf(start)});
                cur = null;
            }
        }
        return out;
    }

    /** ENV/ARG pairs: KEY=VALUE ..., or the legacy "KEY VALUE" form. */
    static List<String[]> envPairs(String args) {
        List<String[]> out = new ArrayList<>();
        if (!args.contains("=")) {
            String[] p = args.split("\\s+", 2);
            out.add(new String[] {p[0], p.length > 1 ? p[1] : null});
            return out;
        }
        Matcher m = Pattern.compile("([A-Za-z_][\\w.-]*)(?:=(\"[^\"]*\"|'[^']*'|\\S*))?").matcher(args);
        while (m.find()) out.add(new String[] {m.group(1), m.group(2) == null ? null : MiniYaml.unquote(m.group(2))});
        return out;
    }

    // ------------------------------------------------------------------ Kubernetes / OpenShift

    private void manifests() throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> (n.endsWith(".yaml") || n.endsWith(".yml")) && !COMPOSE.matcher(n).matches() && !ConfigModel.CONFIG_NAME.matcher(n).matches(), true, 2000);
        for (Path p : scan.files()) {
            String rel = TextFiles.rel(root, p);
            if (rel.contains("src/main/resources/") || rel.contains("src/test/") || rel.contains(".github/")) continue;
            String text = TextFiles.readAll(p, fallback);
            if (!text.contains("apiVersion") || !text.contains("kind")) continue;
            if (text.contains("{{")) { notes.add(rel + ": Helm template, not rendered — run `helm template` into a folder and scan that"); continue; }
            String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
            if (name.equals("kustomization.yaml") || name.equals("kustomization.yml")) { notes.add(rel + ": Kustomize overlay — patches are not merged; each base and overlay file is checked as written"); continue; }
            boolean any = false;
            for (MiniYaml.Node doc : MiniYaml.parseAll(text)) {
                String kind = doc.str("kind"), api = doc.str("apiVersion");
                if (kind == null || api == null) continue;
                if (kind.equals("List") && doc.get("items") != null) {
                    for (MiniYaml.Node item : MiniYaml.items(doc.get("items"))) if (item.str("kind") != null) addRes(item, rel);
                } else addRes(doc, rel);
                any = true;
            }
            if (any) manifests++;
        }
        if (manifests == 0) { notes.add("no Kubernetes or OpenShift manifest found: cluster checks skipped"); return; }
        for (Res r : resources) if (r.apiVersion().contains("openshift.io") || r.kind().equals("DeploymentConfig") || r.kind().equals("Route")) openshift = true;
        Map<String, Res> byKindName = new LinkedHashMap<>();
        for (Res r : resources) byKindName.put(r.kind() + "/" + r.name(), r);
        for (Res r : resources) if (WORKLOADS.contains(r.kind())) workload(r, byKindName);
        for (Res r : resources) {
            switch (r.kind()) {
                case "Service": service(r); break;
                case "Ingress": ingress(r, byKindName); break;
                case "Route": route(r, byKindName); break;
                case "HorizontalPodAutoscaler": hpa(r, byKindName); break;
                case "Secret": secretManifest(r); break;
                case "ConfigMap": configMap(r); break;
                default: break;
            }
        }
        exposure(byKindName);
    }

    private void addRes(MiniYaml.Node doc, String rel) {
        MiniYaml.Node md = doc.get("metadata");
        String name = md == null ? null : md.str("name");
        resources.add(new Res(doc.str("kind"), name == null ? "?" : name, doc.str("apiVersion"), doc, rel, doc.get("kind") == null ? 1 : doc.get("kind").line));
    }

    static MiniYaml.Node podSpec(Res r) {
        MiniYaml.Node s = r.node().get("spec");
        if (s == null) return null;
        return switch (r.kind()) {
            case "Pod" -> s;
            case "CronJob" -> s.path("jobTemplate", "spec", "template", "spec");
            default -> s.path("template", "spec");
        };
    }

    static Map<String, String> podLabels(Res r) {
        MiniYaml.Node l = r.kind().equals("Pod") ? r.node().path("metadata", "labels") : r.node().path("spec", "template", "metadata", "labels");
        Map<String, String> out = new LinkedHashMap<>();
        if (l != null && l.isMap()) for (Map.Entry<String, MiniYaml.Node> e : l.map.entrySet()) out.put(e.getKey(), e.getValue() == null ? null : e.getValue().scalar);
        return out;
    }

    private static List<MiniYaml.Node> containers(MiniYaml.Node spec) {
        return spec == null ? List.of() : MiniYaml.items(spec.get("containers"));
    }

    private ConfigModel.Module moduleFor(Res w, MiniYaml.Node c) {
        String image = c.str("image");
        if (image != null) {
            String repo = image.replaceAll("@.*$", "");
            String last = repo.substring(repo.lastIndexOf('/') + 1).replaceAll(":.*$", "");
            ConfigModel.Module m = config.moduleNamed(last);
            if (m != null) return m;
        }
        ConfigModel.Module m = config.moduleNamed(w.name());
        if (m == null) m = config.moduleNamed(c.str("name"));
        if (m == null) m = config.moduleNamed(podLabels(w).get("app"));
        if (m == null) m = config.moduleNamed(podLabels(w).get("app.kubernetes.io/name"));
        return m;
    }

    private void workload(Res w, Map<String, Res> byKindName) {
        MiniYaml.Node spec = podSpec(w);
        if (spec == null) return;
        boolean longRunning = !w.kind().equals("Job") && !w.kind().equals("CronJob");
        MiniYaml.Node podSc = spec.get("securityContext");
        for (String hostKey : List.of("hostNetwork", "hostPID", "hostIPC"))
            if ("true".equalsIgnoreCase(spec.str(hostKey)))
                add("HIGH", "RISK", "K8S_HOST_NAMESPACE", w.where(), w.label() + " sets " + hostKey + ": true, sharing the node's " + hostKey.substring(4) + " namespace with the pod", hostKey + ": true", "remove it unless the workload is a node agent");
        for (MiniYaml.Node v : MiniYaml.items(spec.get("volumes")))
            if (v.get("hostPath") != null) add("MEDIUM", "RISK", "K8S_HOST_PATH", w.where(), w.label() + " mounts hostPath " + v.path("hostPath", "path").scalar + ": the pod can read or change files of the node", "volume " + v.str("name"), "use a PersistentVolumeClaim, ConfigMap or emptyDir");
        if (longRunning && (w.kind().equals("Deployment") || w.kind().equals("DeploymentConfig") || w.kind().equals("StatefulSet"))) {
            String rep = w.node().path("spec", "replicas") == null ? null : w.node().path("spec", "replicas").scalar;
            boolean hpa = resources.stream().anyMatch(r -> r.kind().equals("HorizontalPodAutoscaler") && w.name().equals(r.node().path("spec", "scaleTargetRef", "name") == null ? null : r.node().path("spec", "scaleTargetRef", "name").scalar));
            if (!hpa && (rep == null || rep.equals("1")))
                add("LOW", "RISK", "K8S_SINGLE_REPLICA", w.where(), w.label() + " runs " + (rep == null ? "1 replica (replicas not set)" : "1 replica") + " without an autoscaler: a node drain, a crash or a rollout interrupts it", "replicas: " + (rep == null ? "unset" : rep), "run at least 2 replicas with a PodDisruptionBudget for services others depend on");
        }
        for (MiniYaml.Node c : containers(spec)) {
            String cname = c.str("name") == null ? "?" : c.str("name");
            String where = w.file() + ":" + c.line;
            String label = w.label() + " container " + cname;
            ConfigModel.Target t = new ConfigModel.Target(openshift && w.kind().equals("DeploymentConfig") ? "OpenShift" : "Kubernetes", w.name() + (containers(spec).size() > 1 ? "/" + cname : ""), where);
            ConfigModel.Module m = moduleFor(w, c);
            if (m != null) t.module = m.dir;
            else unresolved.add(label + " (" + where + "): image " + c.str("image") + " matches no Spring module in the scan; its configuration is not checked");
            env(t, c, byKindName);
            for (String k : List.of("command", "args")) for (MiniYaml.Node a : MiniYaml.items(c.get(k))) if (a.scalar != null) t.args.add(a.scalar);
            targets.add(t);
            targetWorkload.put(t, w);
            targetContainer.put(t, c);
            // image
            String image = c.str("image");
            if (image != null && !image.contains("@sha256:") && (tagOf(image).isEmpty() || tagOf(image).get().equals("latest")))
                add("MEDIUM", "RISK", "K8S_IMAGE_NOT_PINNED", where, label + " uses image " + image + " without a version tag: rollouts and restarts may run different code", "image: " + image, "deploy an immutable tag or digest");
            // resources
            MiniYaml.Node res = c.get("resources");
            String reqMem = str(res, "requests", "memory"), limMem = str(res, "limits", "memory"), reqCpu = str(res, "requests", "cpu"), limCpu = str(res, "limits", "cpu");
            if (longRunning && reqMem == null && reqCpu == null && limMem == null)
                add("MEDIUM", "RISK", "K8S_NO_RESOURCES", where, label + " sets no resource requests or limits: the scheduler cannot place it by need, it is evicted first under pressure, and the JVM sizes its heap from the node's memory",
                        "resources: none", "set requests (cpu, memory) and a memory limit; size the heap as a percentage (-XX:MaxRAMPercentage) of the limit");
            else if (longRunning && limMem == null)
                add("LOW", "RISK", "K8S_NO_MEMORY_LIMIT", where, label + " has no memory limit: the JVM sizes its default heap from the node's memory, and a leak affects other pods on the node", "requests.memory=" + reqMem, "set limits.memory");
            if (bytes(reqMem) > 0 && bytes(limMem) > 0 && bytes(reqMem) > bytes(limMem))
                add("HIGH", "DEFECT", "K8S_REQUEST_ABOVE_LIMIT", where, label + " requests more memory (" + reqMem + ") than its limit (" + limMem + "): the API server rejects the pod", "requests.memory=" + reqMem + " limits.memory=" + limMem, "make the request less than or equal to the limit");
            if (millicores(reqCpu) > 0 && millicores(limCpu) > 0 && millicores(reqCpu) > millicores(limCpu))
                add("HIGH", "DEFECT", "K8S_REQUEST_ABOVE_LIMIT", where, label + " requests more CPU (" + reqCpu + ") than its limit (" + limCpu + "): the API server rejects the pod", "requests.cpu=" + reqCpu + " limits.cpu=" + limCpu, "make the request less than or equal to the limit");
            heap(label, where, t, bytes(limMem), "limits.memory " + limMem);
            // security context
            MiniYaml.Node sc = c.get("securityContext");
            if ("true".equalsIgnoreCase(str(sc, "privileged")))
                add("HIGH", "RISK", "K8S_PRIVILEGED", where, label + " runs privileged: it has full access to the node's devices and kernel", "securityContext.privileged: true", "remove privileged; add only the capability needed");
            for (MiniYaml.Node cap : MiniYaml.items(sc == null ? null : sc.path("capabilities", "add")))
                if (cap.scalar != null && cap.scalar.matches("(?i)SYS_ADMIN|NET_ADMIN|ALL|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH"))
                    add("HIGH", "RISK", "K8S_DANGEROUS_CAPABILITY", where, label + " adds capability " + cap.scalar, "capabilities.add: " + cap.scalar, "drop ALL and add only what the process needs");
            String runAsUser = first(str(sc, "runAsUser"), str(podSc, "runAsUser")), nonRoot = first(str(sc, "runAsNonRoot"), str(podSc, "runAsNonRoot"));
            if ("0".equals(runAsUser))
                add("HIGH", "RISK", "K8S_RUNS_AS_ROOT", where, label + " runs as UID 0 (root)", "runAsUser: 0", "run as a non-root UID and set runAsNonRoot: true");
            else if (runAsUser == null && !"true".equalsIgnoreCase(nonRoot) && !openshift)
                add("MEDIUM", "RISK", "K8S_RUNS_AS_ROOT", where, label + " does not set runAsNonRoot or runAsUser: it runs as the image's user, which is root unless the Dockerfile sets USER", "securityContext: runAsNonRoot not set", "set runAsNonRoot: true (and a numeric USER in the image)");
            if (openshift && runAsUser != null && !runAsUser.equals("0"))
                add("MEDIUM", "RISK", "OPENSHIFT_FIXED_UID", where, label + " fixes runAsUser: " + runAsUser + ": OpenShift's restricted SCC assigns each namespace a UID range and rejects pods that ask for a UID outside it", "runAsUser: " + runAsUser,
                        "remove runAsUser and make the image work with an arbitrary UID in group 0, or grant an SCC that allows the UID");
            if (!"false".equalsIgnoreCase(str(sc, "allowPrivilegeEscalation")) && longRunning)
                add("LOW", "RISK", "K8S_PRIVILEGE_ESCALATION", where, label + " does not set allowPrivilegeEscalation: false", "securityContext.allowPrivilegeEscalation not false", "set allowPrivilegeEscalation: false");
            // literal secrets in env
            for (MiniYaml.Node e : MiniYaml.items(c.get("env"))) {
                String n = e.str("name"), v = e.str("value");
                if (n != null && v != null && !v.isBlank() && SECRET_NAME.matcher(n).matches() && !v.startsWith("$("))
                    add("HIGH", "DEFECT", "K8S_SECRET_IN_ENV", w.file() + ":" + e.line, label + " sets " + n + " as a literal value in the manifest: anyone who can read the repository or the pod spec sees it",
                            n + " -> value hidden (" + v.length() + " chars)", "use valueFrom.secretKeyRef");
            }
            if (longRunning) probes(label, where, t, c, m);
        }
    }

    private static String first(String a, String b) { return a != null ? a : b; }

    private static String str(MiniYaml.Node n, String... path) {
        if (n == null) return null;
        MiniYaml.Node x = n.path(path);
        return x == null ? null : x.scalar;
    }

    /** Environment of a container: literal values, ConfigMap/Secret references (values resolved from manifests in the scan). */
    private void env(ConfigModel.Target t, MiniYaml.Node c, Map<String, Res> byKindName) {
        for (MiniYaml.Node e : MiniYaml.items(c.get("env"))) {
            String n = e.str("name");
            if (n == null) continue;
            String where = t.where.substring(0, t.where.lastIndexOf(':')) + ":" + e.line;
            if (e.str("value") != null) { t.env.put(n, new String[] {e.str("value"), where}); continue; }
            MiniYaml.Node cm = e.path("valueFrom", "configMapKeyRef"), sk = e.path("valueFrom", "secretKeyRef");
            if (cm != null) {
                Res r = byKindName.get("ConfigMap/" + cm.str("name"));
                String v = r == null ? null : str(r.node(), "data", cm.str("key"));
                if (r == null) t.unknownEnvSources.add("ConfigMap " + cm.str("name"));
                t.env.put(n, new String[] {v == null ? "[ConfigMap " + cm.str("name") + "/" + cm.str("key") + "]" : v, where});
            } else if (sk != null) t.env.put(n, new String[] {null, where + " (Secret " + sk.str("name") + "/" + sk.str("key") + ")"});
            else t.env.put(n, new String[] {"[" + "from field or resource" + "]", where});
        }
        for (MiniYaml.Node ef : MiniYaml.items(c.get("envFrom"))) {
            String prefix = ef.str("prefix") == null ? "" : ef.str("prefix");
            MiniYaml.Node cm = ef.get("configMapRef"), sk = ef.get("secretRef");
            String kind = cm != null ? "ConfigMap" : "Secret";
            String name = cm != null ? cm.str("name") : sk == null ? null : sk.str("name");
            if (name == null) continue;
            Res r = byKindName.get(kind + "/" + name);
            if (r == null) { t.unknownEnvSources.add(kind + " " + name); continue; }
            for (String dataKey : List.of("data", "stringData")) {
                MiniYaml.Node d = r.node().get(dataKey);
                if (d == null || !d.isMap()) continue;
                for (Map.Entry<String, MiniYaml.Node> kv : d.map.entrySet())
                    t.env.put(prefix + kv.getKey(), new String[] {kind.equals("Secret") ? null : kv.getValue() == null ? "" : kv.getValue().scalar, r.where() + " (" + kind + " " + name + ")"});
            }
        }
    }

    private void heap(String label, String where, ConfigModel.Target t, long limit, String limitText) {
        StringBuilder opts = new StringBuilder();
        for (String k : List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS")) if (t.env.containsKey(k) && t.env.get(k)[0] != null) opts.append(' ').append(t.env.get(k)[0]);
        for (String a : t.args) opts.append(' ').append(a);
        if (t.module != null && heapFromImage.containsKey(t.module)) opts.append(' ').append(heapFromImage.get(t.module));
        long x = xmx(opts.toString());
        if (limit > 0 && x > 0) {
            if (x >= limit)
                add("HIGH", "DEFECT", "JVM_HEAP_EXCEEDS_LIMIT", where, label + ": -Xmx " + mib(x) + " is not below the memory limit (" + limitText + "): heap plus metaspace, thread stacks and direct memory exceed the limit and the container is OOM-killed under load",
                        "-Xmx" + mib(x) + " vs " + limitText, "lower -Xmx, or better use -XX:MaxRAMPercentage=70..75 and size the limit");
            else if (x > limit * 0.85)
                add("MEDIUM", "RISK", "JVM_HEAP_NEAR_LIMIT", where, label + ": -Xmx " + mib(x) + " leaves " + mib(limit - x) + " of the " + limitText + " for metaspace, threads, code cache and direct buffers",
                        "-Xmx" + mib(x) + " vs " + limitText, "keep the heap at about 70-75% of the container limit");
        }
        Matcher pm = MAX_RAM.matcher(opts);
        if (pm.find() && Double.parseDouble(pm.group(1)) > 85)
            add("MEDIUM", "RISK", "JVM_HEAP_NEAR_LIMIT", where, label + ": -XX:MaxRAMPercentage=" + pm.group(1) + " leaves little of the container memory for non-heap memory", "MaxRAMPercentage=" + pm.group(1), "use 70-75");
    }

    // ------------------------------------------------------------------ probes against the application's configuration

    private void probes(String label, String where, ConfigModel.Target t, MiniYaml.Node c, ConfigModel.Module m) {
        MiniYaml.Node live = c.get("livenessProbe"), ready = c.get("readinessProbe"), startup = c.get("startupProbe");
        if (ready == null) add("MEDIUM", "RISK", "K8S_NO_READINESS_PROBE", where, label + " has no readinessProbe: traffic is sent as soon as the container starts, before Spring has finished starting", "readinessProbe: none",
                "add readinessProbe httpGet /actuator/health/readiness on the management port");
        if (live == null) add("LOW", "RISK", "K8S_NO_LIVENESS_PROBE", where, label + " has no livenessProbe: a deadlocked JVM keeps running", "livenessProbe: none", "add livenessProbe httpGet /actuator/health/liveness");
        if (live != null && startup == null) {
            int delay = intOr(live.str("initialDelaySeconds"), 0), period = intOr(live.str("periodSeconds"), 10), fails = intOr(live.str("failureThreshold"), 3);
            int budget = delay + period * fails;
            if (budget < 30) add("LOW", "RISK", "K8S_LIVENESS_BEFORE_STARTUP", where, label + " is killed if it is not live within about " + budget + " s (initialDelaySeconds " + delay + " + " + fails + " × " + period
                    + " s) and has no startupProbe: a JVM application that starts slower (cold node, large context) restarts in a loop", "livenessProbe without startupProbe", "add a startupProbe with a generous failureThreshold");
        }
        if (m == null) return;
        ConfigModel.Effective ef = config.effective(m, t, List.of());
        config.checkTarget(t, ef, m);
        String serverPort = config.resolve(ef, t, ef.value("server.port"), 0), mgmtPort = config.resolve(ef, t, ef.value("management.server.port"), 0);
        if (serverPort == null || serverPort.isBlank()) serverPort = "8080";
        boolean sepMgmt = mgmtPort != null && !mgmtPort.isBlank() && !mgmtPort.equals(serverPort);
        String actuatorPort = sepMgmt ? mgmtPort : serverPort;
        String ctx = sepMgmt ? "" : first(config.resolve(ef, t, ef.value("server.servlet.context-path"), 0), config.resolve(ef, t, ef.value("spring.webflux.base-path"), 0));
        ctx = ctx == null ? "" : ctx.replaceAll("/$", "");
        String mgmtBase = sepMgmt ? first(ef.value("management.server.base-path"), "") : "";
        String base = first(config.resolve(ef, t, ef.value("management.endpoints.web.base-path"), 0), "/actuator").replaceAll("/$", "");
        String healthPrefix = mgmtBase.replaceAll("/$", "") + ctx + base + "/health";
        boolean actuator = hasActuator(m);
        boolean extraPaths = "true".equalsIgnoreCase(ef.value("management.endpoint.health.probes.add-additional-paths"));
        boolean probesOff = "false".equalsIgnoreCase(ef.value("management.endpoint.health.probes.enabled"));
        Map<String, String> namedPorts = new LinkedHashMap<>();
        for (MiniYaml.Node p : MiniYaml.items(c.get("ports"))) if (p.str("containerPort") != null) namedPorts.put(p.str("name") == null ? p.str("containerPort") : p.str("name"), p.str("containerPort"));
        for (Object[] pr : new Object[][] {{"livenessProbe", live}, {"readinessProbe", ready}, {"startupProbe", startup}}) {
            MiniYaml.Node probe = (MiniYaml.Node) pr[1];
            if (probe == null || probe.get("httpGet") == null) continue;
            String kind = (String) pr[0], path = first(probe.path("httpGet", "path") == null ? null : probe.path("httpGet", "path").scalar, "/"), port = str(probe, "httpGet", "port");
            String pwhere = t.where.substring(0, t.where.lastIndexOf(':')) + ":" + probe.line;
            String num = port == null ? null : port.matches("\\d+") ? port : namedPorts.get(port);
            if (port != null && num == null)
                add("HIGH", "DEFECT", "K8S_PROBE_PORT_UNKNOWN", pwhere, label + " " + kind + " uses port name '" + port + "', which the container does not declare: the probe fails and the pod is " + (kind.equals("readinessProbe") ? "never ready" : "restarted"),
                        "ports: " + namedPorts, "declare the port name under ports or use the number");
            else if (num != null && actuatorPort.matches("\\d+") && !num.equals(actuatorPort) && !(extraPaths && num.equals(serverPort) && path.matches("/(livez|readyz)")))
                add("HIGH", "DEFECT", "K8S_PROBE_WRONG_PORT", pwhere, label + " " + kind + " calls port " + num + ", but " + m.name + " serves " + (path.startsWith(base) || path.startsWith(ctx + base) ? "actuator" : "HTTP") + " on " + actuatorPort
                        + " (" + (sepMgmt ? "management.server.port" : "server.port") + "): the probe fails and the pod is " + (kind.equals("readinessProbe") ? "never ready" : "restarted"),
                        kind + " port " + port + " vs " + (sepMgmt ? "management.server.port=" + mgmtPort : "server.port=" + serverPort + (ef.get("server.port") == null ? " (default)" : " (" + ef.get("server.port").layer() + ")")),
                        "probe port " + actuatorPort);
            boolean actuatorPath = path.contains(base + "/health") || path.matches("/(livez|readyz)");
            if (!actuatorPath) continue;
            if (extraPaths && path.matches("/(livez|readyz)") && actuator) continue;   // additional paths on the main port
            if (!actuator)
                add("HIGH", "DEFECT", "K8S_PROBE_NO_ACTUATOR", pwhere, label + " " + kind + " calls " + path + ", but " + m.name + " has no spring-boot-starter-actuator dependency: the path answers 404 and the probe fails", "build file of " + m.rel, "add spring-boot-starter-actuator or point the probe at an existing endpoint");
            else if (path.matches("/(livez|readyz)") && !extraPaths)
                add("HIGH", "DEFECT", "K8S_PROBE_PATH_WRONG", pwhere, label + " " + kind + " calls " + path + ", which exists only with management.endpoint.health.probes.add-additional-paths=true", path, "set that property or use " + healthPrefix + "/" + (kind.equals("livenessProbe") ? "liveness" : "readiness"));
            else if (!path.startsWith(healthPrefix))
                add("HIGH", "DEFECT", "K8S_PROBE_PATH_WRONG", pwhere, label + " " + kind + " calls " + path + ", but " + m.name + "'s health endpoint is " + healthPrefix
                        + (ctx.isEmpty() ? "" : " (server context path " + ctx + ")") + ": the probe gets 404", path + " vs " + healthPrefix, "use " + healthPrefix + "/" + (kind.equals("livenessProbe") ? "liveness" : "readiness"));
            else if (kind.equals("livenessProbe") && path.replaceAll("/$", "").equals(healthPrefix))
                add("MEDIUM", "RISK", "K8S_LIVENESS_CHECKS_DEPENDENCIES", pwhere, label + " livenessProbe uses the aggregate " + path + ", which includes database, broker and other dependency checks: when a dependency fails, "
                        + "Kubernetes restarts every instance and the outage cascades (Spring Boot documentation: liveness should not depend on external systems)", path, "use " + healthPrefix + "/liveness");
            else if (probesOff && path.matches(".*/health/(liveness|readiness)$"))
                add("HIGH", "DEFECT", "K8S_PROBE_PATH_WRONG", pwhere, label + " " + kind + " calls " + path + ", but management.endpoint.health.probes.enabled=false disables that group", path, "re-enable the probes or use another health group");
        }
    }

    private static int intOr(String s, int d) { try { return s == null ? d : Integer.parseInt(s.strip()); } catch (NumberFormatException e) { return d; } }

    private boolean hasActuator(ConfigModel.Module m) {
        for (String b : List.of("pom.xml", "build.gradle", "build.gradle.kts")) {
            Path p = m.dir.resolve(b);
            try { if (Files.isRegularFile(p) && TextFiles.readAll(p, fallback).contains("actuator")) return true; } catch (IOException ignored) { /* unreadable: assume absent */ }
        }
        // a parent build (multi-module) may declare it for every module
        Path parent = m.dir.getParent();
        try { if (parent != null && Files.isRegularFile(parent.resolve("pom.xml")) && TextFiles.readAll(parent.resolve("pom.xml"), fallback).contains("spring-boot-starter-actuator")) return true; } catch (IOException ignored) { /* unreadable */ }
        return false;
    }

    // ------------------------------------------------------------------ Services, Ingresses, Routes, HPAs

    private List<Res> selected(Res svc) {
        MiniYaml.Node sel = svc.node().path("spec", "selector");
        List<Res> out = new ArrayList<>();
        if (sel == null || !sel.isMap()) return out;
        for (Res w : resources) {
            if (!WORKLOADS.contains(w.kind())) continue;
            Map<String, String> labels = podLabels(w);
            boolean all = true;
            for (Map.Entry<String, MiniYaml.Node> e : sel.map.entrySet()) if (!String.valueOf(e.getValue() == null ? null : e.getValue().scalar).equals(labels.get(e.getKey()))) all = false;
            if (all) out.add(w);
        }
        return out;
    }

    private void service(Res s) {
        MiniYaml.Node sel = s.node().path("spec", "selector");
        if (sel == null || !sel.isMap()) return;   // headless or external service
        List<Res> pods = selected(s);
        if (pods.isEmpty()) {
            if (resources.stream().anyMatch(r -> WORKLOADS.contains(r.kind())))
                add("HIGH", "DEFECT", "K8S_SERVICE_SELECTS_NOTHING", s.where(), "Service " + s.name() + " selects " + labels(sel) + ", which matches no pod template in the scan: it has no endpoints and every call to it fails",
                        "selector " + labels(sel), "make the selector match the workload's spec.template.metadata.labels");
            return;
        }
        for (MiniYaml.Node p : MiniYaml.items(s.node().path("spec", "ports"))) {
            String tp = p.str("targetPort") == null ? p.str("port") : p.str("targetPort");
            if (tp == null) continue;
            for (Res w : pods) {
                Set<String> numbers = new LinkedHashSet<>(), names = new LinkedHashSet<>();
                for (MiniYaml.Node c : containers(podSpec(w))) for (MiniYaml.Node cp : MiniYaml.items(c.get("ports"))) {
                    if (cp.str("containerPort") != null) numbers.add(cp.str("containerPort"));
                    if (cp.str("name") != null) names.add(cp.str("name"));
                }
                String appPort = null;
                for (ConfigModel.Target t : targets) if (targetWorkload.get(t) == w && t.module != null) {
                    ConfigModel.Effective ef = config.effective(config.moduleOf(t.module), t, List.of());
                    appPort = config.resolve(ef, t, ef.value("server.port"), 0);
                    if (appPort == null || appPort.isBlank()) appPort = "8080";
                }
                boolean ok = tp.matches("\\d+") ? numbers.isEmpty() ? appPort == null || appPort.equals(tp) : numbers.contains(tp) : names.contains(tp);
                if (!ok)
                    add("HIGH", "DEFECT", "K8S_SERVICE_TARGET_PORT", s.file() + ":" + p.line, "Service " + s.name() + " sends traffic to " + (tp.matches("\\d+") ? "port " : "port name ") + tp + " of " + w.label()
                            + ", which " + (tp.matches("\\d+") ? (numbers.isEmpty() ? "is not the application's port (" + appPort + ")" : "is not a containerPort " + numbers) : "is not a declared port name " + names) + ": connections are refused",
                            "targetPort " + tp, "point targetPort at the port the application listens on");
            }
        }
    }

    private static String labels(MiniYaml.Node sel) {
        List<String> l = new ArrayList<>();
        for (Map.Entry<String, MiniYaml.Node> e : sel.map.entrySet()) l.add(e.getKey() + "=" + (e.getValue() == null ? "" : e.getValue().scalar));
        return String.join(",", l);
    }

    private void backend(Res from, String svcName, String port, int line, Map<String, Res> byKindName) {
        if (svcName == null) return;
        Res svc = byKindName.get("Service/" + svcName);
        String where = from.file() + ":" + line;
        if (svc == null) {
            if (resources.stream().anyMatch(r -> r.kind().equals("Service")))
                add("HIGH", "DEFECT", "K8S_BACKEND_SERVICE_UNKNOWN", where, from.label() + " routes to Service " + svcName + ", which is not defined in the scan: requests get 503", "backend " + svcName, "fix the service name");
            else unresolved.add(from.label() + " routes to Service " + svcName + ", which is outside the scan");
            return;
        }
        if (port == null) return;
        Set<String> ports = new LinkedHashSet<>();
        for (MiniYaml.Node p : MiniYaml.items(svc.node().path("spec", "ports"))) {
            if (p.str("port") != null) ports.add(p.str("port"));
            if (p.str("name") != null) ports.add(p.str("name"));
            if (from.kind().equals("Route") && p.str("targetPort") != null) ports.add(p.str("targetPort"));
        }
        if (!ports.isEmpty() && !ports.contains(port))
            add("HIGH", "DEFECT", "K8S_BACKEND_PORT_UNKNOWN", where, from.label() + " uses port " + port + " of Service " + svcName + ", which exposes " + ports + ": requests fail", "port " + port, "use one of " + ports);
    }

    private void ingress(Res r, Map<String, Res> byKindName) {
        MiniYaml.Node spec = r.node().get("spec");
        if (spec == null) return;
        MiniYaml.Node def = spec.get("defaultBackend") != null ? spec.get("defaultBackend") : spec.get("backend");
        if (def != null) backendOf(r, def, byKindName);
        for (MiniYaml.Node rule : MiniYaml.items(spec.get("rules"))) for (MiniYaml.Node p : MiniYaml.items(rule.path("http", "paths"))) if (p.get("backend") != null) backendOf(r, p.get("backend"), byKindName);
        if (spec.get("tls") == null)
            add("LOW", "RISK", "K8S_INGRESS_NO_TLS", r.where(), "Ingress " + r.name() + " defines no tls section: unless TLS terminates in front of the ingress controller, traffic is plain HTTP", "spec.tls: none", "add a tls section with a certificate Secret");
    }

    private void backendOf(Res r, MiniYaml.Node b, Map<String, Res> byKindName) {
        if (b.get("service") != null) {
            MiniYaml.Node s = b.get("service");
            backend(r, s.str("name"), first(str(s, "port", "number"), str(s, "port", "name")), b.line, byKindName);
        } else backend(r, b.str("serviceName"), b.str("servicePort"), b.line, byKindName);
    }

    private void route(Res r, Map<String, Res> byKindName) {
        MiniYaml.Node spec = r.node().get("spec");
        if (spec == null) return;
        backend(r, str(spec, "to", "name"), str(spec, "port", "targetPort"), spec.get("to") == null ? r.line() : spec.get("to").line, byKindName);
        if (spec.get("tls") == null)
            add("MEDIUM", "RISK", "OPENSHIFT_ROUTE_NO_TLS", r.where(), "Route " + r.name() + " has no tls section: the application is served over plain HTTP from the router", "spec.tls: none", "add tls with termination: edge (or reencrypt) and insecureEdgeTerminationPolicy: Redirect");
        else if ("Allow".equalsIgnoreCase(str(spec, "tls", "insecureEdgeTerminationPolicy")))
            add("LOW", "RISK", "OPENSHIFT_ROUTE_NO_TLS", r.where(), "Route " + r.name() + " also serves plain HTTP (insecureEdgeTerminationPolicy: Allow)", "insecureEdgeTerminationPolicy: Allow", "use Redirect");
    }

    private void hpa(Res r, Map<String, Res> byKindName) {
        MiniYaml.Node spec = r.node().get("spec");
        if (spec == null) return;
        String kind = str(spec, "scaleTargetRef", "kind"), name = str(spec, "scaleTargetRef", "name");
        Res w = byKindName.get(kind + "/" + name);
        if (w == null) { unresolved.add("HorizontalPodAutoscaler " + r.name() + " scales " + kind + "/" + name + ", which is outside the scan"); return; }
        Set<String> metrics = new LinkedHashSet<>();
        if (spec.str("targetCPUUtilizationPercentage") != null) metrics.add("cpu");
        for (MiniYaml.Node m : MiniYaml.items(spec.get("metrics")))
            if ("Resource".equals(m.str("type")) && "Utilization".equals(str(m, "resource", "target", "type"))) metrics.add(str(m, "resource", "name"));
        for (String res : metrics) for (MiniYaml.Node c : containers(podSpec(w)))
            if (str(c, "resources", "requests", res) == null)
                add("HIGH", "DEFECT", "K8S_HPA_WITHOUT_REQUESTS", r.where(), "HorizontalPodAutoscaler " + r.name() + " scales on " + res + " utilization, but container " + c.str("name") + " of " + w.label()
                        + " has no " + res + " request: utilization cannot be computed and the autoscaler does not scale", "resources.requests." + res + ": none", "set resources.requests." + res);
    }

    private void secretManifest(Res r) {
        int n = 0;
        for (String k : List.of("data", "stringData")) { MiniYaml.Node d = r.node().get(k); if (d != null && d.isMap()) for (MiniYaml.Node v : d.map.values()) if (v != null && v.scalar != null && !v.scalar.isBlank()) n++; }
        if (n > 0)
            add("HIGH", "DEFECT", "K8S_SECRET_IN_REPOSITORY", r.where(), "Secret " + r.name() + " with " + n + " value(s) is committed to the repository: base64 in data is an encoding, not encryption", n + " key(s), values not shown",
                    "keep secrets out of git: SealedSecrets, External Secrets, Vault, or create them at deploy time; rotate the committed values");
    }

    private void configMap(Res r) {
        MiniYaml.Node d = r.node().get("data");
        if (d == null || !d.isMap()) return;
        for (Map.Entry<String, MiniYaml.Node> e : d.map.entrySet()) {
            String v = e.getValue() == null ? null : e.getValue().scalar;
            if (SECRET_NAME.matcher(e.getKey()).matches() && v != null && !v.isBlank() && !v.startsWith("${"))
                add("HIGH", "DEFECT", "K8S_SECRET_IN_CONFIGMAP", r.file() + ":" + e.getValue().line, "ConfigMap " + r.name() + " holds " + e.getKey() + " as plain text: ConfigMaps are not access-restricted like Secrets",
                        e.getKey() + " -> value hidden (" + v.length() + " chars)", "move it to a Secret");
        }
    }

    /** With a gateway in the system, backend services exposed directly (Ingress, Route, NodePort, LoadBalancer) bypass its checks. */
    private void exposure(Map<String, Res> byKindName) {
        Set<Path> gateways = new LinkedHashSet<>();
        for (ConfigModel.Module m : config.modules.values()) for (ConfigModel.Doc d : m.docs) for (MiniYaml.Entry e : d.entries()) if (e.key().contains("spring.cloud.gateway") && e.key().contains("routes")) gateways.add(m.dir);
        if (gateways.isEmpty()) return;
        for (Res r : resources) {
            List<String[]> exposed = new ArrayList<>();   // {service name, how}
            if (r.kind().equals("Service") && ("NodePort".equals(str(r.node(), "spec", "type")) || "LoadBalancer".equals(str(r.node(), "spec", "type")))) exposed.add(new String[] {r.name(), "Service type " + str(r.node(), "spec", "type")});
            if (r.kind().equals("Route")) exposed.add(new String[] {str(r.node(), "spec", "to", "name"), "Route " + r.name()});
            if (r.kind().equals("Ingress")) for (MiniYaml.Node rule : MiniYaml.items(r.node().path("spec", "rules"))) for (MiniYaml.Node p : MiniYaml.items(rule.path("http", "paths")))
                exposed.add(new String[] {first(str(p, "backend", "service", "name"), str(p, "backend", "serviceName")), "Ingress " + r.name()});
            for (String[] x : exposed) {
                Res svc = byKindName.get("Service/" + x[0]);
                if (svc == null) continue;
                for (Res w : selected(svc)) for (ConfigModel.Target t : targets) {
                    if (targetWorkload.get(t) != w || t.module == null || gateways.contains(t.module)) continue;
                    add("HIGH", "RISK", "K8S_BYPASSES_GATEWAY", r.where(), x[1] + " exposes " + config.moduleOf(t.module).name + " directly, although the system routes through a gateway: clients can skip the gateway's authentication, rate limits and header handling",
                            x[1] + " → Service " + x[0] + " → " + w.label(), "expose only the gateway; keep backend Services ClusterIP and restrict them with a NetworkPolicy");
                }
            }
        }
    }

    // ------------------------------------------------------------------ Compose

    private void compose() throws IOException {
        TextFiles.Scan scan = TextFiles.scan(root, n -> COMPOSE.matcher(n).matches(), true, 200);
        for (Path p : scan.files()) {
            String rel = TextFiles.rel(root, p);
            MiniYaml.Node doc = MiniYaml.parse(TextFiles.readAll(p, fallback));
            MiniYaml.Node svcs = doc.get("services");
            if (svcs == null || !svcs.isMap()) continue;
            composeFiles++;
            for (Map.Entry<String, MiniYaml.Node> e : svcs.map.entrySet()) {
                String name = e.getKey();
                MiniYaml.Node s = e.getValue();
                if (s == null || !s.isMap()) continue;
                String where = rel + ":" + s.line;
                ConfigModel.Target t = new ConfigModel.Target("Compose", name, where);
                MiniYaml.Node build = s.get("build");
                if (build != null) {
                    String ctx = build.isMap() ? build.str("context") : build.scalar;
                    if (ctx != null && !ctx.contains("://") && !ctx.contains("${")) {
                        ConfigModel.Module m = config.moduleOf(p.getParent().resolve(ctx).normalize());
                        if (m != null) t.module = m.dir;
                    }
                }
                if (t.module == null && s.str("image") != null) {
                    String img = s.str("image").replaceAll("[:@].*$", "");
                    ConfigModel.Module m = config.moduleNamed(img.substring(img.lastIndexOf('/') + 1));
                    if (m != null) t.module = m.dir;
                }
                if (t.module == null) { ConfigModel.Module m = config.moduleNamed(name); if (m != null) t.module = m.dir; }
                MiniYaml.Node env = s.get("environment");
                if (env != null && env.isMap()) for (Map.Entry<String, MiniYaml.Node> v : env.map.entrySet()) t.env.put(v.getKey(), new String[] {v.getValue() == null ? "" : v.getValue().scalar, rel + ":" + (v.getValue() == null ? s.line : v.getValue().line)});
                else for (MiniYaml.Node item : MiniYaml.items(env)) if (item.scalar != null) {
                    int eq = item.scalar.indexOf('=');
                    t.env.put(eq < 0 ? item.scalar.strip() : item.scalar.substring(0, eq).strip(), new String[] {eq < 0 ? "" : item.scalar.substring(eq + 1), rel + ":" + item.line});
                }
                for (MiniYaml.Node ef : MiniYaml.items(s.get("env_file"))) {
                    String f = ef.isMap() ? ef.str("path") : ef.scalar;
                    if (f != null) t.unknownEnvSources.add("env_file " + f);
                }
                MiniYaml.Node cmd = s.get("command");
                if (cmd != null) for (MiniYaml.Node a : MiniYaml.items(cmd)) if (a.scalar != null) for (String tok : a.scalar.split("\\s+")) t.args.add(tok);
                targets.add(t);
                targetCompose.put(t, s);
                if ("true".equalsIgnoreCase(s.str("privileged")))
                    add("HIGH", "RISK", "COMPOSE_PRIVILEGED", where, "Compose service " + name + " runs privileged: full access to the host's devices and kernel", "privileged: true", "remove it");
                if ("host".equals(s.str("network_mode")) || "host".equals(s.str("pid")))
                    add("MEDIUM", "RISK", "COMPOSE_HOST_NAMESPACE", where, "Compose service " + name + " shares the host's " + ("host".equals(s.str("network_mode")) ? "network" : "process") + " namespace", "network_mode/pid: host", "use the Compose network");
                for (MiniYaml.Node v : MiniYaml.items(s.get("volumes"))) {
                    String vs = v.isMap() ? v.str("source") : v.scalar;
                    if (vs != null && vs.contains("docker.sock"))
                        add("HIGH", "RISK", "COMPOSE_DOCKER_SOCKET", rel + ":" + v.line, "Compose service " + name + " mounts the Docker socket: whoever controls the container controls the host", vs, "remove the mount, or use a socket proxy with read-only access");
                }
                long limit = composeBytes(first(s.str("mem_limit"), str(s, "deploy", "resources", "limits", "memory")));
                heap("Compose service " + name, where, t, limit, "memory limit " + first(s.str("mem_limit"), str(s, "deploy", "resources", "limits", "memory")));
                if (t.module != null) {
                    ConfigModel.Module m = config.moduleOf(t.module);
                    config.checkTarget(t, config.effective(m, t, List.of()), m);
                }
            }
            // depends_on: service_healthy needs a healthcheck on the dependency
            for (Map.Entry<String, MiniYaml.Node> e : svcs.map.entrySet()) {
                MiniYaml.Node dep = e.getValue() == null ? null : e.getValue().get("depends_on");
                if (dep == null || !dep.isMap()) continue;
                for (Map.Entry<String, MiniYaml.Node> d : dep.map.entrySet()) {
                    if (d.getValue() == null || !"service_healthy".equals(d.getValue().str("condition"))) continue;
                    MiniYaml.Node target = svcs.get(d.getKey());
                    if (target != null && target.isMap() && target.get("healthcheck") == null)
                        add("HIGH", "DEFECT", "COMPOSE_HEALTHCHECK_MISSING", rel + ":" + d.getValue().line, e.getKey() + " waits for " + d.getKey() + " to be healthy, but " + d.getKey()
                                + " defines no healthcheck (unless its image declares HEALTHCHECK): `docker compose up` fails with \"has no healthcheck configured\"", "condition: service_healthy", "add a healthcheck to " + d.getKey() + " or use condition: service_started");
                }
            }
        }
        for (ConfigModel.Target t : targets) if (t.module == null && t.kind.equals("Compose") && targetCompose.containsKey(t) && targetCompose.get(t).get("build") != null)
            unresolved.add("Compose service " + t.name + " (" + t.where + ") builds a context that is not a Spring module in the scan");
    }

    // ------------------------------------------------------------------ command

    static final String NOTE = "Static deployment check: manifests, Dockerfiles and Compose files as written, compared with each module's packaged configuration. Helm templates, "
            + "Kustomize overlays, admission policies, cluster defaults (LimitRanges, PodSecurity, SCCs), image contents and anything applied outside these files are not seen. Nothing was applied or contacted.";

    static int command(Path root, Charset fallback, boolean json, String failOn, PrintStream out) throws IOException {
        Infra in = scan(root, fallback);
        List<Object[]> all = new ArrayList<>();   // {sev, kind, code, where, message, evidence, fix}
        for (Finding f : in.findings) all.add(new Object[] {f.sev(), f.kind(), f.code(), f.where(), f.message(), f.evidence(), f.fix()});
        for (ConfigModel.Finding f : in.config.findings) all.add(new Object[] {f.sev(), f.sev().equals("HIGH") ? "DEFECT" : "RISK", f.code(), f.where(), f.message(), f.evidence(), f.fix()});
        // the same finding from two targets of one descriptor is reported once
        Map<String, Object[]> unique = new LinkedHashMap<>();
        for (Object[] f : all) unique.putIfAbsent(f[2] + "|" + f[3] + "|" + f[4], f);
        List<Object[]> fs = new ArrayList<>(unique.values());
        fs.sort(Comparator.comparing((Object[] f) -> rank((String) f[0])).thenComparing(f -> (String) f[2]).thenComparing(f -> (String) f[3]));
        if (json) {
            Map<String, Object> o = new LinkedHashMap<>();
            o.put("engine", "microservice-guardian " + Guardian.VERSION);
            o.put("kind", "infrastructure");
            o.put("scanned", Map.of("manifests", in.manifests, "resources", in.resources.size(), "dockerfiles", in.dockerfiles, "composeFiles", in.composeFiles, "openshift", in.openshift));
            List<Object> ts = new ArrayList<>();
            for (ConfigModel.Target t : in.targets) ts.add(Map.of("target", t.label(), "where", t.where, "module", t.module == null ? "unresolved" : in.config.moduleOf(t.module).name));
            o.put("deployments", ts);
            List<Object> l = new ArrayList<>();
            for (Object[] f : fs) {
                Map<String, Object> x = new LinkedHashMap<>();
                x.put("severity", f[0]); x.put("kind", f[1]); x.put("code", f[2]); x.put("location", f[3]); x.put("message", Redactor.clean((String) f[4]));
                x.put("evidence", f[5] == null ? null : Redactor.clean((String) f[5])); x.put("fix", f[6]);
                l.add(x);
            }
            o.put("findings", l);
            o.put("unresolved", in.unresolved);
            List<String> notes = new ArrayList<>(in.notes);
            notes.addAll(in.config.notes);
            o.put("notes", notes);
            o.put("note", NOTE);
            out.println(Json.write(o));
        } else {
            out.println("GUARDIAN INFRASTRUCTURE v" + Guardian.VERSION + " | manifests=" + in.manifests + " resources=" + in.resources.size() + (in.openshift ? " (OpenShift)" : "") + " dockerfiles=" + in.dockerfiles
                    + " compose=" + in.composeFiles + " deployments=" + in.targets.size() + " findings=" + fs.size());
            if (!in.targets.isEmpty()) {
                out.println();
                out.println("DEPLOYMENTS");
                for (ConfigModel.Target t : in.targets) out.println("  " + t.label() + "  " + t.where + "  → " + (t.module == null ? "no Spring module matched" : in.config.moduleOf(t.module).name));
            }
            int i = 0;
            for (Object[] f : fs) {
                if (i == 0) { out.println(); out.println("FINDINGS"); }
                out.println("[" + (++i) + "] " + f[0] + " " + f[1] + " " + f[2] + "  " + f[3]);
                out.println("    " + Redactor.clean((String) f[4]));
                if (f[5] != null) out.println("    evidence: " + Redactor.shorten(Redactor.clean((String) f[5]), 300));
                out.println("    fix: " + f[6]);
            }
            if (!in.unresolved.isEmpty()) { out.println(); out.println("UNRESOLVED (not guessed)"); for (String u : in.unresolved) out.println("  - " + Redactor.clean(u)); }
            List<String> notes = new ArrayList<>(in.notes);
            notes.addAll(in.config.notes);
            if (!notes.isEmpty()) { out.println(); out.println("NOTES"); for (String n : notes) out.println("  - " + n); }
            out.println();
            out.println(NOTE);
        }
        if (failOn == null) return 0;
        int limit = switch (failOn.toLowerCase(Locale.ROOT)) { case "high" -> 0; case "medium" -> 1; case "low" -> 2; default -> throw new IllegalArgumentException("--fail-on must be high, medium or low"); };
        for (Object[] f : fs) if (rank((String) f[0]) <= limit) return 1;
        return 0;
    }

    static int rank(String sev) { return switch (sev) { case "HIGH" -> 0; case "MEDIUM" -> 1; default -> 2; }; }
}
