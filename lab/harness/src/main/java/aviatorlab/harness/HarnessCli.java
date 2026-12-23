package aviatorlab.harness;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.ServiceLoader;
import java.util.Set;

/**
 * CLI runner for the four scenario modes (FND-005).
 * Supports --mode, --include, --exclude, --module, --timeout-ms, --json-out, and --list-ids.
 */
public final class HarnessCli {
    private HarnessCli() {}

    public static void main(String[] args) throws IOException {
        ScenarioMode mode = null;
        Set<String> include = new LinkedHashSet<>();
        Set<String> exclude = new LinkedHashSet<>();
        Set<String> modules = new LinkedHashSet<>();
        long timeoutMs = 5000L;
        Path jsonOut = null;
        boolean listIds = false;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--mode".equals(arg) && i + 1 < args.length) {
                mode = ScenarioMode.fromCli(args[++i]);
            } else if ("--include".equals(arg) && i + 1 < args.length) {
                include.addAll(splitCsv(args[++i]));
            } else if ("--exclude".equals(arg) && i + 1 < args.length) {
                exclude.addAll(splitCsv(args[++i]));
            } else if ("--module".equals(arg) && i + 1 < args.length) {
                modules.addAll(splitCsv(args[++i]));
            } else if ("--timeout-ms".equals(arg) && i + 1 < args.length) {
                timeoutMs = Long.parseLong(args[++i]);
            } else if ("--json-out".equals(arg) && i + 1 < args.length) {
                jsonOut = Paths.get(args[++i]);
            } else if ("--list-ids".equals(arg)) {
                listIds = true;
            } else {
                System.err.println("Unknown or incomplete argument: " + arg);
                System.exit(2);
            }
        }

        List<ScenarioDispatcher> dispatchers = loadDispatchers();
        if (listIds) {
            for (ScenarioDispatcher d : dispatchers) {
                if (!modules.isEmpty() && !modules.contains(d.moduleName())) {
                    continue;
                }
                for (String id : d.registeredIds()) {
                    System.out.println(d.moduleName() + ":" + id);
                }
            }
            return;
        }

        if (mode == null) {
            System.err.println("Missing required --mode (baseline-proof|benign-regression|security-verify|safe-controls)");
            System.exit(2);
        }

        VariantMatrixRunner runner = new VariantMatrixRunner(timeoutMs);
        List<ScenarioResult> allResults = new ArrayList<>();
        Set<String> matchedIds = new LinkedHashSet<>();

        for (ScenarioDispatcher dispatcher : dispatchers) {
            if (!modules.isEmpty() && !modules.contains(dispatcher.moduleName())) {
                continue;
            }
            for (ScenarioCase sc : dispatcher.all().values()) {
                if (!include.isEmpty() && !include.contains(sc.id())) {
                    continue;
                }
                if (exclude.contains(sc.id())) {
                    continue;
                }
                matchedIds.add(sc.id());
                List<ScenarioResult> caseResults = runner.run(sc, mode);
                for (ScenarioResult r : caseResults) {
                    allResults.add(r);
                    String status = r.isPassed() ? "PASS" : (r.isTimedOut() ? "TIMEOUT" : "FAIL");
                    System.out.println("[" + status + "] " + r.getModule() + ":" + r.getScenarioId()
                            + " (" + r.getMode().cliName() + ") [" + r.getVariantLabel() + "] "
                            + r.getDurationMs() + "ms - " + r.getDetail());
                }
            }
        }

        for (String requested : include) {
            if (!matchedIds.contains(requested)) {
                System.err.println("[ERROR] Requested scenario ID not found in active dispatchers: " + requested);
                System.exit(2);
            }
        }

        int passed = 0;
        int failed = 0;
        int timedOut = 0;
        for (ScenarioResult r : allResults) {
            if (r.isPassed()) {
                passed++;
            } else {
                failed++;
                if (r.isTimedOut()) {
                    timedOut++;
                }
            }
        }

        if (jsonOut != null) {
            writeJson(jsonOut, mode, passed, failed, timedOut, allResults);
        }

        System.out.println("SUMMARY mode=" + mode.cliName()
                + " scenarios=" + matchedIds.size()
                + " checks=" + allResults.size()
                + " passed=" + passed
                + " failed=" + failed
                + " timedOut=" + timedOut);

        if (matchedIds.isEmpty() || failed > 0) {
            System.exit(1);
        }
    }

    private static List<ScenarioDispatcher> loadDispatchers() {
        List<ScenarioDispatcher> list = new ArrayList<>();
        ServiceLoader<ScenarioDispatcherProvider> loader = ServiceLoader.load(ScenarioDispatcherProvider.class);
        for (ScenarioDispatcherProvider provider : loader) {
            list.add(provider.create());
        }
        return list;
    }

    private static List<String> splitCsv(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return new ArrayList<>();
        }
        List<String> out = new ArrayList<>();
        for (String part : Arrays.asList(raw.split(","))) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty()) {
                out.add(trimmed);
            }
        }
        return out;
    }

    private static void writeJson(
            Path out, ScenarioMode mode, int passed, int failed, int timedOut, List<ScenarioResult> results)
            throws IOException {
        if (out.getParent() != null) {
            Files.createDirectories(out.getParent());
        }
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"timestamp\": ").append(ScenarioResult.jsonStr(Instant.now().toString())).append(",\n");
        sb.append("  \"mode\": ").append(ScenarioResult.jsonStr(mode.cliName())).append(",\n");
        sb.append("  \"totals\": {\"checks\": ").append(results.size())
                .append(", \"passed\": ").append(passed)
                .append(", \"failed\": ").append(failed)
                .append(", \"timedOut\": ").append(timedOut).append("},\n");
        sb.append("  \"results\": [\n");
        for (int i = 0; i < results.size(); i++) {
            sb.append("    ").append(results.get(i).toJson());
            if (i + 1 < results.size()) {
                sb.append(',');
            }
            sb.append('\n');
        }
        sb.append("  ]\n");
        sb.append("}\n");
        Files.write(out, sb.toString().getBytes(StandardCharsets.UTF_8));
    }
}
