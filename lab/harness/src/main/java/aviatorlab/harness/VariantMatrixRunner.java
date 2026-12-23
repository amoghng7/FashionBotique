package aviatorlab.harness;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Bounded variant matrix runner (FND-012).
 * Executes every variant check with explicit per-case timeouts and captures errors/OOMs
 * so one passing payload can never mask a failing sibling.
 */
public final class VariantMatrixRunner {
    private final long defaultTimeoutMs;

    public VariantMatrixRunner(long defaultTimeoutMs) {
        if (defaultTimeoutMs <= 0) {
            throw new IllegalArgumentException("Timeout must be positive");
        }
        this.defaultTimeoutMs = defaultTimeoutMs;
    }

    public List<ScenarioResult> run(ScenarioCase scenarioCase, ScenarioMode mode) {
        List<ScenarioCase.VariantCheck> checks = selectChecks(scenarioCase, mode);
        List<ScenarioResult> results = new ArrayList<>();
        if (checks.isEmpty()) {
            results.add(ScenarioResult.fail(
                    scenarioCase.id(), scenarioCase.module(), mode, "<none>", 0L,
                    "No checks registered for mode " + mode.cliName(), "MissingChecks"));
            return results;
        }

        ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "variant-runner-" + scenarioCase.id());
            t.setDaemon(true);
            return t;
        });

        try {
            for (ScenarioCase.VariantCheck check : checks) {
                results.add(executeSingle(executor, scenarioCase, mode, check));
            }
        } finally {
            executor.shutdownNow();
        }
        return results;
    }

    private ScenarioResult executeSingle(
            ExecutorService executor,
            ScenarioCase scenarioCase,
            ScenarioMode mode,
            ScenarioCase.VariantCheck check) {
        long startNs = System.nanoTime();
        Callable<String> task = () -> check.action().run();
        Future<String> future = executor.submit(task);
        try {
            String detail = future.get(defaultTimeoutMs, TimeUnit.MILLISECONDS);
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            return ScenarioResult.pass(scenarioCase.id(), scenarioCase.module(), mode, check.label(), elapsedMs, detail);
        } catch (TimeoutException te) {
            future.cancel(true);
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            return ScenarioResult.timeout(
                    scenarioCase.id(), scenarioCase.module(), mode, check.label(), elapsedMs,
                    "Exceeded timeout of " + defaultTimeoutMs + " ms");
        } catch (ExecutionException ee) {
            Throwable cause = ee.getCause() == null ? ee : ee.getCause();
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            String msg = cause.getMessage() == null ? cause.toString() : cause.getMessage();
            return ScenarioResult.fail(
                    scenarioCase.id(), scenarioCase.module(), mode, check.label(), elapsedMs,
                    msg, cause.getClass().getSimpleName());
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            return ScenarioResult.fail(
                    scenarioCase.id(), scenarioCase.module(), mode, check.label(), elapsedMs,
                    "Interrupted while executing variant", "InterruptedException");
        }
    }

    private static List<ScenarioCase.VariantCheck> selectChecks(ScenarioCase scenarioCase, ScenarioMode mode) {
        switch (mode) {
            case BASELINE_PROOF: return scenarioCase.baselineProofChecks();
            case BENIGN_REGRESSION: return scenarioCase.benignRegressionChecks();
            case SECURITY_VERIFY: return scenarioCase.securityVerifyChecks();
            case SAFE_CONTROLS: return scenarioCase.safeControlChecks();
            default: throw new IllegalArgumentException("Unsupported mode: " + mode);
        }
    }
}
