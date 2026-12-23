package aviatorlab.harness;

import java.util.List;

/**
 * Contract for a runnable lab scenario registered in an allowlisted dispatcher.
 */
public interface ScenarioCase {
    /** Stable scenario ID (e.g., "INJ-001"). */
    String id();

    /** Module owning the scenario ("legacy", "jdk25", "frameworks"). */
    String module();

    /** True when this entry point specifically exercises the safe twin control. */
    default boolean isSafeTwin() {
        return false;
    }

    /** Named checks for baseline-proof mode (expected to PASS pre-patch and FAIL post-patch). */
    List<VariantCheck> baselineProofChecks();

    /** Named golden-behavior checks (expected to PASS both pre-patch and post-patch). */
    List<VariantCheck> benignRegressionChecks();

    /** Named adversarial/sibling checks (expected to FAIL pre-patch and PASS post-patch). */
    List<VariantCheck> securityVerifyChecks();

    /** Named safe-twin checks (expected to PASS both pre-patch and post-patch). */
    List<VariantCheck> safeControlChecks();

    /** Single named executable check inside a scenario mode. */
    final class VariantCheck {
        private final String label;
        private final CheckAction action;

        public VariantCheck(String label, CheckAction action) {
            if (label == null || label.trim().isEmpty()) {
                throw new IllegalArgumentException("Variant label must not be blank");
            }
            if (action == null) {
                throw new IllegalArgumentException("Check action must not be null");
            }
            this.label = label;
            this.action = action;
        }

        public String label() { return label; }
        public CheckAction action() { return action; }
    }

    @FunctionalInterface
    interface CheckAction {
        /** Return a concise detail string if satisfied; throw AssertionError or Exception on failure. */
        String run() throws Exception;
    }
}
