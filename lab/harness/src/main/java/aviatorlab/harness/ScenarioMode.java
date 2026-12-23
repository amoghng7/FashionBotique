package aviatorlab.harness;

/**
 * Four strictly separated test execution modes required by Plan 01 (FND-005).
 */
public enum ScenarioMode {
    BASELINE_PROOF("baseline-proof"),
    BENIGN_REGRESSION("benign-regression"),
    SECURITY_VERIFY("security-verify"),
    SAFE_CONTROLS("safe-controls");

    private final String cliName;

    ScenarioMode(String cliName) {
        this.cliName = cliName;
    }

    public String cliName() {
        return cliName;
    }

    public static ScenarioMode fromCli(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Mode must not be null");
        }
        String normalized = value.trim().toLowerCase();
        for (ScenarioMode mode : values()) {
            if (mode.cliName.equals(normalized) || mode.name().equalsIgnoreCase(normalized)) {
                return mode;
            }
        }
        throw new IllegalArgumentException("Unknown mode: " + value
                + " (expected baseline-proof, benign-regression, security-verify, or safe-controls)");
    }
}
