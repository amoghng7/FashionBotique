package aviatordemo;

/**
 * Intentionally unvalidated input for the isolated Aviator demonstration.
 */
final class DemoInput {
    private final String value;

    DemoInput(String value) {
        this.value = value;
    }

    String getValue() {
        return value;
    }
}
