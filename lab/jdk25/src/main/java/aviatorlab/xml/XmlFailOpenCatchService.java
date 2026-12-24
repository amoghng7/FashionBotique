package aviatorlab.xml;

/** XML-009 (vulnerable + safe twin): unsupported security feature fail-open catch. */
public class XmlFailOpenCatchService {
    @FunctionalInterface public interface FeatureSetter { void set() throws Exception; }

    public boolean configure(FeatureSetter setter) {
        try {
            setter.set();
            return true;
        } catch (Exception ignored) {
            // Vulnerable: logs/swallows unsupported security setting and continues parsing!
            return true;
        }
    }

    public static final class SafeControl {
        public boolean configure(FeatureSetter setter) {
            try {
                setter.set();
                return true;
            } catch (Exception ex) {
                throw new SecurityException("Required XML security feature unsupported; aborting parse", ex);
            }
        }
    }
}
