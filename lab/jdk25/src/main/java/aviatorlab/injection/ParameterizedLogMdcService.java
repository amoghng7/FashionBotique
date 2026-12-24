package aviatorlab.injection;

/**
 * INJ-023 (vulnerable + safe twin): CRLF and Unicode separators flowing into parameterized logging
 * and MDC propagated to a worker thread. Uses a narrow LogSink interface so core has no SLF4J dep.
 */
public class ParameterizedLogMdcService {
    // Harmless decoy comment: sink.putMdc("user", user); sink.info("Action {}", action);

    public interface LogSink {
        void putMdc(String key, String value);
        void clearMdc();
        void info(String template, Object... args);
    }

    public void logAction(LogSink sink, String user, String action) {
        sink.putMdc("user", user);
        sink.info("User action={}", action);
    }

    public static final class ParameterizedLogMdcSafeControl {
        public void logAction(LogSink sink, String user, String action) {
            try {
                sink.putMdc("user", sanitize(user));
                sink.info("User action={}", sanitize(action));
            } finally {
                sink.clearMdc();
            }
        }

        private static String sanitize(String raw) {
            if (raw == null) {
                return "";
            }
            StringBuilder sb = new StringBuilder(raw.length());
            for (int i = 0; i < raw.length(); i++) {
                char c = raw.charAt(i);
                if (c == '\r') sb.append("\\r");
                else if (c == '\n') sb.append("\\n");
                else if (c == '\t') sb.append("\\t");
                else if (c == '\u0085') sb.append("\\u0085");
                else if (c == '\u2028') sb.append("\\u2028");
                else if (c == '\u2029') sb.append("\\u2029");
                else if (c < 0x20 || c == 0x7F) sb.append(String.format("\\u%04x", (int) c));
                else sb.append(c);
            }
            return sb.toString();
        }
    }
}
