package aviatorlab.harness.doubles;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Pure-JDK parameterized logger + ThreadLocal MDC recorder for INJ-023.
 * Captures raw emitted lines and MDC key/value snapshots (including worker propagation).
 */
public final class FakeStructuredLogger {
    private final List<LogEntry> entries = Collections.synchronizedList(new ArrayList<>());
    private final ThreadLocal<Map<String, String>> mdc = ThreadLocal.withInitial(LinkedHashMap::new);

    public void putMdc(String key, String value) {
        mdc.get().put(key, value);
    }

    public String getMdc(String key) {
        return mdc.get().get(key);
    }

    public Map<String, String> snapshotMdc() {
        return new LinkedHashMap<>(mdc.get());
    }

    public void restoreMdc(Map<String, String> snapshot) {
        mdc.get().clear();
        if (snapshot != null) {
            mdc.get().putAll(snapshot);
        }
    }

    public void clearMdc() {
        mdc.get().clear();
    }

    public void info(String template, Object... args) {
        String rendered = format(template, args);
        Map<String, String> ctx = snapshotMdc();
        StringBuilder line = new StringBuilder();
        line.append("INFO ");
        for (Map.Entry<String, String> e : ctx.entrySet()) {
            line.append('[').append(e.getKey()).append('=').append(e.getValue()).append("] ");
        }
        line.append(rendered);
        entries.add(new LogEntry(line.toString(), ctx, rendered));
    }

    public List<LogEntry> entries() {
        synchronized (entries) {
            return new ArrayList<>(entries);
        }
    }

    public void clearEntries() {
        entries.clear();
    }

    private static String format(String template, Object... args) {
        if (template == null) {
            return "null";
        }
        if (args == null || args.length == 0) {
            return template;
        }
        StringBuilder sb = new StringBuilder();
        int argIdx = 0;
        int pos = 0;
        while (pos < template.length()) {
            int placeholder = template.indexOf("{}", pos);
            if (placeholder < 0 || argIdx >= args.length) {
                sb.append(template.substring(pos));
                break;
            }
            sb.append(template, pos, placeholder);
            sb.append(args[argIdx++]);
            pos = placeholder + 2;
        }
        return sb.toString();
    }

    public static final class LogEntry {
        public final String formattedLine;
        public final Map<String, String> mdcSnapshot;
        public final String message;

        public LogEntry(String formattedLine, Map<String, String> mdcSnapshot, String message) {
            this.formattedLine = formattedLine;
            this.mdcSnapshot = Collections.unmodifiableMap(mdcSnapshot);
            this.message = message;
        }
    }
}
