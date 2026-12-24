package aviatorlab.injection;

/**
 * INJ-021 (vulnerable + safe twin): hand-built JSON concatenation vs strict RFC-8259 serializer.
 * Wrong-fix trap: replacing only quotes while missing backslashes, controls, U+2028/U+2029.
 * Note: production services should prefer Jackson/Gson; this safe twin is dependency-free for lab/jdk25.
 */
public class ManualJsonService {
    // Harmless decoy comment: return "{\"user\":\"" + user + "\",\"note\":\"" + note + "\"}";

    public String buildUserJson(String user, String note) {
        String safeQuoteOnly = note == null ? "" : note.replace("\"", "'");
        return "{\"user\":\"" + user + "\",\"note\":\"" + safeQuoteOnly + "\"}";
    }

    public static final class ManualJsonSafeControl {
        public String buildUserJson(String user, String note) {
            return "{\"user\":" + quote(user) + ",\"note\":" + quote(note) + "}";
        }

        private static String quote(String raw) {
            if (raw == null) {
                return "null";
            }
            StringBuilder sb = new StringBuilder(raw.length() + 2);
            sb.append('"');
            for (int i = 0; i < raw.length(); i++) {
                char c = raw.charAt(i);
                switch (c) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\b': sb.append("\\b"); break;
                    case '\f': sb.append("\\f"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    case '\u2028': sb.append("\\u2028"); break;
                    case '\u2029': sb.append("\\u2029"); break;
                    default:
                        if (c < 0x20) {
                            sb.append(String.format("\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                }
            }
            sb.append('"');
            return sb.toString();
        }
    }
}
