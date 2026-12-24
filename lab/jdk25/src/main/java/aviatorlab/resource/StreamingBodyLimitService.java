package aviatorlab.resource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

/** DOS-021 (vulnerable + safe twin): Buffering full body before size check vs streaming byte cap with early abort. */
public class StreamingBodyLimitService {
    public byte[] readAllUnbounded(InputStream in, long declaredContentLength) throws IOException {
        // Trap: trusts declaredContentLength or reads everything into memory before checking size.
        try (InputStream stream = in) {
            return stream.readAllBytes();
        }
    }

    public static final class SafeControl {
        public byte[] readBounded(InputStream in, Long declaredContentLength, int maxBytes) throws IOException {
            if (maxBytes <= 0) {
                throw new IllegalArgumentException("maxBytes must be positive");
            }
            if (declaredContentLength != null && (declaredContentLength < 0 || declaredContentLength > maxBytes)) {
                in.close();
                throw new SecurityException("Declared content length rejected: " + declaredContentLength);
            }
            try (InputStream stream = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[Math.min(64, maxBytes + 1)];
                int total = 0;
                int n;
                while ((n = stream.read(buf)) != -1) {
                    total += n;
                    if (total > maxBytes) {
                        throw new SecurityException("Streaming body exceeded max bytes: " + maxBytes);
                    }
                    out.write(buf, 0, n);
                }
                return out.toByteArray();
            }
        }
    }
}
