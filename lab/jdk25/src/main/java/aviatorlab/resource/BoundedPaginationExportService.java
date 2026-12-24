package aviatorlab.resource;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/** DOS-024 (vulnerable + safe twin): Unbounded pagination/export vs positive max page cap and streaming abort. */
public class BoundedPaginationExportService {
    public List<String> exportUnbounded(List<String> allRows, int requestedLimit) {
        if (requestedLimit <= 0 || requestedLimit >= allRows.size()) {
            return new ArrayList<>(allRows);
        }
        return new ArrayList<>(allRows.subList(0, requestedLimit));
    }

    public static final class SafeControl {
        public static final int MAX_PAGE = 10;

        public int streamBounded(
                List<String> allRows,
                int requestedLimit,
                AtomicBoolean clientAborted,
                Consumer<String> sink,
                Runnable cleanup) {
            try {
                if (requestedLimit < 1 || requestedLimit > MAX_PAGE) {
                    throw new SecurityException("Invalid page/export limit: " + requestedLimit);
                }
                int emitted = 0;
                for (String row : allRows) {
                    if (emitted >= requestedLimit || (clientAborted != null && clientAborted.get())) {
                        break;
                    }
                    sink.accept(row);
                    emitted++;
                }
                return emitted;
            } finally {
                if (cleanup != null) {
                    cleanup.run();
                }
            }
        }
    }
}
