package aviatorlab.resource;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/** DOS-022 (vulnerable + safe twin): Per-request thread/unbounded queue vs bounded pool, queue cap, and deadline. */
public class BoundedExecutorService {
    public final AtomicInteger spawnedThreads = new AtomicInteger();

    public boolean acceptUnbounded(int requestedQueueSize, long requestedWaitMs) {
        // Models unbounded thread creation / queue growth without rejection or wait ceiling.
        spawnedThreads.addAndGet(Math.max(0, requestedQueueSize));
        return requestedWaitMs >= 0;
    }

    public static final class SafeControl implements AutoCloseable {
        private final int maxWaitMs;
        private final ThreadPoolExecutor executor;
        public final AtomicInteger rejected = new AtomicInteger();

        public SafeControl(int maxThreads, int queueCapacity, int maxWaitMs) {
            this.maxWaitMs = maxWaitMs;
            this.executor = new ThreadPoolExecutor(
                    maxThreads,
                    maxThreads,
                    0L,
                    TimeUnit.MILLISECONDS,
                    new ArrayBlockingQueue<>(queueCapacity),
                    new ThreadPoolExecutor.AbortPolicy()
            );
        }

        public <T> T submitBounded(java.util.concurrent.Callable<T> task, long requestedWaitMs) throws Exception {
            long effectiveWait = Math.min(Math.max(1L, requestedWaitMs), maxWaitMs);
            if (requestedWaitMs > maxWaitMs) {
                throw new SecurityException("Requested wait exceeds cap: " + requestedWaitMs);
            }
            Future<T> future;
            try {
                future = executor.submit(task);
            } catch (RejectedExecutionException ex) {
                rejected.incrementAndGet();
                throw new SecurityException("Executor saturated; task rejected");
            }
            try {
                return future.get(effectiveWait, TimeUnit.MILLISECONDS);
            } catch (TimeoutException ex) {
                future.cancel(true);
                throw new SecurityException("Task exceeded deadline");
            }
        }

        public List<Future<Integer>> fillSaturation(int count, java.util.concurrent.CountDownLatch gate) {
            List<Future<Integer>> futures = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                final int id = i;
                try {
                    futures.add(executor.submit(() -> {
                        gate.await(1, TimeUnit.SECONDS);
                        return id;
                    }));
                } catch (RejectedExecutionException ex) {
                    rejected.incrementAndGet();
                }
            }
            return futures;
        }

        @Override
        public void close() {
            executor.shutdownNow();
        }
    }
}
