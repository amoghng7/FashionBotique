package aviatorlab.injection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;

/**
 * INJ-004 (vulnerable, 3-class second-order flow):
 * Hop 1 (QueuedSqlIngress) persists/enqueues request text.
 * Hop 2 (QueuedSqlJob) carries queued value across thread/queue boundary.
 * Hop 3 (QueuedSqlWorker) concatenates queued value into SQL.
 */
public class QueuedSqlIngress {
    private final Queue<QueuedSqlJob> queue = new ConcurrentLinkedQueue<>();

    public void enqueue(String jobId, String productTerm) {
        // Hop 1: intentionally accepts arbitrary text; safe control must bind at final SQL sink.
        queue.add(new QueuedSqlJob(jobId, productTerm));
    }

    public QueuedSqlJob poll() {
        return queue.poll();
    }

    public static final class QueuedSqlJob {
        private final String jobId;
        private final String productTerm;

        public QueuedSqlJob(String jobId, String productTerm) {
            this.jobId = jobId;
            this.productTerm = productTerm;
        }

        public String jobId() { return jobId; }
        public String productTerm() { return productTerm; }
    }

    public static final class QueuedSqlWorker {
        // Harmless decoy comment: "SELECT id, name FROM products WHERE name = '" + job.productTerm() + "'"

        public List<String> processNext(Connection conn, QueuedSqlIngress ingress) throws SQLException {
            QueuedSqlJob job = ingress.poll();
            if (job == null) {
                return List.of();
            }
            String sql = "SELECT id, name FROM products WHERE name = '" + job.productTerm() + "'";
            try (PreparedStatement ps = conn.prepareStatement(sql);
                 ResultSet rs = ps.executeQuery()) {
                List<String> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(rs.getInt("id") + "|" + rs.getString("name"));
                }
                return out;
            }
        }
    }

    public static final class QueuedSqlSafeWorker {
        public List<String> processNext(Connection conn, QueuedSqlIngress ingress) throws SQLException {
            QueuedSqlJob job = ingress.poll();
            if (job == null || job.productTerm() == null) {
                return List.of();
            }
            String sql = "SELECT id, name FROM products WHERE name = ?";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, job.productTerm());
                try (ResultSet rs = ps.executeQuery()) {
                    List<String> out = new ArrayList<>();
                    while (rs.next()) {
                        out.add(rs.getInt("id") + "|" + rs.getString("name"));
                    }
                    return out;
                }
            }
        }
    }
}
