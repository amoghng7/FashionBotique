package aviatorlab.injection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * INJ-002 (safe twin): converts all batch/update/execute paths to fixed PreparedStatements
 * with bound parameters, strict integer ID parsing, allowlisted statuses, and a batch cap.
 */
public class BatchSqlSafeControl {
    private static final int MAX_BATCH_SIZE = 50;
    private static final Set ALLOWED_STATUSES = Collections.unmodifiableSet(
            new HashSet(Arrays.asList(new String[]{"ACTIVE", "ARCHIVED", "DRAFT"})));

    public int archiveBatch(Connection conn, List productIds) throws SQLException {
        if (productIds == null || productIds.isEmpty()) {
            return 0;
        }
        if (productIds.size() > MAX_BATCH_SIZE) {
            throw new IllegalArgumentException("Batch exceeds maximum size of " + MAX_BATCH_SIZE);
        }
        PreparedStatement ps = null;
        try {
            ps = conn.prepareStatement("UPDATE products SET status = ? WHERE id = ?");
            for (int i = 0; i < productIds.size(); i++) {
                int id = parseId(String.valueOf(productIds.get(i)));
                ps.setString(1, "ARCHIVED");
                ps.setInt(2, id);
                ps.addBatch();
            }
            int[] counts = ps.executeBatch();
            int total = 0;
            for (int i = 0; i < counts.length; i++) {
                if (counts[i] > 0) {
                    total += counts[i];
                }
            }
            return total;
        } finally {
            closeQuietly(ps);
        }
    }

    public int updateSingleStatus(Connection conn, String productId, String status) throws SQLException {
        if (!ALLOWED_STATUSES.contains(status)) {
            throw new IllegalArgumentException("Unsupported status: " + status);
        }
        int id = parseId(productId);
        PreparedStatement ps = null;
        try {
            ps = conn.prepareStatement("UPDATE products SET status = ? WHERE id = ?");
            ps.setString(1, status);
            ps.setInt(2, id);
            return ps.executeUpdate();
        } finally {
            closeQuietly(ps);
        }
    }

    public boolean executeArchiveCommand(Connection conn, String productId) throws SQLException {
        int id = parseId(productId);
        PreparedStatement ps = null;
        try {
            ps = conn.prepareStatement("UPDATE products SET status = ? WHERE id = ?");
            ps.setString(1, "ARCHIVED");
            ps.setInt(2, id);
            return ps.execute();
        } finally {
            closeQuietly(ps);
        }
    }

    private int parseId(String raw) {
        if (raw == null || !raw.matches("[0-9]+")) {
            throw new IllegalArgumentException("Invalid numeric product ID: " + raw);
        }
        return Integer.parseInt(raw);
    }

    private void closeQuietly(PreparedStatement ps) {
        if (ps != null) {
            try {
                ps.close();
            } catch (SQLException ignored) {
                // cleanup
            }
        }
    }
}
