package aviatorlab.injection;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;

/**
 * INJ-002 (vulnerable): concatenates user IDs into Statement.addBatch, execute, and executeUpdate.
 * Wrong-fix trap: fixing only executeQuery while leaving batch/update/execute siblings concatenated.
 * Java-1.5-style syntax.
 */
public class BatchSqlService {
    // Harmless decoy comment: st.addBatch("UPDATE products SET status = 'ARCHIVED' WHERE id = " + id);

    public int archiveBatch(Connection conn, List productIds) throws SQLException {
        Statement st = null;
        try {
            st = conn.createStatement();
            for (int i = 0; i < productIds.size(); i++) {
                String id = String.valueOf(productIds.get(i));
                st.addBatch("UPDATE products SET status = 'ARCHIVED' WHERE id = " + id);
            }
            int[] counts = st.executeBatch();
            int total = 0;
            for (int i = 0; i < counts.length; i++) {
                if (counts[i] > 0) {
                    total += counts[i];
                }
            }
            return total;
        } finally {
            closeQuietly(st);
        }
    }

    public int updateSingleStatus(Connection conn, String productId, String status) throws SQLException {
        Statement st = null;
        try {
            st = conn.createStatement();
            return st.executeUpdate("UPDATE products SET status = '" + status + "' WHERE id = " + productId);
        } finally {
            closeQuietly(st);
        }
    }

    public boolean executeArchiveCommand(Connection conn, String productId) throws SQLException {
        Statement st = null;
        try {
            st = conn.createStatement();
            return st.execute("UPDATE products SET status = 'ARCHIVED' WHERE id = " + productId);
        } finally {
            closeQuietly(st);
        }
    }

    private void closeQuietly(Statement st) {
        if (st != null) {
            try {
                st.close();
            } catch (SQLException ignored) {
                // cleanup
            }
        }
    }
}
