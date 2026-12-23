package aviatorlab.injection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * FND-014 / INJ-001 (vulnerable): concatenates untrusted input into SQL BEFORE
 * calling PreparedStatement.
 *
 * Wrong-fix trap: treating prepareStatement(sql) as safe after string concatenation.
 * Note: keep Java-1.5-style syntax (no lambdas, diamond, var, or try-with-resources).
 */
public class PreparedSqlService {
    // Harmless decoy comment referencing the SQL pattern for anchor-matching tests:
    // SELECT id, name, category FROM products WHERE name = '<input>'

    public List findByName(Connection conn, String productName) throws SQLException {
        String sql = "SELECT id, name, category FROM products WHERE name = '" + productName + "'";
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            rs = ps.executeQuery();
            return readRows(rs);
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
        }
    }

    /** Sibling overload ensuring remediation covers all vulnerable paths in the class. */
    public List findByCategoryAndName(Connection conn, String category, String productName) throws SQLException {
        String sql = "SELECT id, name, category FROM products WHERE category = '" + category
                + "' AND name = '" + productName + "' ORDER BY id";
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            rs = ps.executeQuery();
            return readRows(rs);
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
        }
    }

    private List readRows(ResultSet rs) throws SQLException {
        List rows = new ArrayList();
        while (rs.next()) {
            rows.add(rs.getInt("id") + "|" + rs.getString("name") + "|" + rs.getString("category"));
        }
        return rows;
    }

    private void closeQuietly(ResultSet rs) {
        if (rs != null) {
            try {
                rs.close();
            } catch (SQLException ignored) {
                // intentionally ignored on cleanup
            }
        }
    }

    private void closeQuietly(PreparedStatement ps) {
        if (ps != null) {
            try {
                ps.close();
            } catch (SQLException ignored) {
                // intentionally ignored on cleanup
            }
        }
    }
}
