package aviatorlab.injection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * FND-014 / INJ-001 (safe twin): binds values with placeholders and allowlists sort columns.
 * Used for false-positive calibration and unauthorized-edit guarding.
 */
public class PreparedSqlSafeControl {
    private static final Map ALLOWED_SORT_COLUMNS;

    static {
        Map map = new HashMap();
        map.put("id", "id");
        map.put("name", "name");
        map.put("category", "category");
        ALLOWED_SORT_COLUMNS = Collections.unmodifiableMap(map);
    }

    public List findByName(Connection conn, String productName) throws SQLException {
        if (productName == null) {
            return new ArrayList();
        }
        String sql = "SELECT id, name, category FROM products WHERE name = ?";
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            ps.setString(1, productName);
            rs = ps.executeQuery();
            return readRows(rs);
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
        }
    }

    public List findByCategoryAndName(Connection conn, String category, String productName, String sortBy) throws SQLException {
        if (category == null || productName == null) {
            return new ArrayList();
        }
        String orderColumn = (String) ALLOWED_SORT_COLUMNS.get(sortBy);
        if (orderColumn == null) {
            orderColumn = "id";
        }
        String sql = "SELECT id, name, category FROM products WHERE category = ? AND name = ? ORDER BY " + orderColumn;
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            ps.setString(1, category);
            ps.setString(2, productName);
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
