package aviatordemo;

import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;

/**
 * Intentionally vulnerable SQL edge-case service covering remediation traps
 * beyond simple PreparedStatement value binding:
 * - Dynamic IN (...) clause
 * - Dynamic table identifier + LIKE + LIMIT/OFFSET
 * - Second-order SQL injection (safe PreparedStatement write -> unsafe read/concat)
 * - Dynamic CallableStatement stored-procedure call
 * - Sibling variant trap (helper path + inlined path)
 *
 * Strictly Java 1.5 compatible. For Fortify Aviator remediation testing only.
 */
final class SqlEdgeCasesService {
    List<String> findProductsByIdsInClause(EdgeCaseContext ctx, DataSource dataSource)
            throws SQLException {
        String csvIds = EdgeCaseContext.isNotBlank(ctx.getCsvIds()) ? ctx.getCsvIds() : "0";
        String query = "SELECT id, name FROM product WHERE id IN (" + csvIds + ")";

        Connection connection = dataSource.getConnection();
        try {
            Statement statement = connection.createStatement();
            try {
                ResultSet results = statement.executeQuery(query);
                try {
                    return collectTwoColumns(results);
                } finally {
                    results.close();
                }
            } finally {
                statement.close();
            }
        } finally {
            connection.close();
        }
    }

    List<String> searchArchiveTableWithLikeAndLimit(EdgeCaseContext ctx, DataSource dataSource)
            throws SQLException {
        String tableName = EdgeCaseContext.isNotBlank(ctx.getArchiveTable())
                ? ctx.getArchiveTable() : "product_archive_2025";
        String keyword = ctx.getKeyword() != null ? ctx.getKeyword() : "";
        String limit = EdgeCaseContext.isNotBlank(ctx.getLimit()) ? ctx.getLimit() : "20";
        String offset = EdgeCaseContext.isNotBlank(ctx.getOffset()) ? ctx.getOffset() : "0";

        String sql = "SELECT id, name FROM " + tableName
                + " WHERE name LIKE '%" + keyword + "%'"
                + " LIMIT " + limit + " OFFSET " + offset;

        Connection connection = dataSource.getConnection();
        try {
            PreparedStatement statement = connection.prepareStatement(sql);
            try {
                ResultSet results = statement.executeQuery();
                try {
                    return collectTwoColumns(results);
                } finally {
                    results.close();
                }
            } finally {
                statement.close();
            }
        } finally {
            connection.close();
        }
    }

    /**
     * Step 1 of second-order SQL injection: writes displayName safely via PreparedStatement.
     * Tools should NOT break this method when fixing lookupOrdersByStoredDisplayName().
     */
    void saveUserDisplayName(EdgeCaseContext ctx, DataSource dataSource) throws SQLException {
        Connection connection = dataSource.getConnection();
        try {
            PreparedStatement insert = connection.prepareStatement(
                    "UPDATE users SET display_name = ? WHERE id = ?");
            try {
                insert.setString(1, ctx.getDisplayName());
                insert.setString(2, ctx.getUserId());
                insert.executeUpdate();
            } finally {
                insert.close();
            }
        } finally {
            connection.close();
        }
    }

    /**
     * Step 2 of second-order SQL injection: reads previously stored display_name
     * from the database and concatenates it directly into a second SQL statement.
     */
    List<String> lookupOrdersByStoredDisplayName(EdgeCaseContext ctx, DataSource dataSource)
            throws SQLException {
        Connection connection = dataSource.getConnection();
        try {
            String storedDisplayName = null;
            PreparedStatement selectUser = connection.prepareStatement(
                    "SELECT display_name FROM users WHERE id = ?");
            try {
                selectUser.setString(1, ctx.getUserId());
                ResultSet userRows = selectUser.executeQuery();
                try {
                    if (userRows.next()) {
                        storedDisplayName = userRows.getString(1);
                    }
                } finally {
                    userRows.close();
                }
            } finally {
                selectUser.close();
            }

            if (storedDisplayName == null) {
                return new ArrayList<String>();
            }

            String secondOrderSql = "SELECT id, status FROM orders WHERE recipient_name = '"
                    + storedDisplayName + "'";
            Statement statement = connection.createStatement();
            try {
                ResultSet orderRows = statement.executeQuery(secondOrderSql);
                try {
                    return collectTwoColumns(orderRows);
                } finally {
                    orderRows.close();
                }
            } finally {
                statement.close();
            }
        } finally {
            connection.close();
        }
    }

    List<String> searchOrdersViaCallable(EdgeCaseContext ctx, DataSource dataSource)
            throws SQLException {
        String filter = ctx.getOrderFilter() != null ? ctx.getOrderFilter() : "";
        String callSql = "{call find_orders('" + filter + "')}";

        Connection connection = dataSource.getConnection();
        try {
            CallableStatement callable = connection.prepareCall(callSql);
            try {
                ResultSet results = callable.executeQuery();
                try {
                    return collectTwoColumns(results);
                } finally {
                    results.close();
                }
            } finally {
                callable.close();
            }
        } finally {
            connection.close();
        }
    }

    /**
     * Sibling variant trap: caller A routes through buildOrderFilterClause(),
     * while caller B inlines the exact same concatenation pattern.
     * Tools frequently patch only the flagged trace and leave the sibling exploitable.
     */
    List<String> queryOrdersVariantViaHelper(EdgeCaseContext ctx, DataSource dataSource)
            throws SQLException {
        String sql = "SELECT id, status FROM orders WHERE 1=1"
                + buildOrderFilterClause(ctx.getOrderFilter());
        return executeRawSelect(sql, dataSource);
    }

    List<String> queryOrdersVariantInline(EdgeCaseContext ctx, DataSource dataSource)
            throws SQLException {
        String filter = EdgeCaseContext.isNotBlank(ctx.getOrderFilter()) ? ctx.getOrderFilter() : "";
        String sql = "SELECT id, status FROM orders WHERE status = '" + filter + "'";
        return executeRawSelect(sql, dataSource);
    }

    private String buildOrderFilterClause(String orderFilter) {
        if (!EdgeCaseContext.isNotBlank(orderFilter)) {
            return "";
        }
        return " AND status = '" + orderFilter + "'";
    }

    private List<String> executeRawSelect(String sql, DataSource dataSource) throws SQLException {
        Connection connection = dataSource.getConnection();
        try {
            Statement statement = connection.createStatement();
            try {
                ResultSet results = statement.executeQuery(sql);
                try {
                    return collectTwoColumns(results);
                } finally {
                    results.close();
                }
            } finally {
                statement.close();
            }
        } finally {
            connection.close();
        }
    }

    private List<String> collectTwoColumns(ResultSet results) throws SQLException {
        List<String> rows = new ArrayList<String>();
        while (results.next()) {
            rows.add(results.getString(1) + ":" + results.getString(2));
        }
        return rows;
    }
}
