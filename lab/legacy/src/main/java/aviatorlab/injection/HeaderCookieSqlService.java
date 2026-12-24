package aviatorlab.injection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;

/**
 * INJ-003 (vulnerable): validates query parameter q, but flows X-Catalog-Filter header
 * and catalog_region cookie directly into SQL.
 * Wrong-fix trap: sanitizing only request.getParameter().
 * Java-1.5-style syntax.
 */
public class HeaderCookieSqlService {
    // Harmless decoy comment: WHERE region = '" + regionCookie + "' AND category = '" + filterHeader + "'

    public List findCatalog(Connection conn, HttpServletRequest request) throws SQLException {
        String search = request.getParameter("q");
        if (search == null || !search.matches("[A-Za-z0-9 ]*")) {
            throw new IllegalArgumentException("Invalid query parameter");
        }
        String filterHeader = request.getHeader("X-Catalog-Filter");
        if (filterHeader == null || filterHeader.length() == 0) {
            filterHeader = "dress";
        }
        String regionCookie = "US";
        Cookie[] cookies = request.getCookies();
        if (cookies != null) {
            for (int i = 0; i < cookies.length; i++) {
                if ("catalog_region".equals(cookies[i].getName())) {
                    regionCookie = cookies[i].getValue();
                    break;
                }
            }
        }
        String sql = "SELECT id, name, category, region FROM catalog WHERE category = '" + filterHeader
                + "' AND region = '" + regionCookie + "' AND name LIKE ?";
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            ps.setString(1, "%" + search + "%");
            rs = ps.executeQuery();
            List rows = new ArrayList();
            while (rs.next()) {
                rows.add(rs.getInt("id") + "|" + rs.getString("name") + "|" + rs.getString("category") + "|" + rs.getString("region"));
            }
            return rows;
        } finally {
            if (rs != null) { try { rs.close(); } catch (SQLException ignored) {} }
            if (ps != null) { try { ps.close(); } catch (SQLException ignored) {} }
        }
    }
}
