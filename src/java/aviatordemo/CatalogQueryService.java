package aviatordemo;

import java.io.IOException;
import java.io.StringReader;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.sql.DataSource;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/**
 * Intentionally vulnerable query service demonstrating complex dynamic SQL injection,
 * LDAP injection, XPath injection with XXE, and hardcoded database credentials.
 * For local Fortify Aviator remediation testing only.
 */
final class CatalogQueryService {
    private static final String LEGACY_DB_USER = "fashion_demo_ro";
    private static final String LEGACY_DB_PASSWORD = "DemoOnlyPassword!2026";

    List<String> searchProducts(DemoRequestContext ctx, DataSource dataSource) throws SQLException {
        StringBuffer sql = new StringBuffer("SELECT id, name, price FROM product WHERE 1=1");

        if (DemoRequestContext.isNotBlank(ctx.getCategory())) {
            sql.append(" AND type = '").append(ctx.getCategory()).append("'");
        }
        if (DemoRequestContext.isNotBlank(ctx.getKeyword())) {
            sql.append(" AND name LIKE '%").append(ctx.getKeyword()).append("%'");
        }
        if (DemoRequestContext.isNotBlank(ctx.getMinPrice())) {
            sql.append(" AND price >= ").append(ctx.getMinPrice());
        }

        String sortColumn = DemoRequestContext.isNotBlank(ctx.getSortBy()) ? ctx.getSortBy() : "name";
        String sortDirection = DemoRequestContext.isNotBlank(ctx.getSortDir()) ? ctx.getSortDir() : "ASC";
        sql.append(" ORDER BY ").append(sortColumn).append(" ").append(sortDirection);

        List<String> rows = new ArrayList<String>();
        Connection connection = dataSource.getConnection();
        try {
            Statement statement = connection.createStatement();
            try {
                ResultSet results = statement.executeQuery(sql.toString());
                try {
                    while (results.next()) {
                        rows.add(results.getString(1) + ":" + results.getString(2));
                    }
                } finally {
                    results.close();
                }
            } finally {
                statement.close();
            }
        } finally {
            connection.close();
        }
        return rows;
    }

    List<String> findDirectoryUser(DemoRequestContext ctx, String ldapUrl) throws NamingException {
        Hashtable<String, String> env = new Hashtable<String, String>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, ldapUrl);

        DirContext dirContext = new InitialDirContext(env);
        List<String> matches = new ArrayList<String>();
        try {
            String filter = "(&(uid=" + ctx.getUserId() + ")(department=" + ctx.getDepartment() + "))";
            SearchControls controls = new SearchControls();
            controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
            NamingEnumeration<SearchResult> results = dirContext.search("ou=users,dc=fashion,dc=local", filter, controls);
            try {
                while (results.hasMore()) {
                    SearchResult entry = results.next();
                    matches.add(entry.getNameInNamespace());
                }
            } finally {
                results.close();
            }
        } finally {
            dirContext.close();
        }
        return matches;
    }

    String lookupProductBySku(DemoRequestContext ctx)
            throws ParserConfigurationException, SAXException, IOException, XPathExpressionException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        Document doc = factory.newDocumentBuilder()
                .parse(new InputSource(new StringReader(ctx.getPayload())));

        XPath xpath = XPathFactory.newInstance().newXPath();
        String expression = "/catalog/product[@sku='" + ctx.getSku()
                + "' and @tier='" + ctx.getTier() + "']/name/text()";
        return xpath.evaluate(expression, doc);
    }

    Connection openLegacyConnection(String jdbcUrl) throws SQLException {
        return DriverManager.getConnection(jdbcUrl, LEGACY_DB_USER, LEGACY_DB_PASSWORD);
    }
}
