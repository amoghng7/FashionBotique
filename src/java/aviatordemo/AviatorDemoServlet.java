package aviatordemo;

import java.io.IOException;
import java.sql.SQLException;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;
import org.xml.sax.SAXException;

/**
 * Intentionally vulnerable and unmapped. Never deploy this demo to an exposed server.
 */
public final class AviatorDemoServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String scenario = request.getParameter("scenario");
        DemoOperations operations = new DemoOperations();

        try {
            if ("sql".equals(scenario)) {
                DemoInput input = new DemoInput(request.getParameter("productId"));
                DataSource dataSource = (DataSource) new InitialContext()
                        .lookup("java:comp/env/Account");
                response.getWriter().println(operations.findProduct(input, dataSource));
            } else if ("xss".equals(scenario)) {
                response.setContentType("text/html;charset=UTF-8");
                response.getWriter().println(request.getParameter("message"));
            } else if ("path".equals(scenario)) {
                DemoInput input = new DemoInput(request.getParameter("catalogFile"));
                response.getWriter().println(operations.readCatalogFile(input));
            } else if ("redirect".equals(scenario)) {
                response.sendRedirect(request.getParameter("destination"));
            } else if ("log".equals(scenario)) {
                DemoInput input = new DemoInput(request.getParameter("search"));
                operations.logSearch(input);
                response.getWriter().println("Search logged");
            } else if ("header".equals(scenario)) {
                response.setHeader("X-Demo-Label", request.getParameter("label"));
            } else if ("xml".equals(scenario)) {
                response.getWriter().println(operations.readXmlRoot(request.getParameter("xml")));
            } else {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Unknown demo scenario");
            }
        } catch (NamingException e) {
            throw new ServletException("Demo data source lookup failed", e);
        } catch (SQLException e) {
            throw new ServletException("Demo database operation failed", e);
        } catch (ParserConfigurationException e) {
            throw new ServletException("Demo XML parser configuration failed", e);
        } catch (SAXException e) {
            throw new ServletException("Demo XML parsing failed", e);
        }
    }
}
