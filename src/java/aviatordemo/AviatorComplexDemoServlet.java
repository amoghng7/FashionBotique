package aviatordemo;

import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.TransformerException;
import javax.xml.xpath.XPathExpressionException;
import org.xml.sax.SAXException;

/**
 * Intentionally vulnerable and unmapped servlet dispatching complex multi-file
 * Fortify Aviator remediation test scenarios. Never deploy to an exposed server.
 */
public final class AviatorComplexDemoServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String scenario = request.getParameter("scenario");
        DemoRequestContext ctx = buildContext(request);

        CatalogQueryService queryService = new CatalogQueryService();
        ArchiveAndHttpService archiveAndHttpService = new ArchiveAndHttpService();
        XmlAndSerializationService xmlService = new XmlAndSerializationService();
        SecurityAndExecService securityService = new SecurityAndExecService();
        ResponseRenderer renderer = new ResponseRenderer();

        try {
            if ("dynamic-sql".equals(scenario)) {
                DataSource dataSource = (DataSource) new InitialContext()
                        .lookup("java:comp/env/Account");
                List<String> rows = queryService.searchProducts(ctx, dataSource);
                response.getWriter().println(rows.toString());
            } else if ("ssrf".equals(scenario)) {
                response.getWriter().println(archiveAndHttpService.fetchPartnerFeed(ctx));
            } else if ("cmd".equals(scenario)) {
                response.getWriter().println(securityService.exportReport(ctx));
            } else if ("zip-slip".equals(scenario)) {
                File zipFile = new File("demo-uploads", ctx.getArchivePath());
                File targetDir = new File("demo-extracted");
                List<String> files = archiveAndHttpService.extractArchive(zipFile, targetDir);
                response.getWriter().println(files.toString());
            } else if ("path-partial".equals(scenario)) {
                String writtenPath = archiveAndHttpService.writeExportFile(ctx, ctx.getPayload());
                response.getWriter().println(writtenPath);
            } else if ("deserialize".equals(scenario)) {
                Object restored = xmlService.restorePreferences(ctx.getSerializedHex());
                response.getWriter().println(String.valueOf(restored));
            } else if ("ldap".equals(scenario)) {
                List<String> matches = queryService.findDirectoryUser(ctx, "ldap://localhost:389");
                response.getWriter().println(matches.toString());
            } else if ("xpath".equals(scenario)) {
                response.getWriter().println(queryService.lookupProductBySku(ctx));
            } else if ("sax-xslt".equals(scenario)) {
                String elements = xmlService.parseWithSax(ctx.getPayload());
                String transformed = xmlService.transformCatalogXml(ctx.getPayload(), ctx.getXslt());
                response.getWriter().println(elements + "\n" + transformed);
            } else if ("crypto".equals(scenario)) {
                String ecb = securityService.encryptTokenEcb(ctx.getPayload());
                String cbc = securityService.encryptTokenStaticIv(ctx.getPayload());
                String md5 = securityService.hashLegacyPassword(ctx.getPayload());
                String token = securityService.generateResetToken();
                response.getWriter().println(ecb + "|" + cbc + "|" + md5 + "|" + token);
            } else if ("xss-context".equals(scenario)) {
                response.setContentType("text/html;charset=UTF-8");
                renderer.renderSearchResult(response.getWriter(), ctx);
            } else if ("redirect-bypass".equals(scenario)) {
                renderer.sendValidatedRedirect(response, ctx);
            } else if ("reflection".equals(scenario)) {
                Object handler = securityService.loadDiscountHandler(ctx);
                response.getWriter().println(handler.getClass().getName());
            } else if ("session-cookie-info".equals(scenario)) {
                renderer.establishUserSession(request, response, ctx);
                Connection conn = queryService.openLegacyConnection("jdbc:odbc:fashion");
                try {
                    response.getWriter().println("Connected: " + (conn != null));
                } finally {
                    if (conn != null) {
                        conn.close();
                    }
                }
            } else {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Unknown complex demo scenario");
            }
        } catch (NamingException e) {
            renderer.writeErrorDetails(response, e);
        } catch (SQLException e) {
            renderer.writeErrorDetails(response, e);
        } catch (ParserConfigurationException e) {
            renderer.writeErrorDetails(response, e);
        } catch (SAXException e) {
            renderer.writeErrorDetails(response, e);
        } catch (XPathExpressionException e) {
            renderer.writeErrorDetails(response, e);
        } catch (TransformerException e) {
            renderer.writeErrorDetails(response, e);
        } catch (ClassNotFoundException e) {
            renderer.writeErrorDetails(response, e);
        } catch (InstantiationException e) {
            renderer.writeErrorDetails(response, e);
        } catch (IllegalAccessException e) {
            renderer.writeErrorDetails(response, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            renderer.writeErrorDetails(response, e);
        } catch (GeneralSecurityException e) {
            renderer.writeErrorDetails(response, e);
        }
    }

    private DemoRequestContext buildContext(HttpServletRequest request) {
        return new DemoRequestContext(
                request.getParameter("userId"),
                request.getParameter("category"),
                request.getParameter("keyword"),
                request.getParameter("minPrice"),
                request.getParameter("sortBy"),
                request.getParameter("sortDir"),
                request.getParameter("endpoint"),
                request.getParameter("reportFormat"),
                request.getParameter("targetName"),
                request.getParameter("archivePath"),
                request.getParameter("exportName"),
                request.getParameter("serializedHex"),
                request.getParameter("department"),
                request.getParameter("sku"),
                request.getParameter("tier"),
                request.getParameter("payload"),
                request.getParameter("xslt"),
                request.getParameter("destination"),
                request.getParameter("handlerClass"),
                request.getParameter("role"),
                request.getParameter("theme"));
    }
}
