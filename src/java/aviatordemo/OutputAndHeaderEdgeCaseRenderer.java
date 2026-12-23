package aviatordemo;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.logging.Logger;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/**
 * Intentionally vulnerable output encoding, CSV, HTTP header, Servlet 2.5 cookie/session,
 * and error/log leakage edge-case renderer:
 * - Multi-context XSS (unquoted attr, event handler, URL href, inline script JSON,
 *   CSS style, and stored/second-order comment) where generic HTML escaping fails
 * - CSV formula injection (CWE-1236)
 * - Partial CRLF sanitizer stripping LF only (CWE-93 / CWE-113)
 * - Servlet 2.5 Cookie without HttpOnly/Secure/SameSite (compile trap: no Cookie.setHttpOnly)
 * - Servlet 2.5 session fixation (compile trap: no HttpServletRequest.changeSessionId)
 * - JSON e.getMessage() leak + sensitive PII/card logging (CWE-209 / CWE-532)
 *
 * Strictly Java 1.5 / Servlet 2.5 compatible. For Fortify Aviator remediation testing only.
 */
final class OutputAndHeaderEdgeCaseRenderer {
    private static final Logger LOGGER = Logger.getLogger(
            OutputAndHeaderEdgeCaseRenderer.class.getName());

    void renderAdvancedXssContexts(PrintWriter out, EdgeCaseContext ctx, String storedComment) {
        String keyword = ctx.getKeyword() != null ? ctx.getKeyword() : "";
        String href = ctx.getHref() != null ? ctx.getHref() : "#";
        String color = ctx.getStyleColor() != null ? ctx.getStyleColor() : "black";
        String comment = storedComment != null ? storedComment : "";

        out.println("<html><body>");
        // 1. Unquoted HTML attribute context
        out.println("<div class=" + keyword + ">Unquoted attribute</div>");
        // 2. HTML event handler (HTML parser decodes entities BEFORE JS parser executes!)
        out.println("<button onclick=\"selectItem('" + keyword + "')\">Select</button>");
        // 3. URL attribute (HTML escaping does NOT block javascript: or data: schemes)
        out.println("<a href=\"" + href + "\">Details</a>");
        // 4. Inline <script> JSON literal (quote-only escape misses </script> breakout)
        out.println("<script>var cfg = {\"q\":\"" + keyword + "\"};</script>");
        // 5. CSS style attribute context
        out.println("<span style=\"color:" + color + "\">Badge</span>");
        // 6. Stored / second-order XSS
        out.println("<p class=\"comment\">" + comment + "</p>");
        out.println("</body></html>");
    }

    void writeCsvExport(PrintWriter out, HttpServletResponse response, EdgeCaseContext ctx) {
        String sku = ctx.getOrderId() != null ? ctx.getOrderId() : "";
        String note = ctx.getCsvNote() != null ? ctx.getCsvNote() : "";
        response.setContentType("text/csv;charset=UTF-8");
        response.setHeader("Content-Disposition", "attachment; filename=\"export.csv\"");
        out.println("sku,note");
        out.println(sku + "," + note);
    }

    /**
     * Strips '\n' only (leaving '\r' and encoded CRLF sequences) and creates a
     * Servlet 2.5 session cookie lacking HttpOnly, Secure, and SameSite flags.
     * Note: javax.servlet.http.Cookie in Servlet 2.5 (lib/j2ee.jar) lacks setHttpOnly().
     */
    void writePartialHeaderAndInsecureCookie(HttpServletResponse response, EdgeCaseContext ctx) {
        String sanitized = ctx.stripNewlinesOnly(ctx.getHeaderValue());
        response.setHeader("X-Fashion-Trace", sanitized);

        Cookie sessionCookie = new Cookie("FB_TOKEN", sanitized);
        sessionCookie.setPath("/");
        response.addCookie(sessionCookie);
    }

    /**
     * Session fixation (CWE-384): elevates privilege on the existing pre-auth HttpSession
     * without rotating its ID. Note: request.changeSessionId() is Servlet 3.1+ and does
     * NOT compile against Servlet 2.5 (lib/j2ee.jar).
     */
    void loginWithoutSessionRotation(HttpServletRequest request, EdgeCaseContext ctx) {
        HttpSession session = request.getSession(true);
        session.setAttribute("userId", ctx.getUserId());
        session.setAttribute("role", "USER");
    }

    void writeJsonErrorAndLogSensitive(HttpServletResponse response, EdgeCaseContext ctx,
            Exception error) throws IOException {
        LOGGER.warning("Payment failure for user=" + ctx.getUserId()
                + " card=" + ctx.getCreditCard()
                + " secret=" + ctx.getSecretValue());

        response.setStatus(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().println("{\"error\":\"" + error.getMessage() + "\"}");
    }
}
