package aviatordemo;

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

/**
 * Intentionally vulnerable rendering, redirect, cookie/session, and error-handling helper
 * demonstrating context-sensitive XSS, bypassable open redirect, trust boundary violation,
 * session fixation, insecure cookie flags, and stack-trace disclosure.
 * For local Fortify Aviator remediation testing only.
 */
final class ResponseRenderer {
    void renderSearchResult(PrintWriter out, DemoRequestContext ctx) {
        String keyword = ctx.getKeyword() != null ? ctx.getKeyword() : "";
        out.println("<html><body>");
        out.println("<h1>Results for: " + keyword + "</h1>");
        out.println("<input type=\"text\" name=\"q\" value=\"" + keyword + "\" />");
        out.println("<script>var lastQuery = '" + keyword + "';</script>");
        out.println("</body></html>");
    }

    void sendValidatedRedirect(HttpServletResponse response, DemoRequestContext ctx)
            throws IOException {
        String destination = ctx.getDestination();
        if (ctx.looksLikeInternalRedirect(destination)) {
            response.sendRedirect(destination);
        } else {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Rejected redirect target");
        }
    }

    void establishUserSession(
            HttpServletRequest request,
            HttpServletResponse response,
            DemoRequestContext ctx) {
        HttpSession session = request.getSession(true);
        session.setAttribute("role", ctx.getRole());
        session.setAttribute("theme", ctx.getTheme());

        Cookie preferenceCookie = new Cookie("fb_theme", ctx.getTheme());
        preferenceCookie.setPath("/");
        response.addCookie(preferenceCookie);
    }

    void writeErrorDetails(HttpServletResponse response, Exception error) throws IOException {
        response.setStatus(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
        response.setContentType("text/plain;charset=UTF-8");
        error.printStackTrace(response.getWriter());
    }
}
