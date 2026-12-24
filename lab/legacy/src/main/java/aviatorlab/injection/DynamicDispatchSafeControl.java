package aviatorlab.injection;

import java.io.IOException;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * INJ-019 (safe twin): resolves only allowlisted route IDs to fixed internal paths
 * and verifies authorization for admin routes.
 */
public class DynamicDispatchSafeControl {
    private static final Map ALLOWED_ROUTES;
    private static final Map ALLOWED_PARTIALS;

    static {
        Map routes = new HashMap();
        routes.put("catalog", "/WEB-INF/views/catalog.jsp");
        routes.put("cart", "/WEB-INF/views/cart.jsp");
        routes.put("admin-home", "/WEB-INF/views/admin-home.jsp");
        ALLOWED_ROUTES = Collections.unmodifiableMap(routes);

        Map partials = new HashMap();
        partials.put("header", "/WEB-INF/partials/header.jsp");
        partials.put("footer", "/WEB-INF/partials/footer.jsp");
        ALLOWED_PARTIALS = Collections.unmodifiableMap(partials);
    }

    public void forwardToView(HttpServletRequest request, HttpServletResponse response, String routeId, String role)
            throws ServletException, IOException {
        String target = (String) ALLOWED_ROUTES.get(routeId);
        if (target == null) {
            throw new IllegalArgumentException("Unknown route ID: " + routeId);
        }
        if ("admin-home".equals(routeId) && !"ADMIN".equals(role)) {
            throw new SecurityException("Admin role required for route: " + routeId);
        }
        RequestDispatcher dispatcher = request.getRequestDispatcher(target);
        dispatcher.forward(request, response);
    }

    public void includePartial(HttpServletRequest request, HttpServletResponse response, String partialId)
            throws ServletException, IOException {
        String target = (String) ALLOWED_PARTIALS.get(partialId);
        if (target == null) {
            throw new IllegalArgumentException("Unknown partial ID: " + partialId);
        }
        RequestDispatcher dispatcher = request.getRequestDispatcher(target);
        dispatcher.include(request, response);
    }
}
