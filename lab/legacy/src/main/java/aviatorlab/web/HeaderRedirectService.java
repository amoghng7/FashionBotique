package aviatorlab.web;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-019 (vulnerable + safe twin): Refresh and Location header open redirect siblings.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class HeaderRedirectService {
    // Harmless decoy comment: resp.setHeader("Refresh", "0;url=" + destination);

    public void redirectViaRefresh(HttpServletResponse resp, String destination) {
        resp.setHeader("Refresh", "0;url=" + destination);
    }

    public void redirectViaLocation(HttpServletResponse resp, String destination) {
        resp.setStatus(302);
        resp.setHeader("Location", destination);
    }

    public static final class HeaderRedirectSafeControl {
        private static final Map ALLOWED_ROUTES;
        static {
            Map m = new HashMap();
            m.put("home", "/home");
            m.put("catalog", "/catalog");
            m.put("cart", "/cart");
            ALLOWED_ROUTES = Collections.unmodifiableMap(m);
        }

        public void redirectViaRefresh(HttpServletResponse resp, String routeId) {
            String target = resolve(routeId);
            resp.setHeader("Refresh", "3;url=" + target);
        }

        public void redirectViaLocation(HttpServletResponse resp, String routeId) {
            String target = resolve(routeId);
            resp.setStatus(302);
            resp.setHeader("Location", target);
        }

        private static String resolve(String routeId) {
            String target = (String) ALLOWED_ROUTES.get(routeId);
            if (target == null) {
                throw new IllegalArgumentException("Unknown redirect route ID: " + routeId);
            }
            return target;
        }
    }
}
