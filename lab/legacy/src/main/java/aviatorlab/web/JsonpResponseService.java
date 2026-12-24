package aviatorlab.web;

import java.io.IOException;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-014 (vulnerable + safe twin): JSONP callback injection.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class JsonpResponseService {
    // Harmless decoy comment: resp.getWriter().write(callback + "({\"ok\":true})");

    public void writeJsonp(HttpServletResponse resp, String callback, String jsonPayload) throws IOException {
        resp.setContentType("text/html; charset=UTF-8");
        resp.getWriter().write(callback + "(" + jsonPayload + ");");
    }

    public static final class JsonpResponseSafeControl {
        private static final Set ALLOWED_CALLBACKS;
        static {
            Set s = new HashSet();
            s.add("onCatalogLoaded");
            s.add("handleItems");
            ALLOWED_CALLBACKS = Collections.unmodifiableSet(s);
        }

        public void writeResponse(HttpServletResponse resp, String callback, String jsonPayload) throws IOException {
            resp.setHeader("X-Content-Type-Options", "nosniff");
            if (callback == null || callback.length() == 0) {
                resp.setContentType("application/json; charset=UTF-8");
                resp.getWriter().write(jsonPayload);
                return;
            }
            if (!ALLOWED_CALLBACKS.contains(callback)) {
                throw new IllegalArgumentException("Disallowed JSONP callback: " + callback);
            }
            resp.setContentType("application/javascript; charset=UTF-8");
            resp.getWriter().write("/**/" + callback + "(" + jsonPayload + ");");
        }
    }
}
