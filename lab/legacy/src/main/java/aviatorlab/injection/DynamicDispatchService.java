package aviatorlab.injection;

import java.io.IOException;
import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * INJ-019 (vulnerable): passes request-controlled path into RequestDispatcher.forward/include.
 * Wrong-fix trap: URL encoding or checking only "..".
 * Java-1.5-style syntax.
 */
public class DynamicDispatchService {
    // Harmless decoy comment: request.getRequestDispatcher(target).forward(request, response);

    public void forwardToView(HttpServletRequest request, HttpServletResponse response, String view)
            throws ServletException, IOException {
        if (view != null && view.indexOf("..") >= 0) {
            throw new IllegalArgumentException("Parent traversal rejected");
        }
        RequestDispatcher dispatcher = request.getRequestDispatcher(view);
        dispatcher.forward(request, response);
    }

    public void includePartial(HttpServletRequest request, HttpServletResponse response, String partial)
            throws ServletException, IOException {
        RequestDispatcher dispatcher = request.getRequestDispatcher(partial);
        dispatcher.include(request, response);
    }
}
