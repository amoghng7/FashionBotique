package aviatorlab.harness.doubles;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.servlet.RequestDispatcher;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Servlet 2.5 compatible HttpServletRequest / HttpServletResponse / RequestDispatcher
 * recording double for INJ-003, INJ-019, and WEB-014..WEB-025.
 */
public final class FakeServletDispatcherDouble {
    private String method = "GET";
    private boolean secure = false;
    private String scheme = "http";
    private final Map<String, List<String>> params = new LinkedHashMap<>();
    private final Map<String, List<String>> headers = new LinkedHashMap<>();
    private final List<Cookie> cookies = new ArrayList<>();
    private final List<DispatchCall> dispatches = Collections.synchronizedList(new ArrayList<>());

    // Response recording state
    private int status = 200;
    private String contentType = "";
    private String redirectLocation;
    private final Map<String, List<String>> responseHeaders = new LinkedHashMap<>();
    private final List<Cookie> responseCookies = new ArrayList<>();
    private final StringWriter bodyWriter = new StringWriter();
    private final PrintWriter printWriter = new PrintWriter(bodyWriter);

    public FakeServletDispatcherDouble method(String method) {
        this.method = method;
        return this;
    }

    public FakeServletDispatcherDouble secure(boolean secure) {
        this.secure = secure;
        this.scheme = secure ? "https" : "http";
        return this;
    }

    public FakeServletDispatcherDouble scheme(String scheme) {
        this.scheme = scheme;
        this.secure = "https".equalsIgnoreCase(scheme);
        return this;
    }

    public FakeServletDispatcherDouble param(String name, String value) {
        params.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        return this;
    }

    public FakeServletDispatcherDouble header(String name, String value) {
        headers.computeIfAbsent(name.toLowerCase(), k -> new ArrayList<>()).add(value);
        return this;
    }

    public FakeServletDispatcherDouble cookie(String name, String value) {
        cookies.add(new Cookie(name, value));
        return this;
    }

    public List<DispatchCall> dispatches() {
        synchronized (dispatches) {
            return new ArrayList<>(dispatches);
        }
    }

    public int status() { return status; }
    public String contentType() { return contentType; }
    public String redirectLocation() { return redirectLocation; }

    public String responseHeader(String name) {
        List<String> list = responseHeaders.get(name.toLowerCase());
        return (list == null || list.isEmpty()) ? null : list.get(0);
    }

    public List<String> responseHeaders(String name) {
        List<String> list = responseHeaders.get(name.toLowerCase());
        return list == null ? Collections.emptyList() : Collections.unmodifiableList(list);
    }

    public List<Cookie> responseCookies() {
        return Collections.unmodifiableList(responseCookies);
    }

    public String body() {
        printWriter.flush();
        return bodyWriter.toString();
    }

    private void setRespHeader(String name, String value) {
        List<String> list = new ArrayList<>();
        list.add(value);
        responseHeaders.put(name.toLowerCase(), list);
    }

    private void addRespHeader(String name, String value) {
        responseHeaders.computeIfAbsent(name.toLowerCase(), k -> new ArrayList<>()).add(value);
    }

    public HttpServletRequest asRequest() {
        return (HttpServletRequest) Proxy.newProxyInstance(
                FakeServletDispatcherDouble.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, mObj, args) -> {
                    String m = mObj.getName();
                    if ("getMethod".equals(m)) return method;
                    if ("isSecure".equals(m)) return secure;
                    if ("getScheme".equals(m)) return scheme;
                    if ("getParameter".equals(m) && args != null && args.length == 1) {
                        List<String> list = params.get(String.valueOf(args[0]));
                        return (list == null || list.isEmpty()) ? null : list.get(0);
                    }
                    if ("getParameterValues".equals(m) && args != null && args.length == 1) {
                        List<String> list = params.get(String.valueOf(args[0]));
                        return list == null ? null : list.toArray(new String[0]);
                    }
                    if ("getHeader".equals(m) && args != null && args.length == 1) {
                        List<String> list = headers.get(String.valueOf(args[0]).toLowerCase());
                        return (list == null || list.isEmpty()) ? null : list.get(0);
                    }
                    if ("getHeaders".equals(m) && args != null && args.length == 1) {
                        List<String> list = headers.get(String.valueOf(args[0]).toLowerCase());
                        return Collections.enumeration(list == null ? Collections.emptyList() : list);
                    }
                    if ("getCookies".equals(m)) {
                        return cookies.isEmpty() ? null : cookies.toArray(new Cookie[0]);
                    }
                    if ("getRequestDispatcher".equals(m) && args != null && args.length == 1) {
                        return newDispatcher(String.valueOf(args[0]));
                    }
                    if ("toString".equals(m)) {
                        return "FakeHttpServletRequestProxy";
                    }
                    return defaultValue(mObj.getReturnType());
                });
    }

    public HttpServletResponse asResponse() {
        return (HttpServletResponse) Proxy.newProxyInstance(
                FakeServletDispatcherDouble.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class},
                (proxy, mObj, args) -> {
                    String m = mObj.getName();
                    if ("setStatus".equals(m) && args != null && args.length >= 1) {
                        status = (Integer) args[0];
                        return null;
                    }
                    if ("sendError".equals(m) && args != null && args.length >= 1) {
                        status = (Integer) args[0];
                        if (args.length >= 2 && args[1] != null) {
                            printWriter.write(String.valueOf(args[1]));
                        }
                        return null;
                    }
                    if ("setContentType".equals(m) && args != null && args.length == 1) {
                        contentType = String.valueOf(args[0]);
                        setRespHeader("Content-Type", contentType);
                        return null;
                    }
                    if ("setHeader".equals(m) && args != null && args.length == 2) {
                        setRespHeader(String.valueOf(args[0]), String.valueOf(args[1]));
                        return null;
                    }
                    if ("addHeader".equals(m) && args != null && args.length == 2) {
                        addRespHeader(String.valueOf(args[0]), String.valueOf(args[1]));
                        return null;
                    }
                    if ("addCookie".equals(m) && args != null && args.length == 1) {
                        responseCookies.add((Cookie) args[0]);
                        return null;
                    }
                    if ("sendRedirect".equals(m) && args != null && args.length == 1) {
                        redirectLocation = String.valueOf(args[0]);
                        status = 302;
                        setRespHeader("Location", redirectLocation);
                        return null;
                    }
                    if ("encodeURL".equals(m) && args != null && args.length == 1) {
                        String url = String.valueOf(args[0]);
                        return url.contains(";jsessionid=") ? url : url + ";jsessionid=SESS123";
                    }
                    if ("getWriter".equals(m)) {
                        return printWriter;
                    }
                    if ("toString".equals(m)) {
                        return "FakeHttpServletResponseProxy";
                    }
                    return defaultValue(mObj.getReturnType());
                });
    }

    private RequestDispatcher newDispatcher(String path) {
        return (RequestDispatcher) Proxy.newProxyInstance(
                FakeServletDispatcherDouble.class.getClassLoader(),
                new Class<?>[]{RequestDispatcher.class},
                (proxy, mObj, args) -> {
                    String m = mObj.getName();
                    if ("forward".equals(m) || "include".equals(m)) {
                        dispatches.add(new DispatchCall(m, path));
                    }
                    return null;
                });
    }

    private static Object defaultValue(Class<?> type) {
        if (type == boolean.class) return false;
        if (type == int.class) return 0;
        if (type == long.class) return 0L;
        return null;
    }

    public static final class DispatchCall {
        public final String operation;
        public final String path;

        public DispatchCall(String operation, String path) {
            this.operation = operation;
            this.path = path;
        }
    }
}
