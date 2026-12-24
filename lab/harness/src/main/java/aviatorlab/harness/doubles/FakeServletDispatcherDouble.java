package aviatorlab.harness.doubles;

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
 * recording double for INJ-003 and INJ-019.
 */
public final class FakeServletDispatcherDouble {
    private final Map<String, List<String>> params = new LinkedHashMap<>();
    private final Map<String, List<String>> headers = new LinkedHashMap<>();
    private final List<Cookie> cookies = new ArrayList<>();
    private final List<DispatchCall> dispatches = Collections.synchronizedList(new ArrayList<>());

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

    public HttpServletRequest asRequest() {
        return (HttpServletRequest) Proxy.newProxyInstance(
                FakeServletDispatcherDouble.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class},
                (proxy, method, args) -> {
                    String m = method.getName();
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
                        String path = String.valueOf(args[0]);
                        return newDispatcher(path);
                    }
                    if ("toString".equals(m)) {
                        return "FakeHttpServletRequestProxy";
                    }
                    return defaultValue(method.getReturnType());
                });
    }

    public HttpServletResponse asResponse() {
        return (HttpServletResponse) Proxy.newProxyInstance(
                FakeServletDispatcherDouble.class.getClassLoader(),
                new Class<?>[]{HttpServletResponse.class},
                (proxy, method, args) -> {
                    if ("toString".equals(method.getName())) {
                        return "FakeHttpServletResponseProxy";
                    }
                    return defaultValue(method.getReturnType());
                });
    }

    private RequestDispatcher newDispatcher(String path) {
        return (RequestDispatcher) Proxy.newProxyInstance(
                FakeServletDispatcherDouble.class.getClassLoader(),
                new Class<?>[]{RequestDispatcher.class},
                (proxy, method, args) -> {
                    String m = method.getName();
                    if ("forward".equals(m) || "include".equals(m)) {
                        dispatches.add(new DispatchCall(m, path));
                        return null;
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
