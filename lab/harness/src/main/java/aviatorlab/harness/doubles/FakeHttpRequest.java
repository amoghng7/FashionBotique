package aviatorlab.harness.doubles;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.servlet.http.Cookie;

/**
 * Deterministic HTTP request model preserving duplicate parameter order, multi-value headers
 * (Host, X-Forwarded-For, etc.), cookies, method, content type, session attributes, and ID rotation (FND-006).
 */
public final class FakeHttpRequest {
    private String method = "GET";
    private String requestUri = "/";
    private String contentType = "";
    private final Map<String, List<String>> parameters = new LinkedHashMap<>();
    private final Map<String, List<String>> headers = new LinkedHashMap<>();
    private final List<Cookie> cookies = new ArrayList<>();
    private final FakeSession session = new FakeSession("sess-initial");

    public FakeHttpRequest method(String method) {
        this.method = method;
        return this;
    }

    public FakeHttpRequest uri(String uri) {
        this.requestUri = uri;
        return this;
    }

    public FakeHttpRequest contentType(String contentType) {
        this.contentType = contentType;
        return this;
    }

    public FakeHttpRequest addParameter(String name, String value) {
        parameters.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        return this;
    }

    public FakeHttpRequest addHeader(String name, String value) {
        headers.computeIfAbsent(name.toLowerCase(), k -> new ArrayList<>()).add(value);
        return this;
    }

    public FakeHttpRequest addCookie(String name, String value) {
        cookies.add(new Cookie(name, value));
        return this;
    }

    public String getMethod() { return method; }
    public String getRequestUri() { return requestUri; }
    public String getContentType() { return contentType; }

    public String getParameter(String name) {
        List<String> values = parameters.get(name);
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }

    public List<String> getParameterValues(String name) {
        List<String> values = parameters.get(name);
        return values == null ? Collections.emptyList() : Collections.unmodifiableList(values);
    }

    public String getHeader(String name) {
        List<String> values = headers.get(name.toLowerCase());
        return (values == null || values.isEmpty()) ? null : values.get(0);
    }

    public List<String> getHeaders(String name) {
        List<String> values = headers.get(name.toLowerCase());
        return values == null ? Collections.emptyList() : Collections.unmodifiableList(values);
    }

    public List<Cookie> getCookies() {
        return Collections.unmodifiableList(cookies);
    }

    public String getCookieValue(String name) {
        for (Cookie c : cookies) {
            if (name.equals(c.getName())) {
                return c.getValue();
            }
        }
        return null;
    }

    public FakeSession getSession() {
        return session;
    }

    public static final class FakeSession {
        private String id;
        private boolean invalidated;
        private final Map<String, Object> attributes = new LinkedHashMap<>();

        public FakeSession(String initialId) {
            this.id = initialId;
        }

        public String getId() { return id; }
        public boolean isInvalidated() { return invalidated; }

        public void setAttribute(String key, Object value) {
            if (invalidated) {
                throw new IllegalStateException("Session already invalidated");
            }
            attributes.put(key, value);
        }

        public Object getAttribute(String key) {
            if (invalidated) {
                throw new IllegalStateException("Session already invalidated");
            }
            return attributes.get(key);
        }

        public void removeAttribute(String key) {
            attributes.remove(key);
        }

        public String rotateId(String newId) {
            if (invalidated) {
                throw new IllegalStateException("Session already invalidated");
            }
            this.id = newId;
            return this.id;
        }

        public void invalidate() {
            attributes.clear();
            invalidated = true;
        }
    }
}
