package aviatorlab.harness.doubles;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Deterministic HTTP response recorder capturing status, raw multi-value headers,
 * Set-Cookie lines, content type, redirect location, and committed body (FND-006).
 */
public final class FakeHttpResponse {
    private int status = 200;
    private String contentType = "";
    private String redirectLocation;
    private boolean committed;
    private final Map<String, List<String>> headers = new LinkedHashMap<>();
    private final StringBuilder body = new StringBuilder();

    public void setStatus(int status) {
        this.status = status;
    }

    public int getStatus() { return status; }

    public void setContentType(String contentType) {
        this.contentType = contentType;
        setHeader("Content-Type", contentType);
    }

    public String getContentType() { return contentType; }

    public void setHeader(String name, String value) {
        List<String> list = new ArrayList<>();
        list.add(value);
        headers.put(name.toLowerCase(), list);
    }

    public void addHeader(String name, String value) {
        headers.computeIfAbsent(name.toLowerCase(), k -> new ArrayList<>()).add(value);
    }

    public String getHeader(String name) {
        List<String> list = headers.get(name.toLowerCase());
        return (list == null || list.isEmpty()) ? null : list.get(0);
    }

    public List<String> getHeaders(String name) {
        List<String> list = headers.get(name.toLowerCase());
        return list == null ? Collections.emptyList() : Collections.unmodifiableList(list);
    }

    public void sendRedirect(String location) {
        this.redirectLocation = location;
        this.status = 302;
        setHeader("Location", location);
        this.committed = true;
    }

    public String getRedirectLocation() { return redirectLocation; }

    public void writeBody(String chunk) {
        body.append(chunk == null ? "" : chunk);
    }

    public void commit() {
        this.committed = true;
    }

    public boolean isCommitted() { return committed; }
    public String getBody() { return body.toString(); }
}
