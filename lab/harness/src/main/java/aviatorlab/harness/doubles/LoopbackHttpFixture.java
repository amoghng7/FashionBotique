package aviatorlab.harness.doubles;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * Loopback-only HTTP fixture for XML/SSRF tests (FND-006).
 * Always binds strictly to 127.0.0.1 with an ephemeral port and shuts down in close().
 */
public final class LoopbackHttpFixture implements AutoCloseable {
    private final HttpServer server;
    private final int port;

    public LoopbackHttpFixture() throws IOException {
        InetSocketAddress addr = new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0);
        this.server = HttpServer.create(addr, 0);
        this.port = server.getAddress().getPort();
    }

    public LoopbackHttpFixture mountText(String path, int status, String contentType, String body) {
        byte[] bytes = (body == null ? "" : body).getBytes(StandardCharsets.UTF_8);
        HttpHandler handler = exchange -> {
            exchange.getResponseHeaders().set("Content-Type", contentType == null ? "text/plain; charset=utf-8" : contentType);
            exchange.sendResponseHeaders(status, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        };
        server.createContext(path, handler);
        return this;
    }

    public LoopbackHttpFixture start() {
        server.start();
        return this;
    }

    public int port() {
        return port;
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + port;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
