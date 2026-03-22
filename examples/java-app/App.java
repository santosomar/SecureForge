/**
 * SecureForge Example — Java HTTP Server Application
 * Minimal HTTP server using Java's built-in HttpServer (no Spring Boot dependency).
 * This keeps the image minimal while demonstrating distroless best practices.
 *
 * For production use, replace with Spring Boot or Quarkus native builds.
 */

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.time.Instant;
import java.util.concurrent.Executors;
import java.util.logging.Logger;

public class App {

    private static final Logger LOG = Logger.getLogger(App.class.getName());
    private static final int PORT = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
    private static final long START_TIME = System.currentTimeMillis();

    // ── Main ─────────────────────────────────────────────────────────────────

    public static void main(String[] args) throws IOException {
        // If run as health check (support for Dockerfile HEALTHCHECK)
        if (args.length > 0 && "--healthcheck".equals(args[0])) {
            runHealthCheck();
            return;
        }

        // Configure JVM for containers
        configureJVM();

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", PORT), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());

        // Routes
        server.createContext("/healthz",      App::handleHealthz);
        server.createContext("/readyz",       App::handleReadyz);
        server.createContext("/",             App::handleRoot);
        server.createContext("/api/v1/items", App::handleItems);

        // Graceful shutdown hook
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("Received shutdown signal — stopping server");
            server.stop(30);
            LOG.info("Server stopped");
        }));

        server.start();
        LOG.info(String.format(
            "{\"message\":\"SecureForge Java Example started\",\"port\":%d,\"pid\":%d}",
            PORT, ProcessHandle.current().pid()
        ));
    }

    // ── Handlers ─────────────────────────────────────────────────────────────

    static void handleHealthz(HttpExchange exchange) throws IOException {
        long uptimeMs = System.currentTimeMillis() - START_TIME;
        String body = String.format(
            "{\"status\":\"ok\",\"uptime_ms\":%d}", uptimeMs
        );
        sendResponse(exchange, 200, body);
    }

    static void handleReadyz(HttpExchange exchange) throws IOException {
        sendResponse(exchange, 200, "{\"status\":\"ready\"}");
    }

    static void handleRoot(HttpExchange exchange) throws IOException {
        if (!"/".equals(exchange.getRequestURI().getPath())) {
            sendResponse(exchange, 404, "{\"error\":\"Not found\"}");
            return;
        }
        String runtime = String.format("java %s", System.getProperty("java.version"));
        String body = String.format(
            "{\"service\":\"secureforge-java-example\",\"version\":\"1.0.0\",\"runtime\":\"%s\",\"jvm\":\"%s\"}",
            runtime,
            System.getProperty("java.vm.name")
        );
        sendResponse(exchange, 200, body);
    }

    static void handleItems(HttpExchange exchange) throws IOException {
        String body = """
            {"items":[
              {"id":1,"name":"Alpha","status":"active","created_at":"%s"},
              {"id":2,"name":"Beta","status":"active","created_at":"%s"}
            ],"total":2}
            """.formatted(Instant.now(), Instant.now()).strip();
        sendResponse(exchange, 200, body);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    static void sendResponse(HttpExchange exchange, int status, String body) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        byte[] bytes = body.getBytes();
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    static void configureJVM() {
        // Ensure locale is set correctly
        System.setProperty("file.encoding", "UTF-8");
        System.setProperty("user.timezone", System.getenv().getOrDefault("TZ", "UTC"));
        LOG.info(String.format(
            "{\"message\":\"JVM configured\",\"max_memory_mb\":%d,\"processors\":%d}",
            Runtime.getRuntime().maxMemory() / 1024 / 1024,
            Runtime.getRuntime().availableProcessors()
        ));
    }

    static void runHealthCheck() {
        try {
            var url = new java.net.URL("http://localhost:" + PORT + "/healthz");
            var conn = (java.net.HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            int code = conn.getResponseCode();
            System.exit(code == 200 ? 0 : 1);
        } catch (Exception e) {
            System.exit(1);
        }
    }
}

/**
 * Simple health check entry point for Dockerfile HEALTHCHECK instruction.
 */
class HealthCheck {
    public static void main(String[] args) throws Exception {
        App.runHealthCheck();
    }
}
