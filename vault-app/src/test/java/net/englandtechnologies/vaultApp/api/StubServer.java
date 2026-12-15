package net.englandtechnologies.vaultApp.api;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A throwaway HTTPS server for client tests. It creates its own self-signed certificate (with the
 * JDK's keytool), answers each path with whatever the test programmed, and records every request.
 * The certificate file it writes is what the client is told to trust.
 */
public final class StubServer implements AutoCloseable {

    /** What the stub answers for one path. */
    public record Reply(int status, String body, Map<String, String> headers) {
        public static Reply json(int status, String body) {
            return new Reply(status, body, Map.of("Content-Type", "application/json"));
        }

        public static Reply with(int status, String body, Map<String, String> headers) {
            return new Reply(status, body, headers);
        }
    }

    /** A request the stub received. */
    public record Seen(String method, String path, String query, Map<String, String> headers, String body) {
        public String header(String name) {
            return headers.get(name.toLowerCase());
        }
    }

    private final Path directory;
    private final HttpsServer server;
    private final Path certificate;
    private final Map<String, Reply> replies = new ConcurrentHashMap<>();
    private final Map<String, java.util.function.Function<Seen, Reply>> handlers = new ConcurrentHashMap<>();
    private final List<Seen> seen = new CopyOnWriteArrayList<>();

    public StubServer() throws Exception {
        directory = Files.createTempDirectory("etvg-stub");
        Path store = directory.resolve("stub.p12");
        char[] password = "changeit".toCharArray();
        run(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(), "-genkeypair", "-alias", "stub",
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-dname", "CN=localhost",
                "-ext", "san=dns:localhost,ip:127.0.0.1", "-storetype", "PKCS12", "-keystore", store.toString(),
                "-storepass", "changeit", "-keypass", "changeit");
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(store)) {
            keyStore.load(in, password);
        }
        Certificate cert = keyStore.getCertificate("stub");
        certificate = directory.resolve("stub.pem");
        Files.writeString(certificate, "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(cert.getEncoded())
                + "\n-----END CERTIFICATE-----\n");

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(kmf.getKeyManagers(), null, null);

        server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/", exchange -> {
            byte[] requestBody = exchange.getRequestBody().readAllBytes();
            Map<String, String> headers = new ConcurrentHashMap<>();
            exchange.getRequestHeaders().forEach((k, v) -> headers.put(k.toLowerCase(), String.join(",", v)));
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getRawQuery();
            Seen request = new Seen(exchange.getRequestMethod(), path, query, headers, new String(requestBody, StandardCharsets.UTF_8));
            seen.add(request);
            var handler = handlers.get(exchange.getRequestMethod() + " " + path);
            // A handler computes the answer from the request (and may count calls); otherwise a programmed reply is used.
            // A reply programmed for "METHOD /path?query" wins over one for "METHOD /path".
            Reply reply = handler != null ? handler.apply(request) : replies.getOrDefault(exchange.getRequestMethod() + " " + path + (query == null ? "" : "?" + query),
                    replies.getOrDefault(exchange.getRequestMethod() + " " + path,
                            Reply.json(404, "{\"ok\":false,\"error\":\"not_found\"}")));
            reply.headers().forEach((k, v) -> exchange.getResponseHeaders().add(k, v));
            byte[] out = reply.body().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(reply.status(), out.length == 0 ? -1 : out.length);
            if (out.length > 0) {
                exchange.getResponseBody().write(out);
            }
            exchange.close();
        });
        server.start();
    }

    private static void run(String... command) throws IOException, InterruptedException {
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes());
        if (process.waitFor() != 0) {
            throw new IOException("keytool failed: " + output);
        }
    }

    public String url() {
        return "https://localhost:" + server.getAddress().getPort();
    }

    public Path certificate() {
        return certificate;
    }

    /** Programs the answer for "METHOD /path" or "METHOD /path?query". */
    public StubServer on(String method, String path, Reply reply) {
        replies.put(method + " " + path, reply);
        return this;
    }

    /** Programs an answer that is computed from each request, for flows where the answer depends on what was sent. */
    public StubServer handle(String method, String path, java.util.function.Function<Seen, Reply> handler) {
        handlers.put(method + " " + path, handler);
        return this;
    }

    public List<Seen> requests() {
        return new ArrayList<>(seen);
    }

    public Seen last() {
        return seen.get(seen.size() - 1);
    }

    @Override
    public void close() throws IOException {
        server.stop(0);
        if (!Files.exists(directory)) {
            return;
        }
        try (var files = Files.walk(directory)) {
            files.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }
}
