package net.rafalohaki.veloauth.premium;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HttpJsonClientTest {

    private HttpServer server;

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void extractStringFieldReturnsValueWhenPresent() {
        String payload = "{\"id\":\"abcdef\",\"name\":\"Steve\"}";

        String value = HttpJsonClient.extractStringField(payload, "name");

        assertEquals("Steve", value);
    }

    @Test
    void extractStringFieldHandlesFieldsWithWhitespace() {
        String payload = "{ \"uuid\" : \"1234\" , \"extra\" : \"value\" }";

        String value = HttpJsonClient.extractStringField(payload, "uuid");

        assertEquals("1234", value);
    }

    @Test
    void extractStringFieldReturnsNullWhenFieldMissing() {
        String payload = "{\"id\":\"abcdef\"}";

        assertNull(HttpJsonClient.extractStringField(payload, "name"));
    }

    @Test
    void extractStringFieldReturnsNullWhenBodyNull() {
        assertNull(HttpJsonClient.extractStringField(null, "id"));
    }

    @Test
    void extractStringFieldConvertsNumericValueToString() {
        String payload = "{\"id\":\"abcdef\",\"name\":123}";

        assertEquals("123", HttpJsonClient.extractStringField(payload, "name"));
    }

    @Test
    void readBody_responseAboveLimitShouldBeRejectedWithoutUnboundedAllocation() {
        byte[] oversized = "x".repeat(64 * 1024 + 1).getBytes(StandardCharsets.UTF_8);

        assertThrows(IOException.class, () -> HttpJsonClient.readBody(
                new ByteArrayInputStream(oversized), -1L));
    }

    @Test
    void readBody_contentLengthAboveLimitShouldBeRejected() {
        byte[] smallBody = "{}".getBytes(StandardCharsets.UTF_8);

        assertThrows(IOException.class, () -> HttpJsonClient.readBody(
                new ByteArrayInputStream(smallBody), 64L * 1024L + 1L));
    }

    @Test
    void get_TrickledBody_ShouldFailWithinTotalDeadline() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/profile", exchange -> {
            try {
                exchange.sendResponseHeaders(200, 0);
                OutputStream body = exchange.getResponseBody();
                // Bounded, flush-paced chunks keep the body trickling below the per-read timeout,
                // so only the client's total deadline can abort the read.
                for (int chunk = 0; chunk < 100 && !Thread.currentThread().isInterrupted(); chunk++) {
                    body.write('x');
                    body.flush();
                    LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(20));
                }
            } catch (IOException _) {
                // The client aborted after its deadline.
            } finally {
                exchange.close();
            }
        });
        server.start();
        String endpoint = "http://127.0.0.1:" + server.getAddress().getPort() + "/profile?username=";
        int timeoutMs = 500;

        long started = System.nanoTime();
        AtomicReference<IOException> failure = new AtomicReference<>();
        assertTimeoutPreemptively(Duration.ofMillis(timeoutMs * 3L), () -> {
            failure.set(assertThrows(IOException.class,
                    () -> HttpJsonClient.get(endpoint, "Steve", timeoutMs)));
        });
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);

        assertEquals("Premium resolver response timed out", failure.get().getMessage());
        assertTrue(elapsedMillis < 2500,
                "A trickling resolver must not hold a lookup permit past the total deadline");
    }
}
