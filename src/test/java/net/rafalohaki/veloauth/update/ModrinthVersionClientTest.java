package net.rafalohaki.veloauth.update;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import net.rafalohaki.veloauth.BuildConstants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ModrinthVersionClientTest {

    private static final String REQUEST_PATH = "/v2/project/veloauth/version";
    private static final String REQUEST_QUERY =
            "loaders=%5B%22velocity%22%5D&include_changelog=false";
    private static final String VELOCITY_LOADERS = "[\"velocity\"]";
    private static final String RELEASE_TYPE = "release";

    private HttpServer server;
    private final AtomicReference<CapturedRequest> captured = new AtomicReference<>();

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void check_StableVelocityReleases_SelectsHighestNumericVersionRegardlessOfOrder()
            throws Exception {
        String payload = "[" + release("1.9.9", RELEASE_TYPE, VELOCITY_LOADERS) + ","
                + release("2.0.0", "beta", VELOCITY_LOADERS) + ","
                + release("9.9.9", RELEASE_TYPE, "[\"fabric\"]") + ","
                + release("1.10.0", RELEASE_TYPE, VELOCITY_LOADERS) + ","
                + "{\"version_type\":\"" + RELEASE_TYPE + "\",\"loaders\":[\"velocity\"]},"
                + "\"not-an-object\","
                + release("1.11", RELEASE_TYPE, VELOCITY_LOADERS) + ","
                + release("1.10.0-SNAPSHOT", RELEASE_TYPE, VELOCITY_LOADERS) + ","
                + release("1.10.0", RELEASE_TYPE, VELOCITY_LOADERS) + "]";
        ModrinthVersionClient client = clientFor(serveJson(200, payload));

        Optional<ModrinthVersionClient.Release> result = client.check("1.9.0");

        assertTrue(result.isPresent());
        assertEquals("1.10.0", result.orElseThrow().latestVersion());
        assertTrue(result.orElseThrow().updateAvailable());
    }

    @Test
    void check_InstalledVersionSameOrNewer_PreservesPublishedReleaseWithoutUpdate()
            throws Exception {
        String payload = "[" + release("1.10.0", RELEASE_TYPE, VELOCITY_LOADERS) + "]";
        ModrinthVersionClient client = clientFor(serveJson(200, payload));

        ModrinthVersionClient.Release same = client.check("1.10.0").orElseThrow();
        ModrinthVersionClient.Release older = client.check("2.0.0").orElseThrow();

        assertEquals("1.10.0", same.latestVersion());
        assertFalse(same.updateAvailable());
        assertEquals("1.10.0", older.latestVersion());
        assertFalse(older.updateAvailable());
    }

    @Test
    void check_NonStableInstalledBuilds_SkipNetworkEntirely() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        URI endpoint = startServer(exchange -> {
            requests.incrementAndGet();
            writeJson(exchange, 200, "[" + release("9.9.9", RELEASE_TYPE, VELOCITY_LOADERS) + "]");
        });
        ModrinthVersionClient client = new ModrinthVersionClient(endpoint, Duration.ofSeconds(2));
        String[] nonStableBuilds = {
                null, "", "dev", "1.6.4-SNAPSHOT", "1.6.4-dev", "v1.6.4", "1.6", "1.6.4.0",
                " 1.6.4", "1.6.4+build"
        };

        for (String installed : nonStableBuilds) {
            assertEquals(Optional.empty(), client.check(installed), "installed=" + installed);
        }

        assertEquals(0, requests.get());
    }

    @Test
    void check_HttpErrorStatus_ReturnsEmpty() throws Exception {
        ModrinthVersionClient client = clientFor(serveJson(503, "{\"error\":\"maintenance\"}"));

        assertEquals(Optional.empty(), client.check("1.0.0"));
    }

    @Test
    void check_InvalidJson_ReturnsEmpty() throws Exception {
        ModrinthVersionClient client = clientFor(serveJson(200, "not-json"));

        assertEquals(Optional.empty(), client.check("1.0.0"));
    }

    @Test
    void check_NoEligibleStableVelocityRelease_ReturnsEmpty() throws Exception {
        String payload = "[" + release("2.0.0", "alpha", VELOCITY_LOADERS) + ","
                + release("2.1.0", "beta", VELOCITY_LOADERS) + ","
                + release("2.2.0", RELEASE_TYPE, "[\"fabric\"]") + "]";
        ModrinthVersionClient client = clientFor(serveJson(200, payload));

        assertEquals(Optional.empty(), client.check("1.0.0"));
    }

    @Test
    void check_ArchivedRelease_IsIgnoredEvenWhenNewerThanListedRelease() throws Exception {
        String payload = "[" + release("9.9.9", RELEASE_TYPE, VELOCITY_LOADERS, "archived") + ","
                + release("1.5.0", RELEASE_TYPE, VELOCITY_LOADERS, "listed") + "]";
        ModrinthVersionClient.Release result = clientFor(serveJson(200, payload))
                .check("1.0.0")
                .orElseThrow();

        assertEquals("1.5.0", result.latestVersion());
        assertTrue(result.updateAvailable());
    }

    @Test
    void check_UnlistedRelease_IsIgnored() throws Exception {
        String payload = "[" + release("9.9.9", RELEASE_TYPE, VELOCITY_LOADERS, "unlisted") + ","
                + release("1.5.0", RELEASE_TYPE, VELOCITY_LOADERS, "listed") + "]";
        ModrinthVersionClient.Release result = clientFor(serveJson(200, payload))
                .check("1.0.0")
                .orElseThrow();

        assertEquals("1.5.0", result.latestVersion());
    }

    @Test
    void check_DraftScheduledAndUnknownStatuses_AreIgnored() throws Exception {
        String payload = "[" + release("1.5.0", RELEASE_TYPE, VELOCITY_LOADERS, "listed") + ","
                + release("9.0.0", RELEASE_TYPE, VELOCITY_LOADERS, "draft") + ","
                + release("9.1.0", RELEASE_TYPE, VELOCITY_LOADERS, "scheduled") + ","
                + release("9.2.0", RELEASE_TYPE, VELOCITY_LOADERS, "unknown") + "]";
        ModrinthVersionClient.Release result = clientFor(serveJson(200, payload))
                .check("1.0.0")
                .orElseThrow();

        assertEquals("1.5.0", result.latestVersion());
    }

    @Test
    void check_DeclaredOversizedBody_FailsWithoutReadingIt() throws Exception {
        URI endpoint = startServer(exchange -> {
            exchange.sendResponseHeaders(200, ModrinthVersionClient.MAX_RESPONSE_BYTES + 1L);
            exchange.close();
        });

        assertThrows(IOException.class, () -> clientFor(endpoint).check("1.0.0"));
    }

    @Test
    void check_BodyExactlyAtResponseBound_Succeeds() throws Exception {
        String json = "[" + release("1.2.0", RELEASE_TYPE, VELOCITY_LOADERS) + "]";
        String payload = json + " ".repeat(ModrinthVersionClient.MAX_RESPONSE_BYTES - json.length());

        ModrinthVersionClient.Release result = clientFor(serveJson(200, payload))
                .check("1.0.0")
                .orElseThrow();

        assertEquals("1.2.0", result.latestVersion());
        assertTrue(result.updateAvailable());
    }

    @Test
    void check_ChunkedResponseWithoutContentLength_SelectsRelease() throws Exception {
        URI endpoint = startServer(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream body = exchange.getResponseBody()) {
                body.write(("[" + release("1.4.0", RELEASE_TYPE, VELOCITY_LOADERS) + "]")
                        .getBytes(StandardCharsets.UTF_8));
            }
        });

        ModrinthVersionClient.Release result = clientFor(endpoint).check("1.0.0").orElseThrow();

        assertEquals("1.4.0", result.latestVersion());
        assertTrue(result.updateAvailable());
    }

    @Test
    void check_MalformedContentLength_DoesNotEscapeAsUncheckedException() throws Exception {
        URI endpoint = startServer(exchange -> {
            exchange.getResponseHeaders().add("Content-Length", "not-a-number");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream body = exchange.getResponseBody()) {
                body.write(("[" + release("1.2.0", RELEASE_TYPE, VELOCITY_LOADERS) + "]")
                        .getBytes(StandardCharsets.UTF_8));
            } catch (IOException _) {
                // The client rejects the malformed declaration before reading the body.
            }
        });

        try {
            Optional<ModrinthVersionClient.Release> result = clientFor(endpoint).check("1.0.0");
            result.ifPresent(selected -> assertEquals("1.2.0", selected.latestVersion()));
        } catch (IOException _) {
            // A bounded transport failure is acceptable; an unchecked failure fails the test.
        }
    }

    @Test
    void check_TrickledOversizedBody_CancelsAtResponseBound() throws Exception {
        URI endpoint = startServer(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            byte[] chunk = new byte[8 * 1024];
            Arrays.fill(chunk, (byte) 'x');
            try (OutputStream body = exchange.getResponseBody()) {
                for (int written = 0; written < 140 * chunk.length; written += chunk.length) {
                    body.write(chunk);
                }
            } catch (IOException _) {
                // The client rejected the response at its configured bound.
            }
        });

        assertThrows(IOException.class, () -> clientFor(endpoint).check("1.0.0"));
    }

    @Test
    void check_TricklingBody_TimesOutAtDeadlineAndReleasesHandler() throws Exception {
        CountDownLatch releaseHandler = new CountDownLatch(1);
        URI endpoint = startServer(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream body = exchange.getResponseBody()) {
                body.write('{');
                body.flush();
                try {
                    releaseHandler.await();
                } catch (InterruptedException _) {
                    Thread.currentThread().interrupt();
                }
            } catch (IOException _) {
                // The client closed the response after its deadline.
            } finally {
                releaseHandler.countDown();
            }
        });
        ModrinthVersionClient client = new ModrinthVersionClient(endpoint, Duration.ofMillis(300));

        try {
            long startedNanos = System.nanoTime();
            HttpTimeoutException timeout = assertTimeoutPreemptively(Duration.ofSeconds(2), () ->
                    assertThrows(HttpTimeoutException.class, () -> client.check("1.0.0")));
            long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNanos);

            assertEquals("Modrinth version check timed out", timeout.getMessage());
            assertTrue(elapsedMillis < 1_500,
                    "A trickling response must be aborted by the whole-fetch deadline");
        } finally {
            releaseHandler.countDown();
        }
    }

    @Test
    void check_RedirectResponse_IsNotFollowed() throws Exception {
        AtomicInteger redirectTargetRequests = new AtomicInteger();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(REQUEST_PATH, exchange -> {
            exchange.getResponseHeaders().add("Location", "/redirect-target");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/redirect-target", exchange -> {
            redirectTargetRequests.incrementAndGet();
            writeJson(exchange, 200, "[" + release("9.9.9", RELEASE_TYPE, VELOCITY_LOADERS) + "]");
        });
        server.start();

        assertEquals(Optional.empty(), clientFor(endpoint()).check("1.0.0"));
        assertEquals(0, redirectTargetRequests.get());
    }

    @Test
    void check_RequestUsesFixedPathQueryAndDescriptiveUserAgent() throws Exception {
        ModrinthVersionClient client = clientFor(
                serveJson(200, "[" + release("1.2.0", RELEASE_TYPE, VELOCITY_LOADERS) + "]"));

        client.check("1.1.0");

        CapturedRequest request = captured.get();
        assertEquals("GET", request.method());
        assertEquals(REQUEST_PATH, request.rawPath());
        assertEquals(REQUEST_QUERY, request.rawQuery());
        assertEquals("application/json", request.accept());
        assertEquals("VeloAuth/" + BuildConstants.VERSION
                + " (https://github.com/rafalohaki/VeloAuth)", request.userAgent());
    }

    @Test
    void fixedEndpoint_IsPinnedHttpsRequestForStableVelocityReleases() {
        URI endpoint = ModrinthVersionClient.RELEASES_ENDPOINT;

        assertEquals("https", endpoint.getScheme());
        assertEquals("api.modrinth.com", endpoint.getHost());
        assertEquals(REQUEST_PATH, endpoint.getPath());
        assertEquals(REQUEST_QUERY, endpoint.getRawQuery());
        assertNull(endpoint.getUserInfo());
        assertEquals("https://modrinth.com/plugin/veloauth", ModrinthVersionClient.PROJECT_URL);
    }

    private ModrinthVersionClient clientFor(URI endpoint) {
        return new ModrinthVersionClient(endpoint, Duration.ofSeconds(2));
    }

    private URI serveJson(int status, String payload) throws IOException {
        return startServer(exchange -> writeJson(exchange, status, payload));
    }

    private URI startServer(HttpHandler handler) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(REQUEST_PATH, exchange -> {
            captured.set(new CapturedRequest(
                    exchange.getRequestMethod(),
                    exchange.getRequestURI().getRawPath(),
                    exchange.getRequestURI().getRawQuery(),
                    exchange.getRequestHeaders().getFirst("User-Agent"),
                    exchange.getRequestHeaders().getFirst("Accept")));
            handler.handle(exchange);
        });
        server.start();
        return endpoint();
    }

    private URI endpoint() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort()
                + REQUEST_PATH + "?" + REQUEST_QUERY);
    }

    private static void writeJson(HttpExchange exchange, int status, String payload)
            throws IOException {
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream body = exchange.getResponseBody()) {
            body.write(bytes);
        }
    }

    private static String release(String versionNumber, String versionType, String loadersJson) {
        return release(versionNumber, versionType, loadersJson, null);
    }

    private static String release(
            String versionNumber, String versionType, String loadersJson, String status) {
        return "{\"version_number\":\"" + versionNumber
                + "\",\"version_type\":\"" + versionType
                + "\",\"loaders\":" + loadersJson
                + (status == null ? "" : ",\"status\":\"" + status + "\"")
                + "}";
    }

    private record CapturedRequest(
            String method, String rawPath, String rawQuery, String userAgent, String accept) {
    }
}
