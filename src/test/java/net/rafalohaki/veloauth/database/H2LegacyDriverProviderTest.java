package net.rafalohaki.veloauth.database;

import com.sun.net.httpserver.HttpServer;
import net.rafalohaki.veloauth.util.BoundedIo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

class H2LegacyDriverProviderTest {

    private static final Logger LOGGER = LoggerFactory.getLogger(H2LegacyDriverProviderTest.class);
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");

    @TempDir
    Path tempDir;

    @Test
    void resolveJar_rejectsPlainHttpWhenHttpsIsRequiredWithActionableOfflineGuidance() {
        Path cacheDir = tempDir.resolve("cache");
        H2LegacyDriverProvider provider = new H2LegacyDriverProvider(
                cacheDir, null, true, Duration.ofSeconds(5), LOGGER, DB_MARKER);

        IOException ex = assertThrows(IOException.class, () ->
                provider.resolveJar(
                        H2LegacyDriverProvider.LegacyH2Format.FORMAT_2,
                        URI.create("http://127.0.0.1:1/h2-2.1.214.jar")));

        assertTrue(ex.getMessage().contains("HTTPS"),
                "Expected HTTPS requirement in message: " + ex.getMessage());
        assertTrue(ex.getMessage().contains(H2LegacyDriverProvider.LegacyH2Format.FORMAT_2.sha256()),
                "Expected pinned SHA-256 in offline guidance: " + ex.getMessage());
        assertTrue(ex.getMessage().contains(cacheDir.resolve("h2-2.1.214.jar").toString()),
                "Expected exact offline cache path in guidance: " + ex.getMessage());
    }

    @Test
    void resolveJar_rejectsHttpErrorAndLeavesCacheClean() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/h2.jar", exchange -> {
            hits.incrementAndGet();
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });
        server.start();
        try {
            Path cacheDir = tempDir.resolve("cache");
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/h2.jar");
            try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
                H2LegacyDriverProvider provider = new H2LegacyDriverProvider(
                        cacheDir, client, false, Duration.ofSeconds(5), LOGGER, DB_MARKER);

                IOException ex = assertThrows(IOException.class, () ->
                        provider.resolveJar(H2LegacyDriverProvider.LegacyH2Format.FORMAT_2, uri));

                assertEquals(1, hits.get());
                assertTrue(ex.getMessage().contains("HTTP 404"), ex.getMessage());
                assertTrue(ex.getMessage().contains(H2LegacyDriverProvider.LegacyH2Format.FORMAT_2.defaultUri().toString()),
                        ex.getMessage());
                assertFalse(Files.exists(cacheDir.resolve("h2-2.1.214.jar")));
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void resolveJar_rejectsTamperedPayloadWithSha256Mismatch() throws Exception {
        byte[] fakeJar = buildFakeJarBytes(true);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/h2.jar", exchange -> {
            exchange.sendResponseHeaders(200, fakeJar.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(fakeJar);
            }
        });
        server.start();
        try {
            Path cacheDir = tempDir.resolve("cache");
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/h2.jar");
            try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
                H2LegacyDriverProvider provider = new H2LegacyDriverProvider(
                        cacheDir, client, false, Duration.ofSeconds(5), LOGGER, DB_MARKER);

                IOException ex = assertThrows(IOException.class, () ->
                        provider.resolveJar(H2LegacyDriverProvider.LegacyH2Format.FORMAT_2, uri));

                assertTrue(ex.getMessage().contains("SHA-256"), ex.getMessage());
                assertFalse(Files.exists(cacheDir.resolve("h2-2.1.214.jar")));
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void resolveJar_rejectsOversizedDeclaredContentLength() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/huge.jar", exchange -> {
            exchange.getResponseHeaders().add("Content-Length", String.valueOf(16L * 1024 * 1024));
            exchange.sendResponseHeaders(200, 0);
            exchange.close();
        });
        server.start();
        try {
            Path cacheDir = tempDir.resolve("cache");
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/huge.jar");
            try (HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()) {
                H2LegacyDriverProvider provider = new H2LegacyDriverProvider(
                        cacheDir, client, false, Duration.ofSeconds(5), LOGGER, DB_MARKER);

                IOException ex = assertThrows(IOException.class, () ->
                        provider.resolveJar(H2LegacyDriverProvider.LegacyH2Format.FORMAT_1, uri));

                assertTrue(ex.getMessage().contains("maximum allowed size"), ex.getMessage());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void resolveJar_stalledDownloadFailsInsteadOfBlockingStartup() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/h2.jar", exchange -> {
            exchange.sendResponseHeaders(200, 1024);
            exchange.getResponseBody().write(new byte[16]);
            exchange.getResponseBody().flush();
            try {
                release.await();
            } catch (InterruptedException _) {
                Thread.currentThread().interrupt();
            }
            exchange.close();
        });
        server.start();
        try {
            Path cacheDir = tempDir.resolve("cache");
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/h2.jar");
            H2LegacyDriverProvider provider = new H2LegacyDriverProvider(
                    cacheDir, null, false, Duration.ofSeconds(1), LOGGER, DB_MARKER);

            IOException ex = assertTimeoutPreemptively(Duration.ofSeconds(15), () ->
                    assertThrows(IOException.class, () ->
                            provider.resolveJar(H2LegacyDriverProvider.LegacyH2Format.FORMAT_2, uri)));

            assertTrue(ex.getMessage().contains("timed out"), ex.getMessage());
            try (var files = Files.list(cacheDir)) {
                assertEquals(0L, files.count(), "A failed download must not leave files behind");
            }
        } finally {
            release.countDown();
            server.stop(0);
        }
    }

    @Test
    void isValidArtifact_requiresBothMatchingSha256AndDriverClassEntry() throws Exception {
        Path jarWithDriver = tempDir.resolve("with-driver.jar");
        Files.write(jarWithDriver, buildFakeJarBytes(true));
        String validHash = BoundedIo.sha256(jarWithDriver);

        assertTrue(H2LegacyDriverProvider.isValidArtifact(jarWithDriver, validHash));
        assertFalse(H2LegacyDriverProvider.isValidArtifact(jarWithDriver, "0".repeat(64)));

        Path jarWithoutDriver = tempDir.resolve("no-driver.jar");
        Files.write(jarWithoutDriver, buildFakeJarBytes(false));
        String noDriverHash = BoundedIo.sha256(jarWithoutDriver);

        assertFalse(H2LegacyDriverProvider.isValidArtifact(jarWithoutDriver, noDriverHash),
                "JAR missing org/h2/Driver.class must be rejected even if SHA-256 matches");
    }

    @Test
    void resolveJar_rejectsSymbolicLinkCacheDirectory() throws Exception {
        Path realDir = Files.createDirectory(tempDir.resolve("real-cache"));
        Path symlinkDir = Files.createSymbolicLink(tempDir.resolve("symlink-cache"), realDir);
        H2LegacyDriverProvider provider = new H2LegacyDriverProvider(
                symlinkDir, null, true, Duration.ofSeconds(5), LOGGER, DB_MARKER);

        IOException ex = assertThrows(IOException.class, () ->
                provider.resolveJar(
                        H2LegacyDriverProvider.LegacyH2Format.FORMAT_2,
                        H2LegacyDriverProvider.LegacyH2Format.FORMAT_2.defaultUri()));

        assertTrue(ex.getMessage().contains("symbolic-link"), ex.getMessage());
    }

    private static byte[] buildFakeJarBytes(boolean includeDriverEntry) throws IOException {
        Path tmp = Files.createTempFile("fake-h2-", ".jar");
        try {
            try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(tmp))) {
                String entryName = includeDriverEntry ? "org/h2/Driver.class" : "META-INF/EMPTY.txt";
                jos.putNextEntry(new JarEntry(entryName));
                jos.write("stub".getBytes(StandardCharsets.UTF_8));
                jos.closeEntry();
            }
            return Files.readAllBytes(tmp);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
