package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.util.BoundedIo;
import org.slf4j.Logger;
import org.slf4j.Marker;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.Driver;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Resolves and verifies SHA-256-pinned legacy H2 JDBC driver JARs required to read
 * MVStore format 1 (H2 1.4.x / LimboAuth v1) and format 2 (H2 2.0-2.1 / LimboAuth v2)
 * database files during one-time migration to format 3.
 *
 * <p>Operators in air-gapped environments can pre-place the verified JAR inside the cache
 * directory ({@code <dataDir>/h2-upgrade-cache/h2-<version>.jar}) to perform the upgrade
 * completely offline.
 */
final class H2LegacyDriverProvider {

    static final String CACHE_DIRECTORY_NAME = "h2-upgrade-cache";
    private static final String H2_DRIVER_CLASS = "org.h2.Driver";
    private static final Set<String> REQUIRED_ENTRIES = Set.of("org/h2/Driver.class");
    private static final long MAX_JAR_BYTES = 8L * 1024 * 1024;
    private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(30);
    private static final ReentrantLock CACHE_LOCK = new ReentrantLock();

    enum LegacyH2Format {
        FORMAT_1(
                1,
                "1.4.200",
                "h2-1.4.200.jar",
                URI.create("https://repo1.maven.org/maven2/com/h2database/h2/1.4.200/h2-1.4.200.jar"),
                "3ad9ac4b6aae9cd9d3ac1c447465e1ed06019b851b893dd6a8d76ddb6d85bca6"),
        FORMAT_2(
                2,
                "2.1.214",
                "h2-2.1.214.jar",
                URI.create("https://repo1.maven.org/maven2/com/h2database/h2/2.1.214/h2-2.1.214.jar"),
                "d623cdc0f61d218cf549a8d09f1c391ff91096116b22e2475475fce4fbe72bd0");

        private final int formatVersion;
        private final String h2Version;
        private final String fileName;
        private final URI defaultUri;
        private final String sha256;

        LegacyH2Format(int formatVersion, String h2Version, String fileName, URI defaultUri, String sha256) {
            this.formatVersion = formatVersion;
            this.h2Version = h2Version;
            this.fileName = fileName;
            this.defaultUri = defaultUri;
            this.sha256 = sha256;
        }

        int formatVersion() {
            return formatVersion;
        }

        String h2Version() {
            return h2Version;
        }

        String fileName() {
            return fileName;
        }

        URI defaultUri() {
            return defaultUri;
        }

        String sha256() {
            return sha256;
        }

        static LegacyH2Format fromFormatVersion(int formatVersion) {
            return switch (formatVersion) {
                case 1 -> FORMAT_1;
                case 2 -> FORMAT_2;
                default -> null;
            };
        }
    }

    /** Driver loaded in an isolated classloader that must be closed after migration finishes. */
    static final class IsolatedDriver implements AutoCloseable {
        private final URLClassLoader classLoader;
        private final Driver driver;

        IsolatedDriver(URLClassLoader classLoader, Driver driver) {
            this.classLoader = classLoader;
            this.driver = driver;
        }

        Driver driver() {
            return driver;
        }

        @Override
        public void close() throws IOException {
            classLoader.close();
        }
    }

    private final Path cacheDirectory;
    /** Null means a short-lived client per download, so nothing stays open after the upgrade. */
    private final HttpClient httpClient;
    private final boolean requireHttps;
    private final Duration requestTimeout;
    private final Logger logger;
    private final Marker dbMarker;

    H2LegacyDriverProvider(Path localDataDirectory, Logger logger, Marker dbMarker) {
        this(localDataDirectory.resolve(CACHE_DIRECTORY_NAME),
                null, true, DEFAULT_TIMEOUT, logger, dbMarker);
    }

    H2LegacyDriverProvider(
            Path cacheDirectory,
            HttpClient httpClient,
            boolean requireHttps,
            Duration requestTimeout,
            Logger logger,
            Marker dbMarker) {
        this.cacheDirectory = Objects.requireNonNull(cacheDirectory, "cacheDirectory")
                .toAbsolutePath().normalize();
        this.httpClient = httpClient;
        this.requireHttps = requireHttps;
        this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.dbMarker = Objects.requireNonNull(dbMarker, "dbMarker");
    }

    IsolatedDriver loadDriver(LegacyH2Format format) throws IOException {
        Path jarPath = resolveJar(format, format.defaultUri());
        return loadDriverFromJar(jarPath);
    }

    Path resolveJar(LegacyH2Format format, URI downloadUri) throws IOException {
        CACHE_LOCK.lock();
        try {
            rejectSymbolicLink(cacheDirectory);
            Files.createDirectories(cacheDirectory);
            Path target = cacheDirectory.resolve(format.fileName());
            rejectSymbolicLink(target);
            if (isValidArtifact(target, format.sha256())) {
                logger.info(dbMarker, "Using verified cached legacy H2 {} driver from {}",
                        format.h2Version(), target);
                return target;
            }
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                logger.warn(dbMarker,
                        "Cached legacy H2 driver {} failed SHA-256 verification; replacing", target);
            }
            return downloadAndPublish(format, downloadUri, target);
        } finally {
            CACHE_LOCK.unlock();
        }
    }

    static IsolatedDriver loadDriverFromJar(Path jarPath) throws IOException {
        URL jarUrl = jarPath.toUri().toURL();
        // Platform classloader exposes java.sql.Driver while hiding VeloAuth's bundled H2 2.6.x.
        URLClassLoader loader = new URLClassLoader(
                new URL[]{jarUrl}, ClassLoader.getPlatformClassLoader());
        try {
            Class<?> driverClass = loader.loadClass(H2_DRIVER_CLASS);
            Object instance = driverClass.getDeclaredConstructor().newInstance();
            if (!(instance instanceof Driver driver)) {
                throw new IOException(H2_DRIVER_CLASS + " does not implement java.sql.Driver");
            }
            return new IsolatedDriver(loader, driver);
        } catch (ReflectiveOperationException | LinkageError e) {
            loader.close();
            throw new IOException("Failed to instantiate legacy H2 driver from " + jarPath, e);
        } catch (IOException | RuntimeException e) {
            loader.close();
            throw e;
        }
    }

    private Path downloadAndPublish(LegacyH2Format format, URI downloadUri, Path target) throws IOException {
        Path temporary = Files.createTempFile(cacheDirectory, ".h2-legacy-", ".download");
        try {
            validateTransport(downloadUri);
            logger.info(dbMarker,
                    "Downloading verified legacy H2 {} migration driver from {} to convert MVStore format {} database",
                    format.h2Version(), downloadUri.getHost(), format.formatVersion());
            downloadBody(downloadUri, temporary);
            BoundedIo.applyOwnerOnlyPermissions(temporary);
            if (!isValidArtifact(temporary, format.sha256())) {
                throw new IOException("Downloaded " + format.fileName()
                        + " failed SHA-256 or JAR structure verification (expected " + format.sha256() + ")");
            }
            BoundedIo.publishAtomically(temporary, target);
            if (!isValidArtifact(target, format.sha256())) {
                throw new IOException("Published " + format.fileName() + " failed post-move SHA-256 verification");
            }
            logger.info(dbMarker, "Verified and cached legacy H2 {} driver at {}",
                    format.h2Version(), target);
            return target;
        } catch (IOException e) {
            throw new IOException(buildOfflineGuidance(format, target, e.getMessage()), e);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private void downloadBody(URI downloadUri, Path temporary) throws IOException {
        if (httpClient != null) {
            download(httpClient, downloadUri, temporary);
            return;
        }
        try (HttpClient ownedClient = HttpClient.newBuilder()
                .connectTimeout(requestTimeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build()) {
            download(ownedClient, downloadUri, temporary);
        }
    }

    private void download(HttpClient client, URI downloadUri, Path temporary) throws IOException {
        BoundedIo.download(client, downloadUri, requestTimeout, temporary, MAX_JAR_BYTES, "Legacy H2 driver");
    }

    private void validateTransport(URI downloadUri) throws IOException {
        if (requireHttps && !"https".equalsIgnoreCase(downloadUri.getScheme())) {
            throw new IOException("Legacy H2 driver must be downloaded over HTTPS");
        }
    }

    private static void rejectSymbolicLink(Path path) throws IOException {
        if (Files.isSymbolicLink(path)) {
            throw new IOException("Refusing symbolic-link path for H2 upgrade cache: " + path);
        }
    }

    static boolean isValidArtifact(Path path, String expectedSha256) {
        return BoundedIo.isVerifiedJar(path, MAX_JAR_BYTES, expectedSha256, REQUIRED_ENTRIES);
    }

    private static String buildOfflineGuidance(LegacyH2Format format, Path target, String reason) {
        return "Automatic H2 MVStore format " + format.formatVersion() + " -> format 3 migration "
                + "could not fetch legacy H2 " + format.h2Version() + " (" + reason + "). "
                + "For offline/air-gapped servers, download " + format.defaultUri()
                + " (SHA-256: " + format.sha256() + "), place it at " + target
                + ", and restart Velocity.";
    }
}
