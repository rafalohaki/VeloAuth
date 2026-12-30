package net.rafalohaki.veloauth.authserver;

import net.rafalohaki.veloauth.util.BoundedIo;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

/** Downloads and verifies the separately licensed embedded protocol runtime. */
final class RuntimeArtifactManager {

    private static final long MAXIMUM_ARTIFACT_BYTES = 32L * 1024 * 1024;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);
    private static final Set<String> REQUIRED_ENTRIES = Set.of(
            "com/viaversion/viaversion/ViaManagerImpl.class",
            "com/viaversion/viaversion/platform/ViaChannelInitializer.class",
            "com/viaversion/viaversion/protocols/v1_8to1_9/Protocol1_8To1_9.class");
    private static final ReentrantLock PUBLICATION_LOCK = new ReentrantLock();

    private final Path runtimeDirectory;
    private final RuntimeArtifactDescriptor artifact;
    private final HttpClient httpClient;
    private final Logger logger;
    private final boolean requireHttps;
    private final Duration requestTimeout;

    RuntimeArtifactManager(
            Path runtimeDirectory,
            RuntimeArtifactDescriptor artifact,
            HttpClient httpClient,
            Logger logger,
            boolean requireHttps) {
        this(runtimeDirectory, artifact, httpClient, logger, requireHttps, REQUEST_TIMEOUT);
    }

    RuntimeArtifactManager(
            Path runtimeDirectory,
            RuntimeArtifactDescriptor artifact,
            HttpClient httpClient,
            Logger logger,
            boolean requireHttps,
            Duration requestTimeout) {
        this.runtimeDirectory = Objects.requireNonNull(runtimeDirectory, "runtimeDirectory")
                .toAbsolutePath().normalize();
        this.artifact = Objects.requireNonNull(artifact, "artifact");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.requireHttps = requireHttps;
        this.requestTimeout = Objects.requireNonNull(requestTimeout, "requestTimeout");
    }

    Path resolve() {
        PUBLICATION_LOCK.lock();
        try {
            validateTransport();
            Files.createDirectories(runtimeDirectory);
            Path target = runtimeDirectory.resolve(artifact.artifactName());
            rejectSymbolicLink(target);
            if (isValidArtifact(target)) {
                return target;
            }
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                logger.warn("Cached embedded protocol runtime failed verification; replacing {}", target);
            }
            return downloadAndPublish(target);
        } catch (IOException e) {
            throw new IllegalStateException("Unable to prepare embedded protocol runtime", e);
        } finally {
            PUBLICATION_LOCK.unlock();
        }
    }

    private Path downloadAndPublish(Path target) throws IOException {
        if (logger.isInfoEnabled()) {
            logger.info("Downloading verified embedded protocol runtime {} from {}",
                    artifact.artifactName(), artifact.uri().getHost());
        }
        Path temporary = Files.createTempFile(runtimeDirectory, ".viaversion-", ".download");
        try {
            BoundedIo.download(httpClient, artifact.uri(), requestTimeout, temporary,
                    MAXIMUM_ARTIFACT_BYTES, "Protocol runtime");
            BoundedIo.applyOwnerOnlyPermissions(temporary);
            if (!isValidArtifact(temporary)) {
                throw new IOException("Downloaded protocol runtime failed checksum or structure validation");
            }
            BoundedIo.publishAtomically(temporary, target);
            if (!isValidArtifact(target)) {
                throw new IOException("Published protocol runtime failed post-move validation");
            }
            if (logger.isInfoEnabled()) {
                logger.info("Embedded protocol runtime {} verified and cached", artifact.artifactName());
            }
            return target;
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private boolean isValidArtifact(Path file) {
        return BoundedIo.isVerifiedJar(file, MAXIMUM_ARTIFACT_BYTES, artifact.sha256(), REQUIRED_ENTRIES);
    }

    private void validateTransport() {
        if (requireHttps && !"https".equalsIgnoreCase(artifact.uri().getScheme())) {
            throw new IllegalStateException("Embedded protocol runtime must be downloaded over HTTPS");
        }
    }

    private static void rejectSymbolicLink(Path target) {
        if (Files.isSymbolicLink(target)) {
            throw new IllegalStateException("Refusing symbolic-link protocol runtime cache: " + target);
        }
    }
}
