package net.rafalohaki.veloauth.util;

import net.rafalohaki.veloauth.BuildConstants;
import org.slf4j.Logger;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.jar.JarFile;

/**
 * Bounded downloads, verified copies and atomic file publication, shared by every component that
 * fetches or stores a pinned file (embedded protocol runtime, legacy H2 drivers).
 */
public final class BoundedIo {

    private static final int BUFFER_BYTES = 16 * 1024;
    private static final int HTTP_OK = 200;

    private BoundedIo() {
        // Utility class.
    }

    /**
     * Downloads one file with a size limit and a deadline that also covers the response body.
     *
     * @param label names the file in error messages, for example {@code "Protocol runtime"}
     * @throws IOException on any failure, including an interrupted download
     */
    public static void download(
            HttpClient client, URI uri, Duration timeout, Path target, long maximumBytes, String label)
            throws IOException {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .timeout(timeout)
                .header("Accept", "application/java-archive, application/octet-stream")
                .header("User-Agent", "VeloAuth/" + BuildConstants.VERSION)
                .GET()
                .build();
        String exceededMessage = label + " exceeds the maximum allowed size (" + maximumBytes + " bytes)";
        HttpResponse<InputStream> response = send(client, request, label);
        try (InputStream body = response.body()) {
            if (response.statusCode() != HTTP_OK) {
                throw new IOException(label + " repository returned HTTP " + response.statusCode());
            }
            if (response.headers().firstValueAsLong("Content-Length").orElse(-1L) > maximumBytes) {
                throw new IOException(exceededMessage);
            }
            copyBoundedWithTimeout(body, target, maximumBytes, exceededMessage,
                    timeout, label + " download timed out");
        }
    }

    private static HttpResponse<InputStream> send(HttpClient client, HttpRequest request, String label)
            throws IOException {
        try {
            return client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(label + " download was interrupted", e);
        }
    }

    /** Returns the lowercase hexadecimal SHA-256 of a file. */
    public static String sha256(Path path) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 is unavailable", impossible);
        }
        try (InputStream input = new DigestInputStream(Files.newInputStream(path), digest)) {
            input.transferTo(OutputStream.nullOutputStream());
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    /**
     * Checks that a cached JAR is a regular file within the size limit, matches the pinned SHA-256
     * and contains every required entry. An unreadable file counts as invalid.
     */
    public static boolean isVerifiedJar(
            Path path, long maximumBytes, String expectedSha256, Set<String> requiredEntries) {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try {
            long size = Files.size(path);
            if (size <= 0L || size > maximumBytes || !expectedSha256.equalsIgnoreCase(sha256(path))) {
                return false;
            }
            try (JarFile jar = new JarFile(path.toFile(), true)) {
                return requiredEntries.stream().allMatch(entry -> jar.getJarEntry(entry) != null);
            }
        } catch (IOException _) {
            return false;
        }
    }

    public static byte[] readBounded(InputStream input, int maximumBytes, String exceededMessage) throws IOException {
        validateMaximum(maximumBytes);
        ByteArrayOutputStream output = new ByteArrayOutputStream(
                Math.min(maximumBytes, BUFFER_BYTES));
        copyBounded(input, output, maximumBytes, exceededMessage);
        return output.toByteArray();
    }

    static void copyBounded(
            InputStream input, Path target, long maximumBytes, String exceededMessage) throws IOException {
        validateMaximum(maximumBytes);
        try (OutputStream output = Files.newOutputStream(
                Objects.requireNonNull(target, "target"),
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            copyBounded(input, output, maximumBytes, exceededMessage);
        }
    }

    /**
     * Copies with a total deadline. {@code HttpRequest.timeout} only covers response headers,
     * so a repository that stalls mid-body must not be able to block proxy startup.
     */
    private static void copyBoundedWithTimeout(
            InputStream input, Path target, long maximumBytes, String exceededMessage,
            Duration timeout, String timeoutMessage) throws IOException {
        CompletableFuture<Void> copy = new CompletableFuture<>();
        Thread worker = Thread.ofVirtual()
                .name("VeloAuth-bounded-copy")
                .uncaughtExceptionHandler((_, failure) -> copy.completeExceptionally(failure))
                .start(() -> {
                    try {
                        copyBounded(input, target, maximumBytes, exceededMessage);
                        copy.complete(null);
                    } catch (Exception failure) {
                        copy.completeExceptionally(failure);
                    }
                });
        try {
            copy.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException failure) {
            abortCopy(input, worker);
            throw new IOException(timeoutMessage, failure);
        } catch (InterruptedException failure) {
            abortCopy(input, worker);
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while copying bounded input", failure);
        } catch (ExecutionException failure) {
            rethrowCopyFailure(failure.getCause());
        }
    }

    private static void abortCopy(InputStream input, Thread worker) {
        try {
            input.close();
        } catch (IOException _) {
            // Closing is the best-effort way to release a read blocked on the response body.
        }
        worker.interrupt();
        try {
            // Let the worker release the target before the caller deletes it, so an aborted
            // copy cannot recreate the temporary file after cleanup.
            worker.join(TimeUnit.SECONDS.toMillis(1));
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
    }

    private static void rethrowCopyFailure(Throwable failure) throws IOException {
        if (failure instanceof IOException ioFailure) {
            throw ioFailure;
        }
        if (failure instanceof RuntimeException runtimeFailure) {
            throw runtimeFailure;
        }
        if (failure instanceof Error error) {
            throw error;
        }
        throw new IOException(failure);
    }

    public static void closeSafely(AutoCloseable resource, Logger logger, String description) {
        if (resource == null) {
            return;
        }
        try {
            resource.close();
        } catch (Exception | LinkageError exception) {
            Objects.requireNonNull(logger, "logger")
                    .warn("Failed to close {}", description, exception);
        }
    }

    /** Replaces the target in one step, or with a plain move where the filesystem cannot do that. */
    public static void publishAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target,
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException _) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public static void applyOwnerOnlyPermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE));
        } catch (IOException | UnsupportedOperationException _) {
            // Windows and non-POSIX filesystems do not expose POSIX permissions.
        }
    }

    private static void copyBounded(
            InputStream input, OutputStream output, long maximumBytes, String exceededMessage)
            throws IOException {
        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(output, "output");
        Objects.requireNonNull(exceededMessage, "exceededMessage");
        byte[] buffer = new byte[BUFFER_BYTES];
        long total = 0;
        int read;
        while ((read = input.read(buffer)) != -1) {
            if (read == 0) {
                continue;
            }
            if (read > maximumBytes - total) {
                throw new IOException(exceededMessage);
            }
            output.write(buffer, 0, read);
            total += read;
        }
    }

    private static void validateMaximum(long maximumBytes) {
        if (maximumBytes < 0) {
            throw new IllegalArgumentException("maximumBytes must not be negative");
        }
    }
}
