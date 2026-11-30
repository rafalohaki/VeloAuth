package net.rafalohaki.veloauth.update;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import net.rafalohaki.veloauth.BuildConstants;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Read-only client for VeloAuth's public Modrinth release list.
 *
 * <p>The client only reads the fixed public JSON endpoint. It never downloads release
 * artifacts, follows redirects, or sends operator/player data. Installed builds that are not
 * plain numeric {@code x.y.z} releases are rejected before any network access.
 *
 * <p>Blocking I/O: callers must invoke {@link #check(String)} off the Velocity event thread.
 */
public final class ModrinthVersionClient {

    /** Public Modrinth project page shown to operators when an update is available. */
    public static final String PROJECT_URL = "https://modrinth.com/plugin/veloauth";

    static final URI RELEASES_ENDPOINT = URI.create(
            "https://api.modrinth.com/v2/project/veloauth/version"
                    + "?loaders=%5B%22velocity%22%5D&include_changelog=false");
    static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    static final Duration FETCH_TIMEOUT = Duration.ofSeconds(10);

    private static final String REPOSITORY_URL = "https://github.com/rafalohaki/VeloAuth";
    private static final String USER_AGENT =
            "VeloAuth/" + BuildConstants.VERSION + " (" + REPOSITORY_URL + ")";
    private static final String VERSION_TYPE_RELEASE = "release";
    private static final String STATUS_LISTED = "listed";
    private static final String LOADER_VELOCITY = "velocity";
    private static final String RESPONSE_TOO_LARGE =
            "Modrinth response exceeds maximum size of " + MAX_RESPONSE_BYTES + " bytes";
    private static final String RESPONSE_TIMED_OUT = "Modrinth version check timed out";
    private static final Pattern STABLE_VERSION = Pattern.compile("(\\d+)\\.(\\d+)\\.(\\d+)");
    private static final int READ_BUFFER_BYTES = 8 * 1024;
    private static final int INITIAL_RESPONSE_BYTES = 8 * 1024;
    private static final int MAX_INITIAL_RESPONSE_BYTES = 16 * 1024;
    private static final long DEADLINE_WATCHDOG_JOIN_MILLIS = 1_000L;

    private static final HttpClient DEFAULT_HTTP_CLIENT = newHttpClient(FETCH_TIMEOUT);

    private final URI endpoint;
    private final HttpClient httpClient;
    private final Duration fetchTimeout;

    /** Creates a client pinned to the public VeloAuth Modrinth endpoint. */
    public ModrinthVersionClient() {
        this(RELEASES_ENDPOINT, FETCH_TIMEOUT, DEFAULT_HTTP_CLIENT);
    }

    /** Test seam: lets deterministic tests point the same fetch logic at a loopback server. */
    ModrinthVersionClient(URI endpoint, Duration fetchTimeout) {
        this(endpoint, fetchTimeout, newHttpClient(fetchTimeout));
    }

    private ModrinthVersionClient(URI endpoint, Duration fetchTimeout, HttpClient httpClient) {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(fetchTimeout, "fetchTimeout");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        if (!endpoint.isAbsolute() || endpoint.getHost() == null) {
            throw new IllegalArgumentException("endpoint must be an absolute URI with a host");
        }
        if (!fetchTimeout.isPositive()) {
            throw new IllegalArgumentException("fetchTimeout must be positive");
        }
        this.endpoint = endpoint;
        this.fetchTimeout = fetchTimeout;
    }

    /**
     * Looks up the newest stable Velocity release and compares it with the installed version.
     *
     * @param installedVersion plain numeric {@code x.y.z} version of the running plugin
     * @return the newest stable release, or empty when the installed build is not a plain
     *         numeric release or the endpoint returns no usable stable metadata
     * @throws IOException          on transport failure, a response that exceeds
     *                              {@link #MAX_RESPONSE_BYTES}, or the fetch deadline
     * @throws InterruptedException when interrupted while waiting for the response
     */
    public Optional<Release> check(String installedVersion) throws IOException, InterruptedException {
        SemanticVersion installed = parseStableVersion(installedVersion);
        if (installed == null) {
            return Optional.empty();
        }

        long deadlineNanos = System.nanoTime() + fetchTimeout.toNanos();
        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .timeout(fetchTimeout)
                .header("User-Agent", USER_AGENT)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<InputStream> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (IllegalArgumentException malformedContentLength) {
            if (!(malformedContentLength.getCause() instanceof NumberFormatException)) {
                throw malformedContentLength;
            }
            // The JDK HTTP/1.1 client parses Content-Length before handing over the
            // body, so a malformed declaration fails the exchange here. Treat the
            // response as unusable metadata instead of leaking an unchecked failure.
            return Optional.empty();
        }
        try (InputStream body = response.body()) {
            if (response.statusCode() != HttpURLConnection.HTTP_OK) {
                return Optional.empty();
            }
            long declaredLength;
            try {
                declaredLength = response.headers()
                        .firstValueAsLong("Content-Length")
                        .orElse(-1L);
            } catch (NumberFormatException _) {
                // An unparsable declaration must not relax the streamed size bound.
                declaredLength = -1L;
            }
            byte[] payload = readBounded(body, declaredLength, deadlineNanos);
            return selectLatest(payload, installed);
        }
    }

    private static byte[] readBounded(InputStream body, long declaredLength, long deadlineNanos)
            throws IOException {
        if (declaredLength > MAX_RESPONSE_BYTES) {
            throw new IOException(RESPONSE_TOO_LARGE);
        }
        Thread deadlineWatchdog = startDeadlineWatchdog(body, deadlineNanos);
        try {
            return readAll(body, declaredLength, deadlineNanos);
        } finally {
            stopDeadlineWatchdog(deadlineWatchdog);
        }
    }

    private static void stopDeadlineWatchdog(Thread deadlineWatchdog) {
        deadlineWatchdog.interrupt();
        try {
            deadlineWatchdog.join(DEADLINE_WATCHDOG_JOIN_MILLIS);
        } catch (InterruptedException _) {
            // Preserve the caller's interrupt and the read result; the watchdog is
            // already interrupted and only performs best-effort cleanup from here.
            Thread.currentThread().interrupt();
        }
    }

    private static byte[] readAll(InputStream body, long declaredLength, long deadlineNanos)
            throws IOException {
        int initialCapacity = declaredLength > 0
                ? (int) Math.min(declaredLength, MAX_INITIAL_RESPONSE_BYTES)
                : INITIAL_RESPONSE_BYTES;
        ByteArrayOutputStream payload = new ByteArrayOutputStream(initialCapacity);
        byte[] buffer = new byte[READ_BUFFER_BYTES];
        while (true) {
            requireTimeRemaining(deadlineNanos);
            int read;
            try {
                read = body.read(buffer);
            } catch (IOException failure) {
                if (isExpired(deadlineNanos)) {
                    HttpTimeoutException timeout = new HttpTimeoutException(RESPONSE_TIMED_OUT);
                    timeout.initCause(failure);
                    throw timeout;
                }
                throw failure;
            }
            if (read < 0) {
                return payload.toByteArray();
            }
            if (payload.size() + read > MAX_RESPONSE_BYTES) {
                throw new IOException(RESPONSE_TOO_LARGE);
            }
            payload.write(buffer, 0, read);
        }
    }

    /**
     * The request timeout only covers response headers. Closing the body stream from a
     * watchdog is what bounds a server that trickles bytes after the headers.
     */
    private static Thread startDeadlineWatchdog(InputStream body, long deadlineNanos) {
        long remainingNanos = Math.max(0L, deadlineNanos - System.nanoTime());
        return Thread.ofVirtual()
                .name("veloauth-modrinth-deadline")
                .start(() -> closeAfterDeadline(body, remainingNanos));
    }

    private static void closeAfterDeadline(InputStream body, long remainingNanos) {
        try {
            Thread.sleep(Duration.ofNanos(remainingNanos));
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
            return;
        }
        try {
            body.close();
        } catch (IOException | RuntimeException _) {
            // Best-effort cleanup: the response completed normally, the caller
            // already closed it, or the transport refused to close it.
        }
    }

    private static void requireTimeRemaining(long deadlineNanos) throws HttpTimeoutException {
        if (isExpired(deadlineNanos)) {
            throw new HttpTimeoutException(RESPONSE_TIMED_OUT);
        }
    }

    private static boolean isExpired(long deadlineNanos) {
        return System.nanoTime() - deadlineNanos >= 0;
    }

    private static Optional<Release> selectLatest(byte[] payload, SemanticVersion installed) {
        try {
            JsonElement root = JsonParser.parseString(
                    new String(payload, StandardCharsets.UTF_8));
            if (!root.isJsonArray()) {
                return Optional.empty();
            }
            return latestRelease(root.getAsJsonArray(), installed);
        } catch (JsonParseException | IllegalStateException | UnsupportedOperationException _) {
            return Optional.empty();
        }
    }

    /**
     * Picks the newest stable Velocity release. Only a strictly newer version replaces the
     * current pick, so the first of numerically equal releases wins and its version string is
     * reported exactly as published.
     */
    private static Optional<Release> latestRelease(JsonArray entries, SemanticVersion installed) {
        String latestVersion = null;
        SemanticVersion latest = null;
        for (JsonElement entry : entries) {
            String versionNumber = stableReleaseVersion(entry);
            SemanticVersion candidate = parseStableVersion(versionNumber);
            if (candidate == null) {
                continue;
            }
            if (latest == null || candidate.compareTo(latest) > 0) {
                latest = candidate;
                latestVersion = versionNumber;
            }
        }
        if (latest == null) {
            return Optional.empty();
        }
        return Optional.of(new Release(latestVersion, latest.compareTo(installed) > 0));
    }

    /** Published version string of a listed stable Velocity release, or null when unusable. */
    private static String stableReleaseVersion(JsonElement entry) {
        if (!entry.isJsonObject()) {
            return null;
        }
        JsonObject release = entry.getAsJsonObject();
        if (!isStableVelocityRelease(release)) {
            return null;
        }
        return stringField(release, "version_number");
    }

    private static boolean isStableVelocityRelease(JsonObject release) {
        return VERSION_TYPE_RELEASE.equals(stringField(release, "version_type"))
                && isListed(release)
                && hasVelocityLoader(release.get("loaders"));
    }

    /**
     * A release without a status counts as listed; any explicit status other than
     * {@code listed}, including JSON null, excludes it.
     */
    private static boolean isListed(JsonObject release) {
        JsonElement status = release.get("status");
        return status == null || STATUS_LISTED.equals(stringValue(status));
    }

    private static boolean hasVelocityLoader(JsonElement loaders) {
        if (loaders == null || !loaders.isJsonArray()) {
            return false;
        }
        for (JsonElement loader : loaders.getAsJsonArray()) {
            if (LOADER_VELOCITY.equalsIgnoreCase(stringValue(loader))) {
                return true;
            }
        }
        return false;
    }

    private static String stringField(JsonObject object, String name) {
        return stringValue(object.get(name));
    }

    /** Strict string accessor: any other JSON type, including JSON null, yields null. */
    private static String stringValue(JsonElement value) {
        if (value == null
                || !value.isJsonPrimitive()
                || !value.getAsJsonPrimitive().isString()) {
            return null;
        }
        return value.getAsString();
    }

    private static SemanticVersion parseStableVersion(String version) {
        if (version == null) {
            return null;
        }
        Matcher matcher = STABLE_VERSION.matcher(version);
        if (!matcher.matches()) {
            return null;
        }
        try {
            return new SemanticVersion(
                    Integer.parseInt(matcher.group(1)),
                    Integer.parseInt(matcher.group(2)),
                    Integer.parseInt(matcher.group(3)));
        } catch (NumberFormatException _) {
            return null;
        }
    }

    private static HttpClient newHttpClient(Duration timeout) {
        return HttpClient.newBuilder()
                .connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /** Result of comparing the newest published stable release with the installed build. */
    public record Release(String latestVersion, boolean updateAvailable) {

        /** Validates the published version carried by the result. */
        public Release {
            Objects.requireNonNull(latestVersion, "latestVersion");
        }
    }

    private record SemanticVersion(int major, int minor, int patch)
            implements Comparable<SemanticVersion> {

        @Override
        public int compareTo(SemanticVersion other) {
            int comparison = Integer.compare(major, other.major);
            if (comparison != 0) {
                return comparison;
            }
            comparison = Integer.compare(minor, other.minor);
            return comparison == 0 ? Integer.compare(patch, other.patch) : comparison;
        }
    }
}
