package net.rafalohaki.veloauth.premium;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * HTTP GET client with proxy-provided Gson field extraction for premium resolver APIs.
 */
final class HttpJsonClient {

    private static final int MAX_RESPONSE_BYTES = 64 * 1024;
    private static final String RESPONSE_TOO_LARGE = "Premium resolver response exceeds maximum size";

    private HttpJsonClient() {
    }

    @SuppressWarnings("java:S5144") // Safe: URL constructed from trusted internal endpoint enum and encoded username
    static HttpJsonResponse get(String endpoint, String username, int timeoutMs) throws IOException {
        // Encode username to prevent URL injection attacks
        String encodedUsername = URLEncoder.encode(username, StandardCharsets.UTF_8);
        URL url = URI.create(endpoint + encodedUsername).toURL();
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setRequestMethod("GET");
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(timeoutMs);
        connection.setReadTimeout(timeoutMs);
        connection.setUseCaches(false);

        try {
            int status = connection.getResponseCode();
            String body = null;
            if (status == HttpURLConnection.HTTP_OK) {
                body = readBody(connection, timeoutMs);
            }
            return new HttpJsonResponse(status, body);
        } finally {
            connection.disconnect();
        }
    }

    static String extractStringField(String body, String field) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        try {
            JsonElement document = JsonParser.parseString(body);
            if (!document.isJsonObject()) {
                return null;
            }
            JsonObject object = document.getAsJsonObject();
            JsonElement value = object.get(field);
            if (value == null || value.isJsonNull() || !value.isJsonPrimitive()) {
                return null;
            }
            return value.getAsString();
        } catch (JsonParseException | IllegalStateException | UnsupportedOperationException _) {
            return null;
        }
    }

    private static String readBody(HttpURLConnection connection, int timeoutMs) throws IOException {
        try (InputStream input = connection.getInputStream()) {
            return readBody(input, connection.getContentLengthLong(), timeoutMs);
        }
    }

    static String readBody(InputStream input, long contentLength) throws IOException {
        return readBody(input, contentLength, 0L);
    }

    /**
     * Reads the bounded body under a total deadline. {@code setReadTimeout} only bounds a
     * single read, so a trickling server could otherwise hold a lookup permit indefinitely.
     */
    static String readBody(InputStream input, long contentLength, long timeoutMs)
            throws IOException {
        requireDeclaredSize(contentLength);
        long deadline = timeoutMs > 0
                ? System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs * 2L)
                : 0L;
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = input.read(buffer)) != -1) {
            appendChunk(body, buffer, read, deadline);
        }
        return body.toString(StandardCharsets.UTF_8);
    }

    private static void requireDeclaredSize(long contentLength) throws IOException {
        if (contentLength > MAX_RESPONSE_BYTES) {
            throw new IOException(RESPONSE_TOO_LARGE);
        }
    }

    private static void appendChunk(ByteArrayOutputStream body, byte[] buffer, int read, long deadline)
            throws IOException {
        if (body.size() + read > MAX_RESPONSE_BYTES) {
            throw new IOException(RESPONSE_TOO_LARGE);
        }
        body.write(buffer, 0, read);
        if (deadline != 0L && System.nanoTime() - deadline >= 0L) {
            throw new IOException("Premium resolver response timed out");
        }
    }

    record HttpJsonResponse(int statusCode, String body) {
    }
}
