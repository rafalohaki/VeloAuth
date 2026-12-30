package net.rafalohaki.veloauth.auth.totp;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

/** RFC 6238 TOTP (HMAC-SHA1, 30s step, 6 digits, 160-bit secret) with bounded clock-skew tolerance. */
public final class TotpService {

    /** RFC 6238: 6 decimal digits per code. */
    private static final int CODE_DIGITS = 6;
    /** RFC 6238 §5.2: 30-second window is the universal default. */
    private static final long TIME_STEP_SECONDS = 30L;
    /** RFC 6238 §3.B: 160-bit shared secret (HMAC-SHA1 block size). */
    private static final int SECRET_BYTES = 20;
    /** 10⁶ — modulus for the 6-digit truncation. */
    private static final int CODE_MODULUS = 1_000_000;
    /** Maximum ±tolerance in windows, to keep the verify loop bounded. */
    private static final int MAX_TOLERANCE = 5;
    // A six-character decimal code cannot parse to this value.
    private static final int INVALID_CODE = Integer.MIN_VALUE;
    private static final byte[] EMPTY_KEY = new byte[0];

    private final int windowTolerance;
    private final SecureRandom random;

    /** Builds a service with the default ±1 window (= ±30s) drift tolerance. */
    public TotpService() {
        this(1);
    }

    public TotpService(int windowTolerance) {
        if (windowTolerance < 0 || windowTolerance > MAX_TOLERANCE) {
            throw new IllegalArgumentException(
                "windowTolerance must be in [0, " + MAX_TOLERANCE + "], got " + windowTolerance);
        }
        this.windowTolerance = windowTolerance;
        this.random = new SecureRandom();
    }

    /** Generates a fresh 160-bit shared secret, Base32-encoded. */
    public String generateSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        random.nextBytes(bytes);
        return Base32.encode(bytes);
    }

    /** Verifies a 6-digit code in the ±tolerance window; malformed input is rejected silently. */
    public boolean verify(String secretBase32, String code) {
        return matchedWindow(secretBase32, code) != NO_WINDOW_MATCH;
    }

    /** Sentinel returned by {@link #matchedWindow} when no window in the tolerance band matched. */
    public static final long NO_WINDOW_MATCH = Long.MIN_VALUE;

    /**
     * Computes every window in the tolerance band (no early return) so hit and miss cost the
     * same; the replay caller persists the returned window.
     */
    public long matchedWindow(String secretBase32, String code) {
        if (hasMalformedInput(secretBase32, code)) {
            return NO_WINDOW_MATCH;
        }
        int input = parseCode(code);
        byte[] key = input == INVALID_CODE ? EMPTY_KEY : decodeSecret(secretBase32);
        if (key.length == 0) {
            return NO_WINDOW_MATCH;
        }
        long window = currentWindow();
        long matched = NO_WINDOW_MATCH;
        for (int offset = -windowTolerance; offset <= windowTolerance; offset++) {
            long candidate = window + offset;
            if (input == generateCode(key, candidate) && matched == NO_WINDOW_MATCH) {
                matched = candidate;
            }
        }
        return matched;
    }

    private static boolean hasMalformedInput(String secretBase32, String code) {
        return secretBase32 == null || secretBase32.isBlank() || code == null
                || code.length() != CODE_DIGITS;
    }

    private static int parseCode(String code) {
        int value = 0;
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c < '0' || c > '9') {
                return INVALID_CODE;
            }
            value = value * 10 + (c - '0');
        }
        return value;
    }

    private static byte[] decodeSecret(String secretBase32) {
        try {
            return Base32.decode(secretBase32);
        } catch (IllegalArgumentException _) {
            return EMPTY_KEY;
        }
    }

    /** Builds the {@code otpauth://} URI used for QR-code enrollment. */
    public String otpAuthUri(String issuer, String account, String secretBase32) {
        if (issuer == null || account == null || secretBase32 == null) {
            throw new IllegalArgumentException("issuer/account/secret must not be null");
        }
        String encodedIssuer = urlEncode(issuer);
        String encodedAccount = urlEncode(account);
        return "otpauth://totp/" + encodedIssuer + ":" + encodedAccount
                + "?secret=" + secretBase32
                + "&issuer=" + encodedIssuer
                + "&algorithm=SHA1&digits=" + CODE_DIGITS
                + "&period=" + TIME_STEP_SECONDS;
    }

    /** Public for tests that need to inject a fixed timestamp. */
    long currentWindow() {
        return System.currentTimeMillis() / 1000L / TIME_STEP_SECONDS;
    }

    /**
     * Single-window code generator — RFC 6238 algorithm step.
     * Package-private so {@code TotpServiceTest} can pin the RFC test vectors.
     */
    @SuppressWarnings("java:S4790") // Authenticator apps support only HMAC-SHA1, see the comment below
    static int generateCode(byte[] key, long window) {
        byte[] msg = ByteBuffer.allocate(Long.BYTES).putLong(window).array();
        try {
            // HMAC-SHA1 is the RFC 6238/4226 baseline and what authenticator apps implement;
            // it is used here as a keyed MAC over a 30s counter, not as a collision-resistant
            // hash, so SHA-1's collision weakness does not apply to this construction.
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(msg);
            int offset = hash[hash.length - 1] & 0x0f;
            int binary = ((hash[offset] & 0x7f) << 24)
                    | ((hash[offset + 1] & 0xff) << 16)
                    | ((hash[offset + 2] & 0xff) << 8)
                    | (hash[offset + 3] & 0xff);
            return binary % CODE_MODULUS;
        } catch (GeneralSecurityException e) {
            // HmacSHA1 is mandatory in every JDK since 1.4 — if it's missing the JVM is broken.
            throw new IllegalStateException("HmacSHA1 algorithm not available in JDK", e);
        }
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
