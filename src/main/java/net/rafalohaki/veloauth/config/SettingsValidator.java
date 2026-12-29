package net.rafalohaki.veloauth.config;

import net.rafalohaki.veloauth.database.DatabaseType;
import net.rafalohaki.veloauth.util.FloodgateDetector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Validates Settings configuration values.
 * All methods are static and throw IllegalArgumentException on invalid values.
 */
public final class SettingsValidator {

    private static final Logger logger = LoggerFactory.getLogger(SettingsValidator.class);

    private SettingsValidator() {}

    /**
     * Validates all settings and adjusts values where appropriate.
     *
     * @param settings the settings to validate
     * @throws IllegalArgumentException if any value is invalid
     */
    public static void validate(Settings settings) {
        validateDatabase(settings);
        validateCache(settings);
        validateSecurity(settings);
        validateAuthServer(settings);
        validateConnection(settings);
        validatePremium(settings);
        validateAlerts(settings);
        validateFloodgate(settings);
        validateAuditLog(settings);
        validateTwoFactor(settings);
        validateUpdates(settings);
        settings.normalizeLanguage();
        logger.debug("Configuration validation completed successfully");
    }

    static void validateAuditLog(Settings settings) {
        requireRange(settings.getAuditLogSettings().getRetentionDays(), 1, 3650,
                "Audit log retention-days must be in range 1-3650");
    }

    static void validateTwoFactor(Settings settings) {
        Settings.TwoFactorSettings twoFactor = settings.getTwoFactorSettings();
        validateTwoFactorTimeout(twoFactor.getPendingTimeoutSeconds());
        validateTwoFactorIssuer(twoFactor.getIssuer());
        if (twoFactor.isQrLinkEnabled()) {
            logger.warn("Config 'two-factor.qr-link-enabled=true' sends each newly generated TOTP enrollment secret to an external QR service. Keep it false for local-only enrollment.");
        }
    }

    static void validateUpdates(Settings settings) {
        requireAtLeast(settings.getUpdateSettings().getCheckIntervalHours(), 0,
                "updates.check-interval-hours must be >= 0 (0 = check only at startup)");
    }

    private static void validateTwoFactorTimeout(int timeout) {
        if (timeout < 30 || timeout > 1800) {
            throw new IllegalArgumentException(
                "two-factor.pending-timeout-seconds must be in range 30-1800 (got " + timeout + ")");
        }
    }

    private static void validateTwoFactorIssuer(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("two-factor.issuer must not be empty");
        }
        // RFC 6238 + Google Authenticator key-uri-format reserves ':' as the issuer/account separator.
        if (issuer.contains(":")) {
            throw new IllegalArgumentException(
                "two-factor.issuer must not contain ':' (reserved separator in otpauth URI)");
        }
    }

    static void validateDatabase(Settings settings) {
        if (DatabaseType.fromName(settings.getDatabaseStorageType()) == null) {
            throw new IllegalArgumentException("Unsupported database type: " + settings.getDatabaseStorageType());
        }
        requireRange(settings.getDatabasePort(), 1, 65535,
                "Database port must be in range 1-65535");
    }

    static void validateCache(Settings settings) {
        requireAtLeast(settings.getCacheTtlMinutes(), 0, "Cache TTL must not be negative");
        requireAtLeast(settings.getCacheMaxSize(), 1, "Cache max size must be > 0");
        requireAtLeast(settings.getCacheCleanupIntervalMinutes(), 1,
                "Cache cleanup interval must be > 0");
        requireAtLeast(settings.getSessionTimeoutMinutes(), 1,
                "Session timeout minutes must be > 0");
        requireAtLeast(settings.getPremiumTtlHours(), 1, "Premium TTL hours must be > 0");
        double refreshThreshold = settings.getPremiumRefreshThreshold();
        if (refreshThreshold < 0.0 || refreshThreshold > 1.0) {
            throw new IllegalArgumentException("Premium refresh threshold must be in range 0.0-1.0");
        }
    }

    static void validateSecurity(Settings settings) {
        validateBcryptCost(settings);
        validateBruteForceSettings(settings);
        validatePasswordLengthSettings(settings);
        adjustMaxPasswordLengthIfNeeded(settings);
        validateIpLimitRegistrations(settings);
        validateConflictModeTtl(settings);
    }

    /**
     * {@code conflict-mode-ttl-hours = 0} is explicitly allowed — it disables the TTL,
     * restoring the pre-1.3.3 permanent-conflict behaviour for operators who want it.
     */
    private static void validateConflictModeTtl(Settings settings) {
        if (settings.getConflictModeTtlHours() < 0) {
            throw new IllegalArgumentException("conflict-mode-ttl-hours must be >= 0 (0 = disabled)");
        }
        if (settings.getConflictModeTtlHours() == 0) {
            logger.warn("Config 'security.conflict-mode-ttl-hours=0' keeps UUID conflict exceptions permanently. Use a positive TTL unless this legacy compatibility mode is intentional.");
        }
    }

    static void validateConnection(Settings settings) {
        requireAtLeast(settings.getConnectionTimeoutSeconds(), 1, "Connection timeout must be > 0");
        validatePingTimeout(settings.getPingTimeoutMillis());
        validateAutoTransferDelay(settings.getAutoTransferDelayMillis());
        requireAtLeast(settings.getDatabaseConnectionPoolSize(), 1,
                "Connection pool size must be > 0");
    }

    private static void validatePingTimeout(int pingTimeoutMillis) {
        requireAtLeast(pingTimeoutMillis, 1, "connection.ping-timeout-ms must be > 0");
        if (pingTimeoutMillis > 30_000) {
            throw new IllegalArgumentException("connection.ping-timeout-ms must be <= 30000 (30s)");
        }
    }

    private static void validateAutoTransferDelay(int autoTransferDelayMillis) {
        requireAtLeast(autoTransferDelayMillis, 0,
                "connection.auto-transfer-delay-ms must be >= 0");
        if (autoTransferDelayMillis > 30_000) {
            throw new IllegalArgumentException("connection.auto-transfer-delay-ms must be <= 30000 (30s)");
        }
    }

    static void validateAuthServer(Settings settings) {
        // Parsing performs the allow-list validation and intentionally remains case-sensitive.
        Settings.AuthServerMode mode = Settings.AuthServerMode.parse(settings.getConfiguredAuthServerMode());

        validateExternalServerName(mode, settings.getAuthServerName());

        Settings.EmbeddedAuthServerSettings embedded = settings.getEmbeddedAuthServerSettings();
        validateEmbeddedPort(embedded.getPort());
        validateEmbeddedLimits(embedded);
    }

    private static void validateExternalServerName(
            Settings.AuthServerMode mode, String externalServerName) {
        if (mode == Settings.AuthServerMode.EXTERNAL && externalServerName.isBlank()) {
            throw new IllegalArgumentException("auth-server.server-name must not be empty");
        }
    }

    private static void validateEmbeddedPort(int port) {
        requireRange(port, 0, 65535, "auth-server.embedded.port must be in range 0-65535");
    }

    private static void validateEmbeddedLimits(Settings.EmbeddedAuthServerSettings embedded) {
        requireRange(embedded.getMaxConnections(), 1, 10_000,
                "auth-server.embedded.max-connections must be in range 1-10000");
        requireRange(embedded.getHandshakeTimeoutSeconds(), 1, 120,
                "auth-server.embedded.handshake-timeout-seconds must be in range 1-120");
        requireRange(embedded.getLoginTimeoutSeconds(), 1, 300,
                "auth-server.embedded.login-timeout-seconds must be in range 1-300");
    }

    static void validatePremium(Settings settings) {
        warnAllowCrackedOnPremiumNicks(settings);
        warnPremiumAuthServerBypass(settings);
        warnNewPlayerPremiumMode(settings);

        Settings.PremiumResolverSettings resolver = settings.getPremiumResolverSettings();
        if (resolver == null) {
            return;
        }

        // Limits and timeouts are used regardless of check-enabled (the resolver cache and
        // scheduler still start), so only the source selection is gated: a cracked-only
        // server may legitimately disable every upstream.
        validatePremiumResolverTimeout(resolver);
        validatePremiumResolverTtl(resolver);
        validatePremiumResolverLimits(resolver);
        if (settings.isPremiumCheckEnabled()) {
            validatePremiumResolverSources(resolver);
        }
    }

    /**
     * Alerts are optional, but enabling them hands values to services whose constructors
     * reject them (a non-positive check interval, a blank Discord webhook). Those failures
     * happen during initialisation and leave every connection denied, so validate them here
     * and fail the configuration load instead.
     */
    static void validateAlerts(Settings settings) {
        Settings.AlertSettings alerts = settings.getAlertSettings();
        if (!alerts.isEnabled()) {
            return;
        }
        validateAlertThresholds(alerts);
        if (alerts.isDiscordEnabled()) {
            String webhookUrl = alerts.getDiscordWebhookUrl();
            if (webhookUrl == null || webhookUrl.isBlank()) {
                throw new IllegalArgumentException(
                        "alerts.discord.webhook-url must not be blank when alerts.discord.enabled=true");
            }
        }
    }

    private static void validateAlertThresholds(Settings.AlertSettings alerts) {
        requireAtLeast(alerts.getCheckIntervalMinutes(), 1,
                "alerts.check-interval-minutes must be >= 1");
        requireAtLeast(alerts.getAlertCooldownMinutes(), 0,
                "alerts.alert-cooldown-minutes must be >= 0");
        requireAtLeast(alerts.getMinRequestsForAlert(), 1,
                "alerts.min-requests-for-alert must be >= 1");
        double threshold = alerts.getFailureRateThreshold();
        if (!(threshold > 0.0 && threshold <= 1.0)) {
            throw new IllegalArgumentException("alerts.failure-rate-threshold must be in range (0.0-1.0]");
        }
    }

    private static void warnAllowCrackedOnPremiumNicks(Settings settings) {
        if (!settings.isAllowCrackedOnPremiumNicks()) {
            return;
        }
        logger.warn("Config 'premium.allow-cracked-on-premium-nicks=true' — VeloAuth will NOT force Mojang auth for premium nicks without a DB record. Cracked clients can register premium nicknames first; nickname-theft protection is reduced.");
        logger.warn("Config 'premium.allow-cracked-on-premium-nicks=true' — New premium players connecting for the first time will get OFFLINE UUIDs permanently (Velocity PreLogin has no 'try online, fallback offline' mode). Existing premium owners in AUTH keep their established backend UUID identity.");
    }

    private static void warnNewPlayerPremiumMode(Settings settings) {
        Settings.DefaultPremiumMode mode = settings.getPremiumSettings().getDefaultMode();
        if (mode == Settings.DefaultPremiumMode.PREMIUM) {
            logger.warn("Config 'premium.default-mode=premium' — every newly registered account requires Mojang authentication from its next login. Cracked players will be able to register but NOT to join again.");
        } else if (mode == Settings.DefaultPremiumMode.CRACKED) {
            logger.warn("Config 'premium.default-mode=cracked' — new premium players must register like cracked players, and anyone can register a premium nickname first.");
        }
    }

    private static void warnPremiumAuthServerBypass(Settings settings) {
        if (settings.isPremiumBypassAuthServerEnabled()) {
            logger.warn("Config 'premium.bypass-auth-server=true' — Mojang-verified Java players will connect directly to backend servers. This reduces limbo isolation against bots using valid premium accounts.");
        }
    }

    /**
     * Upper bound on how long a lookup may wait for upstream budget before failing closed.
     * Velocity's own {@code connection-timeout} (5s by default) covers the whole PreLogin
     * phase, and the resolver still has to spend {@code request-timeout-ms} on the HTTP call
     * afterwards, so the wait may only claim a fraction of that budget.
     */
    private static final int MAX_RESOLVER_RATE_LIMIT_WAIT_MS = 2000;

    private static final int MIN_BCRYPT_COST = 10;
    private static final int MAX_BCRYPT_COST = 31;

    private static void validateBcryptCost(Settings settings) {
        requireRange(settings.getBcryptCost(), MIN_BCRYPT_COST, MAX_BCRYPT_COST,
                "BCrypt cost must be in range " + MIN_BCRYPT_COST + "-" + MAX_BCRYPT_COST);
    }

    private static void validateBruteForceSettings(Settings settings) {
        requireAtLeast(settings.getBruteForceMaxAttempts(), 1,
                "Brute force max attempts must be > 0");
        requireAtLeast(settings.getBruteForceTimeoutMinutes(), 1,
                "Brute force timeout must be > 0");
    }

    private static void validatePasswordLengthSettings(Settings settings) {
        requireAtLeast(settings.getMinPasswordLength(), 1, "Min password length must be > 0");
        if (settings.getMaxPasswordLength() <= settings.getMinPasswordLength()) {
            throw new IllegalArgumentException("Max password length must be > min password length");
        }
    }

    private static void adjustMaxPasswordLengthIfNeeded(Settings settings) {
        if (settings.getMaxPasswordLength() > 72) {
            logger.warn("BCrypt max password length is 72 bytes — adjusting maxPasswordLength from {} to 72",
                    settings.getMaxPasswordLength());
            settings.adjustMaxPasswordLength();
        }
    }

    private static void validateIpLimitRegistrations(Settings settings) {
        requireAtLeast(settings.getIpLimitRegistrations(), 1,
                "IP limit registrations must be > 0");
    }

    private static void validatePremiumResolverSources(Settings.PremiumResolverSettings resolver) {
        if (!resolver.isMojangEnabled() && !resolver.isAshconEnabled() && !resolver.isWpmeEnabled()) {
            throw new IllegalArgumentException("Premium resolver: at least one source (mojang/ashcon/wpme) must be enabled");
        }
    }

    private static void validatePremiumResolverTimeout(Settings.PremiumResolverSettings resolver) {
        requireAtLeast(resolver.getRequestTimeoutMs(), 1,
                "Premium resolver: request-timeout-ms must be > 0");
    }

    private static void validatePremiumResolverTtl(Settings.PremiumResolverSettings resolver) {
        if (resolver.getHitTtlMinutes() < 0 || resolver.getMissTtlMinutes() < 0) {
            throw new IllegalArgumentException("Premium resolver: TTL in minutes must not be negative");
        }
        requireAtLeast(resolver.getMemoryCacheMaxSize(), 1,
                "Premium resolver: memory-cache-max-size must be > 0");
    }

    private static void validatePremiumResolverLimits(Settings.PremiumResolverSettings resolver) {
        requireAtLeast(resolver.getMaxLookupsPerIpPerMinute(), 1,
                "Premium resolver: max-lookups-per-ip-per-minute must be > 0");
        requireAtLeast(resolver.getMaxConcurrentLookups(), 1,
                "Premium resolver: max-concurrent-lookups must be > 0");
        validateResolverRateLimits(resolver.getRateLimit());
    }

    private static void validateResolverRateLimits(Settings.ResolverRateLimitSettings rateLimit) {
        requireNonNegativeRequestBudget(
                "mojang-requests-per-minute", rateLimit.getMojangRequestsPerMinute());
        requireNonNegativeRequestBudget(
                "ashcon-requests-per-minute", rateLimit.getAshconRequestsPerMinute());
        requireNonNegativeRequestBudget(
                "wpme-requests-per-minute", rateLimit.getWpmeRequestsPerMinute());

        int maxWaitMillis = rateLimit.getMaxWaitMillis();
        if (maxWaitMillis < 0 || maxWaitMillis > MAX_RESOLVER_RATE_LIMIT_WAIT_MS) {
            throw new IllegalArgumentException(
                    "Premium resolver: rate-limit-max-wait-ms must be between 0 and "
                            + MAX_RESOLVER_RATE_LIMIT_WAIT_MS
                            + " — a longer wait holds a global lookup slot and risks Velocity's"
                            + " connection-timeout closing the connection mid-login");
        }
    }

    private static void requireNonNegativeRequestBudget(String key, int requestsPerMinute) {
        requireAtLeast(requestsPerMinute, 0,
                "Premium resolver: " + key + " must be >= 0 (0 disables the ceiling)");
    }

    static void validateFloodgate(Settings settings) {
        if (!settings.isFloodgateIntegrationEnabled()) {
            return;
        }

        String prefix = requireFloodgatePrefix(settings);
        validateFloodgatePrefix(prefix);
        warnAboutFloodgateConfiguration(prefix);
    }

    private static String requireFloodgatePrefix(Settings settings) {
        String prefix = settings.getFloodgateUsernamePrefix();
        if (prefix == null) {
            throw new IllegalArgumentException("Floodgate username prefix must not be null");
        }
        return prefix;
    }

    private static void validateFloodgatePrefix(String prefix) {
        if (prefix.length() > 16) {
            throw new IllegalArgumentException("Floodgate username prefix must be at most 16 characters");
        }
        if (prefix.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("Floodgate username prefix must not contain whitespace");
        }
    }

    private static void warnAboutFloodgateConfiguration(String prefix) {
        if (prefix.isEmpty()) {
            logger.warn("Floodgate integration is enabled with an empty username prefix; ensure Java and Bedrock usernames cannot collide");
        }
        if (isCollisionPronePrefix(prefix)) {
            logger.warn("Floodgate username prefix '{}' is alphanumeric; this increases the risk of username collisions", prefix);
        }

        var detectedPrefix = FloodgateDetector.getPlayerPrefix();
        if (detectedPrefix.isEmpty()) {
            logger.warn("Floodgate integration is enabled in config but Floodgate plugin is not loaded; Bedrock player detection will not work");
        } else if (!detectedPrefix.get().equals(prefix)) {
            logger.warn("Configured Floodgate prefix '{}' differs from the running Floodgate prefix '{}'; the live Floodgate value will be used",
                    prefix, detectedPrefix.get());
        }
    }

    private static boolean isCollisionPronePrefix(String prefix) {
        return !prefix.isEmpty() && prefix.chars().allMatch(SettingsValidator::isUsernameSafeCharacter);
    }

    private static boolean isUsernameSafeCharacter(int value) {
        return Character.isLetterOrDigit(value) || value == '_';
    }

    private static void requireRange(int value, int minimum, int maximum, String message) {
        if (value < minimum || value > maximum) {
            throw new IllegalArgumentException(message);
        }
    }

    private static void requireAtLeast(int value, int minimum, String message) {
        if (value < minimum) {
            throw new IllegalArgumentException(message);
        }
    }
}
