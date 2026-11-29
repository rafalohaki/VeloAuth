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
        settings.normalizeLanguage();
        logger.debug("Configuration validation completed successfully");
    }

    static void validateAuditLog(Settings settings) {
        int retention = settings.getAuditLogSettings().getRetentionDays();
        if (retention < 1 || retention > 3650) {
            throw new IllegalArgumentException("Audit log retention-days must be in range 1-3650");
        }
    }

    static void validateTwoFactor(Settings settings) {
        Settings.TwoFactorSettings twoFactor = settings.getTwoFactorSettings();
        int timeout = twoFactor.getPendingTimeoutSeconds();
        if (timeout < 30 || timeout > 1800) {
            throw new IllegalArgumentException(
                "two-factor.pending-timeout-seconds must be in range 30-1800 (got " + timeout + ")");
        }
        String issuer = twoFactor.getIssuer();
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("two-factor.issuer must not be empty");
        }
        // RFC 6238 + Google Authenticator key-uri-format reserves ':' as the issuer/account separator.
        if (issuer.contains(":")) {
            throw new IllegalArgumentException(
                "two-factor.issuer must not contain ':' (reserved separator in otpauth URI)");
        }
        if (twoFactor.isQrLinkEnabled()) {
            logger.warn("Config 'two-factor.qr-link-enabled=true' sends each newly generated TOTP enrollment secret to an external QR service. Keep it false for local-only enrollment.");
        }
    }

    static void validateDatabase(Settings settings) {
        if (DatabaseType.fromName(settings.getDatabaseStorageType()) == null) {
            throw new IllegalArgumentException("Unsupported database type: " + settings.getDatabaseStorageType());
        }

        int port = settings.getDatabasePort();
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Database port must be in range 1-65535");
        }
    }

    static void validateCache(Settings settings) {
        if (settings.getCacheTtlMinutes() < 0) {
            throw new IllegalArgumentException("Cache TTL must not be negative");
        }
        if (settings.getCacheMaxSize() <= 0) {
            throw new IllegalArgumentException("Cache max size must be > 0");
        }
        if (settings.getCacheCleanupIntervalMinutes() <= 0) {
            throw new IllegalArgumentException("Cache cleanup interval must be > 0");
        }
        if (settings.getSessionTimeoutMinutes() <= 0) {
            throw new IllegalArgumentException("Session timeout minutes must be > 0");
        }
        if (settings.getPremiumTtlHours() <= 0) {
            throw new IllegalArgumentException("Premium TTL hours must be > 0");
        }
        if (settings.getPremiumRefreshThreshold() < 0.0 || settings.getPremiumRefreshThreshold() > 1.0) {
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
        if (settings.getConnectionTimeoutSeconds() <= 0) {
            throw new IllegalArgumentException("Connection timeout must be > 0");
        }

        if (settings.getPingTimeoutMillis() <= 0) {
            throw new IllegalArgumentException("connection.ping-timeout-ms must be > 0");
        }
        if (settings.getPingTimeoutMillis() > 30_000) {
            throw new IllegalArgumentException("connection.ping-timeout-ms must be <= 30000 (30s)");
        }

        if (settings.getAutoTransferDelayMillis() < 0) {
            throw new IllegalArgumentException("connection.auto-transfer-delay-ms must be >= 0");
        }
        if (settings.getAutoTransferDelayMillis() > 30_000) {
            throw new IllegalArgumentException("connection.auto-transfer-delay-ms must be <= 30000 (30s)");
        }

        if (settings.getDatabaseConnectionPoolSize() <= 0) {
            throw new IllegalArgumentException("Connection pool size must be > 0");
        }

        logBackendRoutingMode(settings);
    }

    private static void logBackendRoutingMode(Settings settings) {
        if (!settings.isGlobalFallbackEnabled()) {
            logger.info("Config 'connection.global-fallback=false': backends are only selected from the Velocity try list or the player's forced-host target; players wait on the auth server when none is reachable");
        }
        if (settings.isStrictForcedHostsEnabled()) {
            logger.info("Config 'connection.strict-forced-hosts=true': players who joined through a Velocity forced host are only sent to that host's servers");
        }
    }

    static void validateAuthServer(Settings settings) {
        // Parsing performs the allow-list validation and intentionally remains case-sensitive.
        Settings.AuthServerMode mode = Settings.AuthServerMode.parse(settings.getConfiguredAuthServerMode());

        String externalServerName = settings.getAuthServerName();
        if (mode == Settings.AuthServerMode.EXTERNAL && externalServerName.isBlank()) {
            throw new IllegalArgumentException("auth-server.server-name must not be empty");
        }

        Settings.EmbeddedAuthServerSettings embedded = settings.getEmbeddedAuthServerSettings();

        int port = embedded.getPort();
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("auth-server.embedded.port must be in range 0-65535");
        }
        if (embedded.getMaxConnections() < 1 || embedded.getMaxConnections() > 10_000) {
            throw new IllegalArgumentException(
                    "auth-server.embedded.max-connections must be in range 1-10000");
        }
        if (embedded.getHandshakeTimeoutSeconds() < 1
                || embedded.getHandshakeTimeoutSeconds() > 120) {
            throw new IllegalArgumentException(
                    "auth-server.embedded.handshake-timeout-seconds must be in range 1-120");
        }
        if (embedded.getLoginTimeoutSeconds() < 1 || embedded.getLoginTimeoutSeconds() > 300) {
            throw new IllegalArgumentException(
                    "auth-server.embedded.login-timeout-seconds must be in range 1-300");
        }
    }

    static void validatePremium(Settings settings) {
        warnAllowCrackedOnPremiumNicks(settings);
        warnPremiumAuthServerBypass(settings);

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
        if (alerts.getCheckIntervalMinutes() < 1) {
            throw new IllegalArgumentException("alerts.check-interval-minutes must be >= 1");
        }
        if (alerts.getAlertCooldownMinutes() < 0) {
            throw new IllegalArgumentException("alerts.alert-cooldown-minutes must be >= 0");
        }
        if (alerts.getMinRequestsForAlert() < 1) {
            throw new IllegalArgumentException("alerts.min-requests-for-alert must be >= 1");
        }
        double threshold = alerts.getFailureRateThreshold();
        if (!(threshold > 0.0 && threshold <= 1.0)) {
            throw new IllegalArgumentException("alerts.failure-rate-threshold must be in range (0.0-1.0]");
        }
        if (alerts.isDiscordEnabled()) {
            String webhookUrl = alerts.getDiscordWebhookUrl();
            if (webhookUrl == null || webhookUrl.isBlank()) {
                throw new IllegalArgumentException(
                        "alerts.discord.webhook-url must not be blank when alerts.discord.enabled=true");
            }
        }
    }

    private static void warnAllowCrackedOnPremiumNicks(Settings settings) {
        if (!settings.isAllowCrackedOnPremiumNicks()) {
            return;
        }
        logger.warn("Config 'premium.allow-cracked-on-premium-nicks=true' — VeloAuth will NOT force Mojang auth for premium nicks without a DB record. Cracked clients can register premium nicknames first; nickname-theft protection is reduced.");
        logger.warn("Config 'premium.allow-cracked-on-premium-nicks=true' — New premium players connecting for the first time will get OFFLINE UUIDs permanently (Velocity PreLogin has no 'try online, fallback offline' mode). Existing premium owners in AUTH keep their established backend UUID identity.");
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
        if (settings.getBcryptCost() < MIN_BCRYPT_COST || settings.getBcryptCost() > MAX_BCRYPT_COST) {
            throw new IllegalArgumentException("BCrypt cost must be in range " + MIN_BCRYPT_COST + "-" + MAX_BCRYPT_COST);
        }
    }

    private static void validateBruteForceSettings(Settings settings) {
        if (settings.getBruteForceMaxAttempts() <= 0) {
            throw new IllegalArgumentException("Brute force max attempts must be > 0");
        }
        if (settings.getBruteForceTimeoutMinutes() <= 0) {
            throw new IllegalArgumentException("Brute force timeout must be > 0");
        }
    }

    private static void validatePasswordLengthSettings(Settings settings) {
        if (settings.getMinPasswordLength() <= 0) {
            throw new IllegalArgumentException("Min password length must be > 0");
        }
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
        if (settings.getIpLimitRegistrations() <= 0) {
            throw new IllegalArgumentException("IP limit registrations must be > 0");
        }
    }

    private static void validatePremiumResolverSources(Settings.PremiumResolverSettings resolver) {
        if (!resolver.isMojangEnabled() && !resolver.isAshconEnabled() && !resolver.isWpmeEnabled()) {
            throw new IllegalArgumentException("Premium resolver: at least one source (mojang/ashcon/wpme) must be enabled");
        }
    }

    private static void validatePremiumResolverTimeout(Settings.PremiumResolverSettings resolver) {
        if (resolver.getRequestTimeoutMs() <= 0) {
            throw new IllegalArgumentException("Premium resolver: request-timeout-ms must be > 0");
        }
    }

    private static void validatePremiumResolverTtl(Settings.PremiumResolverSettings resolver) {
        if (resolver.getHitTtlMinutes() < 0 || resolver.getMissTtlMinutes() < 0) {
            throw new IllegalArgumentException("Premium resolver: TTL in minutes must not be negative");
        }
        if (resolver.getMemoryCacheMaxSize() <= 0) {
            throw new IllegalArgumentException("Premium resolver: memory-cache-max-size must be > 0");
        }
    }

    private static void validatePremiumResolverLimits(Settings.PremiumResolverSettings resolver) {
        if (resolver.getMaxLookupsPerIpPerMinute() <= 0) {
            throw new IllegalArgumentException(
                    "Premium resolver: max-lookups-per-ip-per-minute must be > 0");
        }
        if (resolver.getMaxConcurrentLookups() <= 0) {
            throw new IllegalArgumentException(
                    "Premium resolver: max-concurrent-lookups must be > 0");
        }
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
        if (requestsPerMinute < 0) {
            throw new IllegalArgumentException(
                    "Premium resolver: " + key + " must be >= 0 (0 disables the ceiling)");
        }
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
}
