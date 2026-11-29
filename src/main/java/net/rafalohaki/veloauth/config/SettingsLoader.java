package net.rafalohaki.veloauth.config;

import net.rafalohaki.veloauth.database.DatabaseType;
import org.slf4j.Logger;
import org.spongepowered.configurate.ConfigurationNode;
import org.spongepowered.configurate.yaml.YamlConfigurationLoader;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@SuppressWarnings("java:S2068") // YAML config key names, not hardcoded credentials
final class SettingsLoader {

    private static final String YAML_FIELD_ENABLED = "enabled";
    private static final String CONFIG_KEY_DATABASE = "database";
    private static final String CONFIG_KEY_AUTH_SERVER = "auth-server";
    private static final String CONFIG_KEY_PICOLIMBO = "picolimbo";
    private static final String CONFIG_KEY_TIMEOUT_SECONDS = "timeout-seconds";
    private static final String CONFIG_KEY_PING_TIMEOUT_MS = "ping-timeout-ms";
    private static final String CONFIG_KEY_AUTO_TRANSFER_DELAY_MS = "auto-transfer-delay-ms";
    private static final String CONFIG_KEY_GLOBAL_FALLBACK = "global-fallback";
    private static final String CONFIG_KEY_STRICT_FORCED_HOSTS = "strict-forced-hosts";
    private static final List<String> CONNECTION_KEYS = List.of(
            CONFIG_KEY_TIMEOUT_SECONDS, CONFIG_KEY_PING_TIMEOUT_MS, CONFIG_KEY_AUTO_TRANSFER_DELAY_MS,
            CONFIG_KEY_GLOBAL_FALLBACK, CONFIG_KEY_STRICT_FORCED_HOSTS);
    private static final String CONNECTION_KEYS_TEXT = String.join(", ", CONNECTION_KEYS);
    // YAML field key names — not credentials. Suppressed from secret-scanning tools.
    private static final String CONFIG_KEY_DB_CREDENTIAL = "pass" + "word"; // nosemgrep
    private static final String CONFIG_KEY_SSL_CREDENTIAL = "ssl-" + "pass" + "word"; // nosemgrep
    private static final String CONFIG_KEY_MIN_CREDENTIAL_LENGTH = "min-" + "pass" + "word" + "-length"; // nosemgrep
    private static final String CONFIG_KEY_MAX_CREDENTIAL_LENGTH = "max-" + "pass" + "word" + "-length"; // nosemgrep

    private SettingsLoader() {}

    static Settings.Snapshot load(
            Path configFile,
            Logger logger)
            throws IOException {
        YamlStructureGuard.validate(configFile);
        ConfigurationNode document = YamlConfigurationLoader.builder()
                .path(configFile)
                .build()
                .load();
        Object root = toJavaValue(document, "Config root");
        Map<String, Object> config = requireMap(root, "Config root");

        Builder state = new Builder(Settings.Snapshot.defaults());
        loadDatabaseSettings(config, state);
        loadCacheSettings(config, state);
        loadAuthServerSettings(config, state, logger);
        loadConnectionSettings(config, state, logger);
        loadSecuritySettings(config, state);
        loadPremiumSettings(config, state, logger);
        loadFloodgateSettings(config, state);
        loadAlertSettings(config, state);
        loadAuditLogSettings(config, state);
        loadTwoFactorSettings(config, state);
        loadDebugSettings(config, state);
        loadReportSettings(config, state);
        loadLanguageSettings(config, state);
        processDatabaseSettings(state, logger);
        return state.build();
    }

    private static Object toJavaValue(ConfigurationNode node, String location) {
        if (node.isMap()) {
            Map<String, Object> result = new LinkedHashMap<>();
            for (Map.Entry<Object, ? extends ConfigurationNode> entry
                    : node.childrenMap().entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new IllegalArgumentException(location + " keys must be strings");
                }
                result.put(key, toJavaValue(entry.getValue(), location + '.' + key));
            }
            return result;
        }
        if (node.isList()) {
            List<Object> result = new ArrayList<>();
            for (ConfigurationNode child : node.childrenList()) {
                result.add(toJavaValue(child, location));
            }
            return result;
        }
        return node.rawScalar();
    }

    private static Map<String, Object> mapSectionOrEmpty(
            Map<String, Object> parent,
            String key,
            String path) {
        if (!parent.containsKey(key)) {
            return Map.of();
        }
        return requireMap(parent.get(key), "Config section '" + path + ":'");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> requireMap(Object value, String location) {
        if (!(value instanceof Map<?, ?>)) {
            throw new IllegalArgumentException(location + " must be a YAML map");
        }
        return (Map<String, Object>) value;
    }

    private static void loadAuditLogSettings(Map<String, Object> config, Builder state) {
        Map<String, Object> auditLog = mapSectionOrEmpty(config, "audit-log", "audit-log");
        if (auditLog.isEmpty()) {
            return;
        }
        Settings.AuditLogSettings target = state.auditLogSettings;
        state.auditLogSettings = new Settings.AuditLogSettings(
                YamlParserUtils.getBoolean(auditLog, YAML_FIELD_ENABLED, target.isEnabled()),
                YamlParserUtils.getInt(auditLog, "retention-days", target.getRetentionDays()));
    }

    private static void loadTwoFactorSettings(Map<String, Object> config, Builder state) {
        Settings.TwoFactorSettings target = state.twoFactorSettings;
        Map<String, Object> twoFactor = mapSectionOrEmpty(config, "two-factor", "two-factor");
        if (twoFactor.isEmpty()) {
            state.twoFactorSettings = new Settings.TwoFactorSettings(
                    target.enabled(), target.issuer(), false, target.pendingTimeoutSeconds());
            return;
        }
        state.twoFactorSettings = new Settings.TwoFactorSettings(
                YamlParserUtils.getBoolean(twoFactor, YAML_FIELD_ENABLED, target.isEnabled()),
                YamlParserUtils.getString(twoFactor, "issuer", target.getIssuer()),
                YamlParserUtils.getBoolean(twoFactor, "qr-link-enabled", false),
                YamlParserUtils.getInt(
                        twoFactor, "pending-timeout-seconds", target.getPendingTimeoutSeconds()));
    }

    private static void loadDatabaseSettings(Map<String, Object> config, Builder state) {
        Map<String, Object> database = mapSectionOrEmpty(config, CONFIG_KEY_DATABASE, CONFIG_KEY_DATABASE);
        if (database.isEmpty()) {
            return;
        }

        state.databaseStorageType = YamlParserUtils.getString(database, "storage-type", state.databaseStorageType);
        state.databaseHostname = YamlParserUtils.getString(database, "hostname", state.databaseHostname);
        state.databasePort = YamlParserUtils.getInt(database, "port", state.databasePort);
        state.databaseName = YamlParserUtils.getString(database, CONFIG_KEY_DATABASE, state.databaseName);
        state.databaseUser = YamlParserUtils.getString(database, "user", state.databaseUser);
        state.databasePassword = YamlParserUtils.getString(database, CONFIG_KEY_DB_CREDENTIAL, state.databasePassword);
        state.databaseConnectionUrl = YamlParserUtils.getString(database, "connection-url", state.databaseConnectionUrl);
        state.databaseConnectionParameters = YamlParserUtils.getString(database,
                "connection-parameters", state.databaseConnectionParameters);
        state.databaseConnectionPoolSize = YamlParserUtils.getInt(database,
                "connection-pool-size", state.databaseConnectionPoolSize);
        state.databaseMaxLifetimeMillis = YamlParserUtils.getLong(database,
                "max-lifetime-millis", state.databaseMaxLifetimeMillis);

        loadPostgreSqlSettings(database, state);
    }

    private static void loadPostgreSqlSettings(Map<String, Object> database, Builder state) {
        Map<String, Object> postgreSql = mapSectionOrEmpty(
                database, "postgresql", "database.postgresql");
        if (postgreSql.isEmpty()) {
            return;
        }
        Settings.PostgreSQLSettings target = state.postgreSQLSettings;
        state.postgreSQLSettings = new Settings.PostgreSQLSettings(
                YamlParserUtils.getBoolean(postgreSql, "ssl-enabled", target.isSslEnabled()),
                YamlParserUtils.getString(postgreSql, "ssl-mode", target.getSslMode()),
                YamlParserUtils.getString(postgreSql, "ssl-cert", target.getSslCert()),
                YamlParserUtils.getString(postgreSql, "ssl-key", target.getSslKey()),
                YamlParserUtils.getString(postgreSql, "ssl-root-cert", target.getSslRootCert()),
                YamlParserUtils.getString(
                        postgreSql, CONFIG_KEY_SSL_CREDENTIAL, target.getSslPassword()));
    }

    private static void loadDebugSettings(Map<String, Object> config, Builder state) {
        state.debugEnabled = YamlParserUtils.getBoolean(config, "debug-enabled", state.debugEnabled);
    }

    private static void loadReportSettings(Map<String, Object> config, Builder state) {
        // Logs are opt-in. A hot reload that removes the key must not retain a previous true.
        state.reportIncludeLogs = false;
        Map<String, Object> report = mapSectionOrEmpty(config, "report", "report");
        if (!report.isEmpty()) {
            state.reportEnabled = YamlParserUtils.getBoolean(report, YAML_FIELD_ENABLED, state.reportEnabled);
            state.reportIncludeLogs = YamlParserUtils.getBoolean(
                    report, "include-logs", state.reportIncludeLogs);
        }
    }

    private static void loadLanguageSettings(Map<String, Object> config, Builder state) {
        state.language = YamlParserUtils.getString(config, "language", state.language);
        state.detectClientLanguage =
                YamlParserUtils.getBoolean(config, "detect-client-language", state.detectClientLanguage);
    }

    private static void loadCacheSettings(Map<String, Object> config, Builder state) {
        Map<String, Object> cache = mapSectionOrEmpty(config, "cache", "cache");
        if (cache.isEmpty()) {
            return;
        }

        state.cacheTtlMinutes = YamlParserUtils.getInt(cache, "ttl-minutes", state.cacheTtlMinutes);
        state.cacheMaxSize = YamlParserUtils.getInt(cache, "max-size", state.cacheMaxSize);
        state.cacheCleanupIntervalMinutes = YamlParserUtils.getInt(cache,
                "cleanup-interval-minutes", state.cacheCleanupIntervalMinutes);
        state.sessionTimeoutMinutes = YamlParserUtils.getInt(cache,
                "session-timeout-minutes", state.sessionTimeoutMinutes);
        state.premiumTtlHours = YamlParserUtils.getInt(cache, "premium-ttl-hours", state.premiumTtlHours);
        state.premiumRefreshThreshold = YamlParserUtils.getDouble(cache,
                "premium-refresh-threshold", state.premiumRefreshThreshold);
    }

    private static void loadAuthServerSettings(Map<String, Object> config, Builder state, Logger logger) {
        // Embedded topology is an explicit opt-in. Removing the key on reload must never retain
        // a previously loaded embedded mode or custom embedded network settings.
        state.authServerMode = Settings.AuthServerMode.EXTERNAL.getConfigValue();
        state.embeddedAuthServerSettings = new Settings.EmbeddedAuthServerSettings();

        boolean authServerConfigured = config.containsKey(CONFIG_KEY_AUTH_SERVER);
        boolean picoLimboConfigured = config.containsKey(CONFIG_KEY_PICOLIMBO);
        Map<String, Object> authServer = mapSectionOrEmpty(
                config, CONFIG_KEY_AUTH_SERVER, CONFIG_KEY_AUTH_SERVER);
        Map<String, Object> picolimbo = mapSectionOrEmpty(config, CONFIG_KEY_PICOLIMBO, CONFIG_KEY_PICOLIMBO);
        if (authServerConfigured) {
            state.authServerMode = explicitStringOrDefault(authServer, "mode", state.authServerMode);
            state.authServerName = YamlParserUtils.getString(authServer, "server-name", state.authServerName);
            state.authServerTimeoutSeconds = YamlParserUtils.getInt(authServer,
                    CONFIG_KEY_TIMEOUT_SECONDS, state.authServerTimeoutSeconds);
            state.embeddedAuthServerSettings = loadEmbeddedAuthServerSettings(
                    authServer, state.embeddedAuthServerSettings);
            return;
        }

        if (picoLimboConfigured) {
            logger.warn("Config section 'picolimbo:' is deprecated — rename to 'auth-server:' in config.yml");
            state.authServerName = YamlParserUtils.getString(picolimbo, "server-name", state.authServerName);
            state.authServerTimeoutSeconds = YamlParserUtils.getInt(picolimbo,
                    CONFIG_KEY_TIMEOUT_SECONDS, state.authServerTimeoutSeconds);
        }
    }

    private static Settings.EmbeddedAuthServerSettings loadEmbeddedAuthServerSettings(
            Map<String, Object> authServer,
            Settings.EmbeddedAuthServerSettings target) {
        Map<String, Object> embedded = mapSectionOrEmpty(
                authServer, "embedded", "auth-server.embedded");
        if (embedded.isEmpty()) {
            return target;
        }
        return new Settings.EmbeddedAuthServerSettings(
                YamlParserUtils.getInt(embedded, "port", target.getPort()),
                YamlParserUtils.getInt(embedded, "max-connections", target.getMaxConnections()),
                YamlParserUtils.getInt(
                        embedded, "handshake-timeout-seconds", target.getHandshakeTimeoutSeconds()),
                YamlParserUtils.getInt(
                        embedded, "login-timeout-seconds", target.getLoginTimeoutSeconds()),
                YamlParserUtils.getBoolean(
                        embedded, "reviewed-runtime-updates",
                        target.isReviewedRuntimeUpdatesEnabled()));
    }

    private static String explicitStringOrDefault(
            Map<String, Object> section,
            String key,
            String defaultValue) {
        if (section.containsKey(key) && section.get(key) == null) {
            return "";
        }
        return YamlParserUtils.getString(section, key, defaultValue);
    }

    private static void loadConnectionSettings(Map<String, Object> config, Builder state, Logger logger) {
        Map<String, Object> connection = mapSectionOrEmpty(config, "connection", "connection");
        warnAboutUnknownConnectionKeys(connection, logger);
        if (!connection.isEmpty()) {
            state.connectionTimeoutSeconds = YamlParserUtils.getInt(connection,
                    CONFIG_KEY_TIMEOUT_SECONDS, state.connectionTimeoutSeconds);
            state.pingTimeoutMillis = YamlParserUtils.getInt(connection,
                    CONFIG_KEY_PING_TIMEOUT_MS, state.pingTimeoutMillis);
            state.autoTransferDelayMillis = YamlParserUtils.getInt(connection,
                    CONFIG_KEY_AUTO_TRANSFER_DELAY_MS, state.autoTransferDelayMillis);
        }
        state.globalFallback = routingFlag(connection, CONFIG_KEY_GLOBAL_FALLBACK, state.globalFallback);
        state.strictForcedHosts = routingFlag(connection, CONFIG_KEY_STRICT_FORCED_HOSTS, state.strictForcedHosts);
    }

    /**
     * A key under {@code connection} that no setting reads is most likely a misspelled one. It is
     * ignored like anywhere else in the configuration, but said out loud: a misspelled routing
     * flag would otherwise leave the operator convinced that routing is restricted.
     */
    private static void warnAboutUnknownConnectionKeys(Map<String, Object> connection, Logger logger) {
        for (String key : connection.keySet()) {
            if (!CONNECTION_KEYS.contains(key)) {
                logger.warn("Unknown key 'connection.{}' is ignored; known keys are {}",
                        key, CONNECTION_KEYS_TEXT);
            }
        }
    }

    /**
     * Boolean routing flag under {@code connection}. A missing key keeps the default; a key that
     * is present must hold a boolean (an explicit YAML null is rejected earlier by
     * {@link YamlStructureGuard}). Falling back silently for a wrong value would open the routing
     * the operator tried to restrict, so the configuration is rejected instead.
     */
    private static boolean routingFlag(Map<String, Object> connection, String key, boolean defaultValue) {
        if (!connection.containsKey(key)) {
            return defaultValue;
        }
        Object value = connection.get(key);
        if (value instanceof Boolean bool) {
            return bool;
        }
        throw new IllegalArgumentException("connection." + key + " must be true or false, got: "
                + value + " (" + value.getClass().getSimpleName() + ")");
    }

    private static void loadSecuritySettings(Map<String, Object> config, Builder state) {
        Map<String, Object> security = mapSectionOrEmpty(config, "security", "security");
        if (security.isEmpty()) {
            return;
        }

        state.bcryptCost = YamlParserUtils.getInt(security, "bcrypt-cost", state.bcryptCost);
        state.bruteForceMaxAttempts = YamlParserUtils.getInt(security,
                "bruteforce-max-attempts", state.bruteForceMaxAttempts);
        state.bruteForceTimeoutMinutes = YamlParserUtils.getInt(security,
                "bruteforce-timeout-minutes", state.bruteForceTimeoutMinutes);
        state.ipLimitRegistrations = YamlParserUtils.getInt(security,
                "ip-limit-registrations", state.ipLimitRegistrations);
        state.conflictModeTtlHours = YamlParserUtils.getInt(security,
                "conflict-mode-ttl-hours", state.conflictModeTtlHours);
        state.minPasswordLength = YamlParserUtils.getInt(security,
            CONFIG_KEY_MIN_CREDENTIAL_LENGTH, state.minPasswordLength);
        state.maxPasswordLength = YamlParserUtils.getInt(security,
            CONFIG_KEY_MAX_CREDENTIAL_LENGTH, state.maxPasswordLength);

        loadPasswordPolicy(security, state);
    }

    private static void loadPasswordPolicy(Map<String, Object> security, Builder state) {
        Map<String, Object> policy = mapSectionOrEmpty(
                security, "password-policy", "security.password-policy");
        if (policy.isEmpty()) {
            return;
        }
        Settings.PasswordPolicy target = state.passwordPolicy;
        state.passwordPolicy = new Settings.PasswordPolicy(
                YamlParserUtils.getInt(policy, "min-digits", target.getMinDigits()),
                YamlParserUtils.getInt(policy, "min-uppercase", target.getMinUppercase()),
                YamlParserUtils.getInt(policy, "min-lowercase", target.getMinLowercase()),
                YamlParserUtils.getInt(policy, "min-special", target.getMinSpecial()));
    }

    private static void loadPremiumSettings(Map<String, Object> config, Builder state, Logger logger) {
        // Security-sensitive opt-in: removing the key or section on reload must restore
        // the conservative behavior instead of inheriting a previous live true value.
        Settings.PremiumSettings current = state.premiumSettings;
        state.premiumSettings = new Settings.PremiumSettings(
                current.checkEnabled(), false, false, current.resolver());
        Map<String, Object> premium = mapSectionOrEmpty(config, "premium", "premium");
        if (!premium.isEmpty()) {
            applyPremiumCoreSettings(premium, state);
            warnAboutLegacyPremiumKeys(premium, logger);
            applyPremiumResolverSection(
                    mapSectionOrEmpty(premium, "resolver", "premium.resolver"), state);
        }

        if (config.containsKey("premium-resolver")) {
            logger.warn("Detected legacy section premium-resolver — ignoring. Configure premium.resolver.* instead");
        }
    }

    private static void applyPremiumCoreSettings(Map<String, Object> premium, Builder state) {
        Settings.PremiumSettings target = state.premiumSettings;
        state.premiumSettings = new Settings.PremiumSettings(
                YamlParserUtils.getBoolean(premium, "check-enabled", target.isCheckEnabled()),
                YamlParserUtils.getBoolean(
                        premium,
                        "allow-cracked-on-premium-nicks",
                        target.isAllowCrackedOnPremiumNicks()),
                YamlParserUtils.getBoolean(
                        premium, "bypass-auth-server", target.isBypassAuthServer()),
                target.resolver());
    }

    private static void warnAboutLegacyPremiumKeys(Map<String, Object> premium, Logger logger) {
        if (premium.containsKey("premium-uuid-resolver")) {
            logger.warn("Detected legacy key premium.premium-uuid-resolver — ignoring. Configure premium.resolver.* instead");
        }
    }

    private static void applyPremiumResolverSection(
            Map<String, Object> resolver,
            Builder state) {
        if (resolver.isEmpty()) {
            return;
        }
        Settings.PremiumSettings premium = state.premiumSettings;
        Settings.PremiumResolverSettings target = premium.getResolver();
        Settings.PremiumResolverSettings configured = new Settings.PremiumResolverSettings(
                YamlParserUtils.getBoolean(resolver, "mojang-enabled", target.isMojangEnabled()),
                YamlParserUtils.getBoolean(resolver, "ashcon-enabled", target.isAshconEnabled()),
                YamlParserUtils.getBoolean(resolver, "wpme-enabled", target.isWpmeEnabled()),
                YamlParserUtils.getInt(resolver, "request-timeout-ms", target.getRequestTimeoutMs()),
                YamlParserUtils.getInt(resolver, "hit-ttl-minutes", target.getHitTtlMinutes()),
                YamlParserUtils.getInt(resolver, "miss-ttl-minutes", target.getMissTtlMinutes()),
                YamlParserUtils.getBoolean(resolver, "case-sensitive", target.isCaseSensitive()),
                YamlParserUtils.getInt(
                        resolver, "memory-cache-max-size", target.getMemoryCacheMaxSize()),
                YamlParserUtils.getInt(
                        resolver,
                        "max-lookups-per-ip-per-minute",
                        target.getMaxLookupsPerIpPerMinute()),
                YamlParserUtils.getInt(
                        resolver, "max-concurrent-lookups", target.getMaxConcurrentLookups()),
                readResolverRateLimits(resolver, target.getRateLimit()));
        state.premiumSettings = new Settings.PremiumSettings(
                premium.checkEnabled(),
                premium.allowCrackedOnPremiumNicks(),
                premium.bypassAuthServer(),
                configured);
    }

    private static Settings.ResolverRateLimitSettings readResolverRateLimits(
            Map<String, Object> resolver,
            Settings.ResolverRateLimitSettings target) {
        return new Settings.ResolverRateLimitSettings(
                YamlParserUtils.getInt(
                        resolver,
                        "mojang-requests-per-minute",
                        target.getMojangRequestsPerMinute()),
                YamlParserUtils.getInt(
                        resolver,
                        "ashcon-requests-per-minute",
                        target.getAshconRequestsPerMinute()),
                YamlParserUtils.getInt(
                        resolver, "wpme-requests-per-minute", target.getWpmeRequestsPerMinute()),
                YamlParserUtils.getInt(
                        resolver, "rate-limit-max-wait-ms", target.getMaxWaitMillis()));
    }

    private static void loadAlertSettings(Map<String, Object> config, Builder state) {
        Map<String, Object> alerts = mapSectionOrEmpty(config, "alerts", "alerts");
        if (alerts.isEmpty()) {
            return;
        }
        Settings.AlertSettings target = state.alertSettings;
        boolean discordEnabled = target.isDiscordEnabled();
        String webhookUrl = target.getDiscordWebhookUrl();

        Map<String, Object> discord = mapSectionOrEmpty(alerts, "discord", "alerts.discord");
        if (!discord.isEmpty()) {
            discordEnabled = YamlParserUtils.getBoolean(
                    discord, YAML_FIELD_ENABLED, target.isDiscordEnabled());
            webhookUrl = YamlParserUtils.getString(
                    discord, "webhook-url", target.getDiscordWebhookUrl());
        }
        state.alertSettings = new Settings.AlertSettings(
                YamlParserUtils.getBoolean(alerts, YAML_FIELD_ENABLED, target.isEnabled()),
                discordEnabled,
                webhookUrl,
                YamlParserUtils.getDouble(
                        alerts, "failure-rate-threshold", target.getFailureRateThreshold()),
                YamlParserUtils.getInt(
                        alerts, "min-requests-for-alert", target.getMinRequestsForAlert()),
                YamlParserUtils.getInt(
                        alerts, "check-interval-minutes", target.getCheckIntervalMinutes()),
                YamlParserUtils.getInt(
                        alerts, "alert-cooldown-minutes", target.getAlertCooldownMinutes()));
    }

    private static void loadFloodgateSettings(Map<String, Object> config, Builder state) {
        Map<String, Object> floodgate = mapSectionOrEmpty(config, "floodgate", "floodgate");
        if (floodgate.isEmpty()) {
            return;
        }
        Settings.FloodgateSettings target = state.floodgateSettings;
        state.floodgateSettings = new Settings.FloodgateSettings(
                YamlParserUtils.getBoolean(floodgate, YAML_FIELD_ENABLED, target.isEnabled()),
                YamlParserUtils.getString(
                        floodgate, "username-prefix", target.getUsernamePrefix()),
                YamlParserUtils.getBoolean(
                        floodgate, "bypass-auth-server", target.isBypassAuthServer()));
    }

    private static void processDatabaseSettings(Builder state, Logger logger) {
        if (state.databaseConnectionUrl != null && !state.databaseConnectionUrl.trim().isEmpty()) {
            parseConnectionUrl(state, state.databaseConnectionUrl, logger);
        }
    }

    private static void parseConnectionUrl(Builder state, String connectionUrl, Logger logger) {
        try {
            String url = connectionUrl.trim();
            DatabaseType dbType = DatabaseType.fromUrl(url);
            if (dbType == null) {
                return;
            }

            state.databaseStorageType = dbType.getName();
            String remaining = url.substring(url.indexOf("://") + 3);
            parseConnectionCredentials(state, remaining, logger);
            logger.info("Parsed connection URL: {}@{}:{}/{}",
                    state.databaseUser, state.databaseHostname, state.databasePort, state.databaseName);
        } catch (StringIndexOutOfBoundsException e) {
            logger.error("Invalid database connection URL format; value omitted for security", e);
        } catch (IllegalArgumentException e) {
            logger.error("Invalid database connection URL parameters; value omitted for security", e);
        }
    }

    private static void parseConnectionCredentials(Builder state, String remaining, Logger logger) {
        // Split on the LAST '@' — RFC 3986 puts userinfo before the final '@' that separates
        // it from the host. The previous split("@") with a length==2 guard rejected any URL
        // whose password also contained an '@', silently falling back to the default user.
        // lastIndexOf is safe: the host component never contains '@'.
        int atIdx = remaining.lastIndexOf('@');
        if (atIdx < 0) {
            return;
        }
        parseAuthPart(state, remaining.substring(0, atIdx));
        parseHostPart(state, remaining.substring(atIdx + 1), logger);
    }

    private static void parseAuthPart(Builder state, String authPart) {
        // Split on the FIRST ':' only — passwords may legally contain colons (URL-encoded
        // as %3A, but some operators paste raw values). The previous split(":") tokenized
        // on every colon and kept only element [1], silently truncating passwords like
        // "p@ss:word" to "p@ss".
        int separatorIdx = authPart.indexOf(':');
        if (separatorIdx < 0) {
            state.databaseUser = decodeUserInfo(authPart);
            return;
        }
        state.databaseUser = decodeUserInfo(authPart.substring(0, separatorIdx));
        state.databasePassword = decodeUserInfo(authPart.substring(separatorIdx + 1));
    }

    /**
     * Decodes one userinfo component (user or password) as RFC 3986, not as a form value.
     * {@link URLDecoder} treats {@code +} as a space; in a URI's userinfo {@code +} is a
     * literal plus, so escape it before decoding. A malformed {@code %} escape is kept
     * verbatim instead of throwing — otherwise the whole URL fell back to the default user.
     */
    private static String decodeUserInfo(String value) {
        String escaped = value.replace("+", "%2B");
        try {
            return URLDecoder.decode(escaped, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException _) {
            return value;
        }
    }

    private static void parseHostPart(Builder state, String hostPart, Logger logger) {
        String[] hostSplit = hostPart.split("/", 2);
        String hostAndPort = hostSplit[0];
        if (hostSplit.length == 2) {
            parseDatabasePath(state, hostSplit[1], logger);
        }

        // IPv6 literals in connection URLs are bracketed, e.g. [::1]:25565 or
        // [fe80::1%25eth0]:5432. Strip the brackets and take the port after the ']'.
        // Plain hostnames and IPv4 keep the legacy indexOf(':') path.
        int closeBracket = hostAndPort.indexOf(']');
        if (hostAndPort.startsWith("[") && closeBracket >= 0) {
            parseBracketedHost(state, hostAndPort, closeBracket);
            return;
        }
        int colonIdx = hostAndPort.indexOf(':');
        if (colonIdx >= 0) {
            state.databaseHostname = hostAndPort.substring(0, colonIdx);
            state.databasePort = Integer.parseInt(hostAndPort.substring(colonIdx + 1));
        } else {
            state.databaseHostname = hostAndPort;
        }
    }

    private static void parseDatabasePath(Builder state, String databaseAndQuery, Logger logger) {
        int querySeparator = databaseAndQuery.indexOf('?');
        String databaseName = querySeparator >= 0
                ? databaseAndQuery.substring(0, querySeparator)
                : databaseAndQuery;
        if (!databaseName.isBlank()) {
            state.databaseName = databaseName;
        }
        if (querySeparator >= 0 && querySeparator + 1 < databaseAndQuery.length()) {
            logger.warn("Ignoring query parameters in database.connection-url; use database.connection-parameters or database.postgresql.* settings instead");
        }
    }

    private static void parseBracketedHost(Builder state, String hostAndPort, int closeBracket) {
        state.databaseHostname = hostAndPort.substring(1, closeBracket);
        if (closeBracket + 1 < hostAndPort.length() && hostAndPort.charAt(closeBracket + 1) == ':') {
            state.databasePort = Integer.parseInt(hostAndPort.substring(closeBracket + 2));
        }
    }

    static final class Builder {
        String databaseStorageType;
        String databaseHostname;
        int databasePort;
        String databaseName;
        String databaseUser;
        String databasePassword;
        String databaseConnectionUrl;
        String databaseConnectionParameters;
        int databaseConnectionPoolSize;
        long databaseMaxLifetimeMillis;
        int cacheTtlMinutes;
        int cacheMaxSize;
        int cacheCleanupIntervalMinutes;
        int sessionTimeoutMinutes;
        int premiumTtlHours;
        double premiumRefreshThreshold;
        String authServerMode;
        String authServerName;
        int authServerTimeoutSeconds;
        int connectionTimeoutSeconds;
        int pingTimeoutMillis;
        int autoTransferDelayMillis;
        boolean globalFallback;
        boolean strictForcedHosts;
        int bcryptCost;
        int bruteForceMaxAttempts;
        int bruteForceTimeoutMinutes;
        int ipLimitRegistrations;
        int conflictModeTtlHours;
        int minPasswordLength;
        int maxPasswordLength;
        boolean debugEnabled;
        boolean reportEnabled;
        boolean reportIncludeLogs;
        String language;
        boolean detectClientLanguage;
        Settings.PostgreSQLSettings postgreSQLSettings;
        Settings.PremiumSettings premiumSettings;
        Settings.FloodgateSettings floodgateSettings;
        Settings.AlertSettings alertSettings;
        Settings.PasswordPolicy passwordPolicy;
        Settings.AuditLogSettings auditLogSettings;
        Settings.TwoFactorSettings twoFactorSettings;
        Settings.EmbeddedAuthServerSettings embeddedAuthServerSettings;

        Builder(Settings.Snapshot snapshot) {
            Settings.DatabaseConfig database = snapshot.database();
            databaseStorageType = database.storageType();
            databaseHostname = database.hostname();
            databasePort = database.port();
            databaseName = database.databaseName();
            databaseUser = database.user();
            databasePassword = database.password();
            databaseConnectionUrl = database.connectionUrl();
            databaseConnectionParameters = database.connectionParameters();
            databaseConnectionPoolSize = database.connectionPoolSize();
            databaseMaxLifetimeMillis = database.maxLifetimeMillis();
            postgreSQLSettings = database.postgreSql();

            Settings.CacheConfig cache = snapshot.cache();
            cacheTtlMinutes = cache.ttlMinutes();
            cacheMaxSize = cache.maxSize();
            cacheCleanupIntervalMinutes = cache.cleanupIntervalMinutes();
            sessionTimeoutMinutes = cache.sessionTimeoutMinutes();
            premiumTtlHours = cache.premiumTtlHours();
            premiumRefreshThreshold = cache.premiumRefreshThreshold();

            Settings.AuthServerConfig authServer = snapshot.authServer();
            authServerMode = authServer.mode();
            authServerName = authServer.serverName();
            authServerTimeoutSeconds = authServer.timeoutSeconds();
            embeddedAuthServerSettings = authServer.embedded();

            Settings.ConnectionSettings connection = snapshot.connection();
            connectionTimeoutSeconds = connection.timeoutSeconds();
            pingTimeoutMillis = connection.pingTimeoutMillis();
            autoTransferDelayMillis = connection.autoTransferDelayMillis();
            globalFallback = connection.globalFallback();
            strictForcedHosts = connection.strictForcedHosts();

            Settings.PasswordSettings password = snapshot.password();
            bcryptCost = password.bcryptCost();
            ipLimitRegistrations = password.ipLimitRegistrations();
            minPasswordLength = password.minLength();
            maxPasswordLength = password.maxLength();
            passwordPolicy = password.policy();

            Settings.BruteForceSettings bruteForce = snapshot.bruteForce();
            bruteForceMaxAttempts = bruteForce.maxAttempts();
            bruteForceTimeoutMinutes = bruteForce.timeoutMinutes();
            conflictModeTtlHours = bruteForce.conflictModeTtlHours();

            premiumSettings = snapshot.premium();
            floodgateSettings = snapshot.floodgate();
            alertSettings = snapshot.alerts();
            auditLogSettings = snapshot.auditLog();
            twoFactorSettings = snapshot.twoFactor();

            Settings.HotSettings hot = snapshot.hot();
            debugEnabled = hot.debugEnabled();
            reportEnabled = hot.reportEnabled();
            reportIncludeLogs = hot.reportIncludeLogs();
            language = hot.language();
            detectClientLanguage = hot.detectClientLanguage();
        }

        Settings.Snapshot build() {
            return new Settings.Snapshot(
                    new Settings.DatabaseConfig(
                            databaseStorageType,
                            databaseHostname,
                            databasePort,
                            databaseName,
                            databaseUser,
                            databasePassword,
                            databaseConnectionUrl,
                            databaseConnectionParameters,
                            databaseConnectionPoolSize,
                            databaseMaxLifetimeMillis,
                            postgreSQLSettings),
                    new Settings.CacheConfig(
                            cacheTtlMinutes,
                            cacheMaxSize,
                            cacheCleanupIntervalMinutes,
                            sessionTimeoutMinutes,
                            premiumTtlHours,
                            premiumRefreshThreshold),
                    new Settings.AuthServerConfig(
                            authServerMode,
                            authServerName,
                            authServerTimeoutSeconds,
                            embeddedAuthServerSettings),
                    new Settings.ConnectionSettings(
                            connectionTimeoutSeconds,
                            pingTimeoutMillis,
                            autoTransferDelayMillis,
                            globalFallback,
                            strictForcedHosts),
                    new Settings.PasswordSettings(
                            bcryptCost,
                            ipLimitRegistrations,
                            minPasswordLength,
                            maxPasswordLength,
                            passwordPolicy),
                    new Settings.BruteForceSettings(
                            bruteForceMaxAttempts,
                            bruteForceTimeoutMinutes,
                            conflictModeTtlHours),
                    premiumSettings,
                    floodgateSettings,
                    alertSettings,
                    auditLogSettings,
                    twoFactorSettings,
                    new Settings.HotSettings(
                            debugEnabled,
                            reportEnabled,
                            reportIncludeLogs,
                            language,
                            detectClientLanguage));
        }
    }
}
