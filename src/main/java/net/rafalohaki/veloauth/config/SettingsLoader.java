package net.rafalohaki.veloauth.config;

import net.rafalohaki.veloauth.database.DatabaseType;
import org.slf4j.Logger;
import org.spongepowered.configurate.ConfigurationNode;
import org.spongepowered.configurate.loader.ParsingException;
import org.spongepowered.configurate.yaml.YamlConfigurationLoader;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@SuppressWarnings("java:S2068") // YAML config key names, not hardcoded credentials
final class SettingsLoader {

    private static final String CONFIG_KEY_AUTH_SERVER = "auth-server";
    private static final String CONFIG_KEY_DATABASE = "database";
    private static final String CONFIG_KEY_SERVER_NAME = "server-name";
    private static final String CONFIG_KEY_PICOLIMBO = "picolimbo";
    private static final String CONFIG_KEY_TIMEOUT_SECONDS = "timeout-seconds";
    private static final String CONFIG_KEY_SECURITY = "security";
    private static final String CONFIG_KEY_ALERTS = "alerts";
    private static final String CONFIG_KEY_CHECK_ENABLED = "check-enabled";
    private static final List<String> CONNECTION_KEYS = List.of(
            CONFIG_KEY_TIMEOUT_SECONDS, "ping-timeout-ms", "auto-transfer-delay-ms",
            "global-fallback", "strict-forced-hosts");
    private static final String CONNECTION_KEYS_TEXT = String.join(", ", CONNECTION_KEYS);
    private static final List<String> UPDATE_KEYS = List.of(
            CONFIG_KEY_CHECK_ENABLED, "check-interval-hours");
    private static final String UPDATE_KEYS_TEXT = String.join(", ", UPDATE_KEYS);
    private static final Set<String> STRICT_BOOLEAN_KEYS = Set.of(
            "global-fallback", "strict-forced-hosts", CONFIG_KEY_CHECK_ENABLED);
    // database.database is left out on purpose: it names the local H2/SQLite file, so reading it
    // differently than older versions would open a new, empty database after an upgrade.
    private static final List<List<String>> TEXT_SETTINGS = List.of(
            List.of("language"),
            List.of(CONFIG_KEY_DATABASE, "user"),
            List.of(CONFIG_KEY_DATABASE, "password"),
            List.of(CONFIG_KEY_DATABASE, "postgresql", "ssl-password"),
            List.of(CONFIG_KEY_AUTH_SERVER, CONFIG_KEY_SERVER_NAME),
            List.of("two-factor", "issuer"));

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
        Map<String, Object> config = SectionBinder.requireMap(root, "Config root");
        restoreUnquotedText(config, configFile);

        Builder state = new Builder(Settings.Snapshot.defaults());
        state.database = SectionBinder.read(config, state.database);
        state.cache = SectionBinder.read(config, state.cache);
        loadAuthServerSettings(config, state, logger);
        loadConnectionSettings(config, state, logger);
        loadSecuritySettings(config, state);
        loadPremiumSettings(config, state, logger);
        // The candidate starts from the defaults, so a removed section restores its defaults
        // (including opt-ins such as two-factor.qr-link-enabled).
        state.floodgate = SectionBinder.read(config, state.floodgate);
        loadAlertSettings(config, state);
        state.auditLog = SectionBinder.read(config, state.auditLog);
        state.twoFactor = SectionBinder.read(config, state.twoFactor);
        loadUpdateSettings(config, state, logger);
        loadDebugSettings(config, state);
        loadReportSettings(config, state);
        loadLanguageSettings(config, state);
        processDatabaseSettings(state, logger);
        return state.build();
    }

    /**
     * YAML reads an unquoted {@code 0123456}, {@code 1e5} or {@code yes} as a number or boolean,
     * which would silently change a password. Text settings use the characters from the file.
     */
    private static void restoreUnquotedText(Map<String, Object> config, Path configFile)
            throws IOException {
        List<String> lines = null;
        for (List<String> path : TEXT_SETTINGS) {
            Map<String, Object> section = parentSection(config, path);
            Object value = section.get(path.getLast());
            if (!isConvertedScalar(value)) {
                continue;
            }
            if (lines == null) {
                lines = Files.readAllLines(configFile, StandardCharsets.UTF_8);
            }
            String text = YamlStructureGuard.plainText(lines, path);
            if (text != null && !text.isEmpty()) {
                section.put(path.getLast(), text);
            }
        }
    }

    private static boolean isConvertedScalar(Object value) {
        return value != null && !(value instanceof String)
                && !(value instanceof Map) && !(value instanceof List);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parentSection(Map<String, Object> config, List<String> path) {
        Map<String, Object> section = config;
        for (String name : path.subList(0, path.size() - 1)) {
            if (!(section.get(name) instanceof Map<?, ?> nested)) {
                return Map.of();
            }
            section = (Map<String, Object>) nested;
        }
        return section;
    }

    static void logReadFailure(Path configFile, Logger logger, IOException failure) {
        String message = failure instanceof ParsingException
                ? "YAML parse error in config file: {}"
                : "Error reading config file: {}";
        logger.error(message, configFile, failure);
    }

    private static Object toJavaValue(ConfigurationNode node, String location) {
        if (node.isMap()) {
            return toJavaMap(node, location);
        }
        if (node.isList()) {
            return toJavaList(node, location);
        }
        return node.rawScalar();
    }

    private static Map<String, Object> toJavaMap(ConfigurationNode node, String location) {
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

    private static List<Object> toJavaList(ConfigurationNode node, String location) {
        List<Object> result = new ArrayList<>();
        for (ConfigurationNode child : node.childrenList()) {
            result.add(toJavaValue(child, location));
        }
        return result;
    }

    private static void loadDebugSettings(Map<String, Object> config, Builder state) {
        state.debugEnabled = YamlParserUtils.getBoolean(config, "debug-enabled", state.debugEnabled);
    }

    private static void loadReportSettings(Map<String, Object> config, Builder state) {
        // Logs are opt-in. A hot reload that removes the key must not retain a previous true.
        state.reportIncludeLogs = false;
        Map<String, Object> report = SectionBinder.mapSectionOrEmpty(config, "report", "report");
        if (!report.isEmpty()) {
            state.reportEnabled = YamlParserUtils.getBoolean(report, "enabled", state.reportEnabled);
            state.reportIncludeLogs = YamlParserUtils.getBoolean(
                    report, "include-logs", state.reportIncludeLogs);
        }
    }

    private static void loadLanguageSettings(Map<String, Object> config, Builder state) {
        state.language = YamlParserUtils.getString(config, "language", state.language);
        state.detectClientLanguage =
                YamlParserUtils.getBoolean(config, "detect-client-language", state.detectClientLanguage);
    }

    private static void loadAuthServerSettings(Map<String, Object> config, Builder state, Logger logger) {
        // Embedded topology is an explicit opt-in. Removing the key on reload must never retain
        // a previously loaded embedded mode or custom embedded network settings.
        Settings.AuthServerConfig current = state.authServer;
        Settings.EmbeddedAuthServerSettings embedded = new Settings.EmbeddedAuthServerSettings();
        String mode = Settings.AuthServerMode.EXTERNAL.getConfigValue();

        boolean authServerConfigured = config.containsKey(CONFIG_KEY_AUTH_SERVER);
        boolean picoLimboConfigured = config.containsKey(CONFIG_KEY_PICOLIMBO);
        Map<String, Object> authServer = SectionBinder.mapSectionOrEmpty(
                config, CONFIG_KEY_AUTH_SERVER, CONFIG_KEY_AUTH_SERVER);
        Map<String, Object> picolimbo = SectionBinder.mapSectionOrEmpty(
                config, CONFIG_KEY_PICOLIMBO, CONFIG_KEY_PICOLIMBO);
        if (authServerConfigured) {
            mode = explicitStringOrDefault(authServer, "mode", mode);
            String name = YamlParserUtils.getString(authServer, CONFIG_KEY_SERVER_NAME, current.serverName());
            int timeout = YamlParserUtils.getInt(
                    authServer, CONFIG_KEY_TIMEOUT_SECONDS, current.timeoutSeconds());
            embedded = SectionBinder.read(Settings.EmbeddedAuthServerSettings.class, embedded,
                    authServer, "embedded", "auth-server.embedded");
            state.authServer = new Settings.AuthServerConfig(mode, name, timeout, embedded);
            return;
        }

        state.authServer = new Settings.AuthServerConfig(
                mode, current.serverName(), current.timeoutSeconds(), embedded);
        if (picoLimboConfigured) {
            logger.warn("Config section 'picolimbo:' is deprecated — rename to 'auth-server:' in config.yml");
            String name = YamlParserUtils.getString(picolimbo, CONFIG_KEY_SERVER_NAME, current.serverName());
            int timeout = YamlParserUtils.getInt(
                    picolimbo, CONFIG_KEY_TIMEOUT_SECONDS, current.timeoutSeconds());
            state.authServer = new Settings.AuthServerConfig(mode, name, timeout, embedded);
        }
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
        Map<String, Object> connection = SectionBinder.mapSectionOrEmpty(
                config, "connection", "connection");
        warnAboutUnknownConnectionKeys(connection, logger);
        state.connection = SectionBinder.read(config, state.connection, STRICT_BOOLEAN_KEYS);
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

    private static void loadUpdateSettings(Map<String, Object> config, Builder state, Logger logger) {
        Map<String, Object> updates = SectionBinder.mapSectionOrEmpty(config, "updates", "updates");
        warnAboutUnknownUpdateKeys(updates, logger);
        state.updates = SectionBinder.read(config, state.updates, STRICT_BOOLEAN_KEYS);
    }

    /**
     * A key under {@code updates} that no setting reads is most likely a misspelled one. It is
     * ignored like anywhere else in the configuration, but said out loud: a misspelled opt-out
     * would otherwise leave the operator convinced that Modrinth traffic is disabled.
     */
    private static void warnAboutUnknownUpdateKeys(Map<String, Object> updates, Logger logger) {
        for (String key : updates.keySet()) {
            if (!UPDATE_KEYS.contains(key)) {
                logger.warn("Unknown key 'updates.{}' is ignored; known keys are {}",
                        key, UPDATE_KEYS_TEXT);
            }
        }
    }

    private static void loadSecuritySettings(Map<String, Object> config, Builder state) {
        Map<String, Object> security = SectionBinder.mapSectionOrEmpty(
                config, CONFIG_KEY_SECURITY, CONFIG_KEY_SECURITY);
        state.bruteForce = SectionBinder.readValues(
                Settings.BruteForceSettings.class, state.bruteForce, security, CONFIG_KEY_SECURITY);
        state.password = SectionBinder.readValues(
                Settings.PasswordSettings.class, state.password, security, CONFIG_KEY_SECURITY);
    }

    private static void loadPremiumSettings(Map<String, Object> config, Builder state, Logger logger) {
        // Security-sensitive opt-in: a candidate generation starts from the defaults, so removing
        // the key or section on reload restores the conservative behavior instead of a live true.
        Map<String, Object> premium = SectionBinder.mapSectionOrEmpty(config, "premium", "premium");
        if (!premium.isEmpty()) {
            Settings.PremiumSettings target = state.premium;
            boolean checkEnabled = YamlParserUtils.getBoolean(
                    premium, CONFIG_KEY_CHECK_ENABLED, target.isCheckEnabled());
            boolean allowCracked = YamlParserUtils.getBoolean(
                    premium, "allow-cracked-on-premium-nicks", target.isAllowCrackedOnPremiumNicks());
            boolean bypass = YamlParserUtils.getBoolean(
                    premium, "bypass-auth-server", target.isBypassAuthServer());
            warnAboutLegacyPremiumKeys(premium, logger);
            Settings.PremiumResolverSettings resolver = SectionBinder.read(
                    Settings.PremiumResolverSettings.class, target.getResolver(),
                    premium, "resolver", "premium.resolver");
            state.premium = new Settings.PremiumSettings(checkEnabled, allowCracked, bypass, resolver);
        }

        if (config.containsKey("premium-resolver")) {
            logger.warn("Detected legacy section premium-resolver — ignoring. Configure premium.resolver.* instead");
        }
    }

    private static void warnAboutLegacyPremiumKeys(Map<String, Object> premium, Logger logger) {
        if (premium.containsKey("premium-uuid-resolver")) {
            logger.warn("Detected legacy key premium.premium-uuid-resolver — ignoring. Configure premium.resolver.* instead");
        }
    }

    private static void loadAlertSettings(Map<String, Object> config, Builder state) {
        Map<String, Object> alerts = SectionBinder.mapSectionOrEmpty(config, CONFIG_KEY_ALERTS, CONFIG_KEY_ALERTS);
        if (alerts.isEmpty()) {
            return;
        }
        // The nested Discord section is resolved before any alert scalar, matching the historical
        // read order so a malformed nested section is reported first.
        SectionBinder.mapSectionOrEmpty(alerts, "discord", "alerts.discord");
        state.alerts = SectionBinder.readValues(
                Settings.AlertSettings.class, state.alerts, alerts, CONFIG_KEY_ALERTS);
    }

    private static void processDatabaseSettings(Builder state, Logger logger) {
        String connectionUrl = state.database.connectionUrl();
        if (connectionUrl != null && !connectionUrl.trim().isEmpty()) {
            state.database = parseConnectionUrl(state.database, logger);
        }
    }

    private static Settings.DatabaseConfig parseConnectionUrl(
            Settings.DatabaseConfig base,
            Logger logger) {
        DatabaseDraft draft = new DatabaseDraft(base);
        try {
            String url = base.connectionUrl().trim();
            DatabaseType dbType = DatabaseType.fromUrl(url);
            if (dbType == null) {
                logger.warn("Ignoring database.connection-url: it must start with postgresql://, mysql:// or mariadb://. "
                        + "Using database.storage-type, hostname, port, database, user and password instead");
                return base;
            }

            draft.storageType = dbType.getName();
            String remaining = url.substring(url.indexOf("://") + 3);
            if (remaining.indexOf('@') < 0) {
                // Every release so far kept the separate address here. Following the URL now could
                // move a working proxy to another, empty database after an upgrade.
                logger.warn("database.connection-url has no user:pass@, so only its database type is used. "
                                + "Connecting to {}:{}/{} from the separate database settings",
                        base.hostname(), base.port(), base.databaseName());
                return draft.toConfig();
            }
            parseConnectionCredentials(draft, remaining, logger);
            applyDefaultPort(draft, dbType);
            Settings.DatabaseConfig parsed = draft.toConfig();
            logger.info("Parsed connection URL: {}@{}:{}/{}",
                    parsed.user(), parsed.hostname(), parsed.port(), parsed.databaseName());
        } catch (StringIndexOutOfBoundsException e) {
            logger.error("Invalid database connection URL format; value omitted for security", e);
        } catch (IllegalArgumentException e) {
            logger.error("Invalid database connection URL parameters; value omitted for security", e);
        }
        return draft.toConfig();
    }

    /**
     * The shipped config sets {@code port: 3306}. A URL without a port must not send another
     * database type to that MySQL default; a deliberately changed port is kept.
     */
    private static void applyDefaultPort(DatabaseDraft draft, DatabaseType dbType) {
        if (draft.port == null) {
            int configuredPort = draft.base.port();
            draft.port = configuredPort == DatabaseType.MYSQL.getDefaultPort()
                    ? dbType.getDefaultPort()
                    : configuredPort;
        }
    }

    private static void parseConnectionCredentials(
            DatabaseDraft draft,
            String remaining,
            Logger logger) {
        // Split on the LAST '@' — RFC 3986 puts userinfo before the final '@' that separates
        // it from the host. The previous split("@") with a length==2 guard rejected any URL
        // whose password also contained an '@', silently falling back to the default user.
        // lastIndexOf is safe: the host component never contains '@'.
        int atIdx = remaining.lastIndexOf('@');
        parseAuthPart(draft, remaining.substring(0, atIdx));
        parseHostPart(draft, remaining.substring(atIdx + 1), logger);
    }

    private static void parseAuthPart(DatabaseDraft draft, String authPart) {
        // Split on the FIRST ':' only — passwords may legally contain colons (URL-encoded
        // as %3A, but some operators paste raw values). The previous split(":") tokenized
        // on every colon and kept only element [1], silently truncating passwords like
        // "p@ss:word" to "p@ss".
        int separatorIdx = authPart.indexOf(':');
        if (separatorIdx < 0) {
            draft.user = decodeUserInfo(authPart);
            return;
        }
        draft.user = decodeUserInfo(authPart.substring(0, separatorIdx));
        draft.password = decodeUserInfo(authPart.substring(separatorIdx + 1));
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

    private static void parseHostPart(DatabaseDraft draft, String hostPart, Logger logger) {
        String[] hostSplit = hostPart.split("/", 2);
        String hostAndPort = hostSplit[0];
        if (hostSplit.length == 2) {
            parseDatabasePath(draft, hostSplit[1], logger);
        }

        // IPv6 literals in connection URLs are bracketed, e.g. [::1]:25565 or
        // [fe80::1%25eth0]:5432. Strip the brackets and take the port after the ']'.
        // Plain hostnames and IPv4 keep the legacy indexOf(':') path.
        int closeBracket = hostAndPort.indexOf(']');
        if (hostAndPort.startsWith("[") && closeBracket >= 0) {
            parseBracketedHost(draft, hostAndPort, closeBracket);
            return;
        }
        int colonIdx = hostAndPort.indexOf(':');
        if (colonIdx >= 0) {
            draft.hostname = hostAndPort.substring(0, colonIdx);
            draft.port = Integer.parseInt(hostAndPort.substring(colonIdx + 1));
        } else {
            draft.hostname = hostAndPort;
        }
    }

    private static void parseDatabasePath(
            DatabaseDraft draft,
            String databaseAndQuery,
            Logger logger) {
        int querySeparator = databaseAndQuery.indexOf('?');
        String databaseName = querySeparator >= 0
                ? databaseAndQuery.substring(0, querySeparator)
                : databaseAndQuery;
        if (!databaseName.isBlank()) {
            draft.databaseName = databaseName;
        }
        if (querySeparator >= 0 && querySeparator + 1 < databaseAndQuery.length()) {
            logger.warn("Ignoring query parameters in database.connection-url; use database.connection-parameters or database.postgresql.* settings instead");
        }
    }

    private static void parseBracketedHost(
            DatabaseDraft draft,
            String hostAndPort,
            int closeBracket) {
        draft.hostname = hostAndPort.substring(1, closeBracket);
        if (closeBracket + 1 < hostAndPort.length() && hostAndPort.charAt(closeBracket + 1) == ':') {
            draft.port = Integer.parseInt(hostAndPort.substring(closeBracket + 2));
        }
    }

    /**
     * Mutable view of a database URL while it is being parsed. Parsing may fail halfway through
     * (for example on a non-numeric port); the draft then still yields the values assigned before
     * the failure, exactly like the historical direct field assignment did. A null field was not
     * assigned by the URL and keeps the value from the loaded database section.
     */
    private static final class DatabaseDraft {
        private final Settings.DatabaseConfig base;
        String storageType;
        String hostname;
        Integer port;
        String databaseName;
        String user;
        String password;

        DatabaseDraft(Settings.DatabaseConfig base) {
            this.base = base;
        }

        Settings.DatabaseConfig toConfig() {
            return new Settings.DatabaseConfig(
                    storageType == null ? base.storageType() : storageType,
                    hostname == null || hostname.isBlank() ? base.hostname() : hostname,
                    port == null ? base.port() : port,
                    databaseName == null ? base.databaseName() : databaseName,
                    user == null ? base.user() : user,
                    password == null ? base.password() : password,
                    base.connectionUrl(),
                    base.connectionParameters(),
                    base.connectionPoolSize(),
                    base.maxLifetimeMillis(),
                    base.postgreSql());
        }
    }

    static final class Builder {
        Settings.DatabaseConfig database;
        Settings.CacheConfig cache;
        Settings.AuthServerConfig authServer;
        Settings.ConnectionSettings connection;
        Settings.PasswordSettings password;
        Settings.BruteForceSettings bruteForce;
        Settings.PremiumSettings premium;
        Settings.FloodgateSettings floodgate;
        Settings.AlertSettings alerts;
        Settings.AuditLogSettings auditLog;
        Settings.TwoFactorSettings twoFactor;
        Settings.UpdateSettings updates;
        boolean debugEnabled;
        boolean reportEnabled;
        boolean reportIncludeLogs;
        String language;
        boolean detectClientLanguage;

        Builder(Settings.Snapshot snapshot) {
            database = snapshot.database();
            cache = snapshot.cache();
            authServer = snapshot.authServer();
            connection = snapshot.connection();
            password = snapshot.password();
            bruteForce = snapshot.bruteForce();
            premium = snapshot.premium();
            floodgate = snapshot.floodgate();
            alerts = snapshot.alerts();
            auditLog = snapshot.auditLog();
            twoFactor = snapshot.twoFactor();
            updates = snapshot.updates();
            Settings.HotSettings hot = snapshot.hot();
            debugEnabled = hot.debugEnabled();
            reportEnabled = hot.reportEnabled();
            reportIncludeLogs = hot.reportIncludeLogs();
            language = hot.language();
            detectClientLanguage = hot.detectClientLanguage();
        }

        Settings.Snapshot build() {
            return new Settings.Snapshot(
                    database,
                    cache,
                    authServer,
                    connection,
                    password,
                    bruteForce,
                    premium,
                    floodgate,
                    alerts,
                    auditLog,
                    twoFactor,
                    updates,
                    new Settings.HotSettings(
                            debugEnabled,
                            reportEnabled,
                            reportIncludeLogs,
                            language,
                            detectClientLanguage));
        }
    }
}
