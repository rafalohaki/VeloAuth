package net.rafalohaki.veloauth;

import net.rafalohaki.veloauth.alert.PremiumResolverAlertService;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.auth.totp.PendingTotpStore;
import net.rafalohaki.veloauth.auth.totp.TotpReplayGuard;
import net.rafalohaki.veloauth.auth.totp.TotpService;
import net.rafalohaki.veloauth.authserver.AuthServerProvider;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.command.CommandHandler;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.connection.AuthTimeoutScheduler;
import net.rafalohaki.veloauth.connection.SessionKeepAlive;
import net.rafalohaki.veloauth.connection.ConnectionManager;
import net.rafalohaki.veloauth.database.DatabaseConfig;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.database.DatabaseType;
import net.rafalohaki.veloauth.database.HikariConfigParams;
import net.rafalohaki.veloauth.exception.VeloAuthException;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.listener.AuthListener;
import net.rafalohaki.veloauth.listener.ListenerFactory;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import net.rafalohaki.veloauth.report.ReportService;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Runs the startup phases in order and publishes their components on the plugin. */
final class VeloAuthStartup {

    private VeloAuthStartup() {
    }

    static void initializePlugin(VeloAuth plugin) {
        try {
            initializeConfiguration(plugin);
            initializeMessages(plugin);
            initializeDatabase(plugin);
            initializeAuditLog(plugin);
            initializeTwoFactor(plugin);
            initializeCache(plugin);
            initializeCommands(plugin);

            plugin.reportService = new ReportService(plugin, plugin.settings);
            if (plugin.logger.isDebugEnabled()) {
                plugin.logger.debug("📋 Report service initialized (enabled={})",
                        plugin.settings.isReportEnabled());
            }

            initializeConnectionManager(plugin);
            initializePremiumResolver(plugin);
            initializeListeners(plugin);
            plugin.connectionManager.debugServers();

            if (plugin.logger.isDebugEnabled()) {
                plugin.logger.debug(plugin.messages.get("plugin.initialization.components_ready"));
            }
        } catch (VeloAuthException e) {
            logErrorAndRethrow(plugin, "VeloAuth error during initialization", e, e);
        } catch (IllegalStateException | IllegalArgumentException e) {
            logErrorAndRethrow(plugin, "Critical error during VeloAuth initialization", e,
                    VeloAuthException.configuration("plugin initialization", e));
        } catch (Exception e) {
            logErrorAndRethrow(plugin, "Unexpected error during VeloAuth initialization", e,
                    VeloAuthException.configuration("unexpected error", e));
        }
    }

    private static void initializeConfiguration(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("📋 [1/8] Loading configuration...");
        }
        long startTime = System.currentTimeMillis();

        plugin.settings = new Settings(plugin.dataDirectory);
        if (!plugin.settings.load()) {
            throw VeloAuthException.configuration("settings loading", null);
        }

        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("✅ Configuration loaded in {} ms",
                    System.currentTimeMillis() - startTime);
        }
    }

    private static void initializeMessages(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("💬 [2/8] Initializing message system...");
        }
        long startTime = System.currentTimeMillis();

        String language = plugin.settings.getLanguage();

        try {
            plugin.messages = new Messages(plugin.dataDirectory, language);
            if (plugin.logger.isDebugEnabled()) {
                plugin.logger.debug("✅ Message system initialized in {} ms (Language: {}, External files: enabled)",
                        System.currentTimeMillis() - startTime, language);
            }
        } catch (IOException e) {
            plugin.logger.error("Failed to initialize external language files, falling back to JAR-embedded files", e);
            plugin.messages = new Messages();
            plugin.messages.setLanguage(language);
            if (plugin.logger.isDebugEnabled()) {
                plugin.logger.debug("✅ Message system initialized in {} ms (Language: {}, External files: disabled)",
                        System.currentTimeMillis() - startTime, language);
            }
        }
    }

    private static void initializeDatabase(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("🗄️ [3/8] Initializing database connection...");
        }
        long startTime = System.currentTimeMillis();

        DatabaseConfig dbConfig = createDatabaseConfig(plugin);
        plugin.databaseManager = new DatabaseManager(dbConfig, plugin.messages);

        boolean dbInitialized = plugin.databaseManager.initialize().join();
        if (!dbInitialized) {
            throw VeloAuthException.database("initialization", null);
        }

        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("✅ Database initialized in {} ms (Type: {})",
                    System.currentTimeMillis() - startTime, plugin.settings.getDatabaseStorageType());
        }
    }

    private static void initializeAuditLog(VeloAuth plugin) {
        Settings.AuditLogSettings auditSettings = plugin.settings.getAuditLogSettings();
        boolean enabled = auditSettings.isEnabled();
        plugin.auditLogService = new AuditLogService(plugin.databaseManager.getAuditLogDao(), enabled);

        if (!enabled) {
            if (plugin.logger.isInfoEnabled()) {
                plugin.logger.info("Audit log disabled by configuration");
            }
            return;
        }

        int retentionDays = auditSettings.getRetentionDays();
        plugin.auditLogCleanupScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "VeloAuth-AuditLogCleanup");
            thread.setDaemon(true);
            return thread;
        });
        plugin.auditLogCleanupScheduler.scheduleAtFixedRate(() -> {
            try {
                int pruned = plugin.auditLogService.prune(retentionDays);
                if (pruned > 0 && plugin.logger.isInfoEnabled()) {
                    plugin.logger.info("Audit log cleanup removed {} entries older than {} days",
                            pruned, retentionDays);
                }
            } catch (RuntimeException e) {
                plugin.logger.error("Audit log cleanup failed", e);
            }
        }, 1, 24, TimeUnit.HOURS);

        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("Audit log initialized (retention: {} days)", retentionDays);
        }
    }

    /**
     * The two-factor tree is always instantiated (cheap, stateless verifier) and restart-scoped:
     * reload records edits as pending until the next full proxy restart.
     */
    private static void initializeTwoFactor(VeloAuth plugin) {
        Settings.TwoFactorSettings twoFactorSettings = plugin.settings.getTwoFactorSettings();
        plugin.totpService = new TotpService();
        plugin.totpReplayGuard = new TotpReplayGuard();
        Duration pendingTtl = Duration.ofSeconds(twoFactorSettings.getPendingTimeoutSeconds());
        plugin.pendingTotpStore = new PendingTotpStore(pendingTtl, plugin.auditLogService);

        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("2FA initialized (enabled: {}, pending-timeout: {}s, issuer: {})",
                    twoFactorSettings.isEnabled(),
                    twoFactorSettings.getPendingTimeoutSeconds(),
                    twoFactorSettings.getIssuer());
        }
    }

    private static void initializeCache(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("💾 [4/8] Initializing authentication cache...");
        }
        long startTime = System.currentTimeMillis();

        plugin.authCache = new AuthCache(
                new AuthCache.AuthCacheConfig(
                        plugin.settings.getCacheTtlMinutes(),
                        plugin.settings.getCacheMaxSize(),
                        plugin.settings.getCacheMaxSize(),
                        10000,
                        plugin.settings.getBruteForceMaxAttempts(),
                        plugin.settings.getBruteForceTimeoutMinutes(),
                        plugin.settings.getCacheCleanupIntervalMinutes(),
                        plugin.settings.getSessionTimeoutMinutes()),
                plugin.settings,
                plugin.messages);

        if (plugin.databaseManager != null) {
            plugin.databaseManager.setAuthCacheReference(plugin.authCache);
            plugin.logger.debug("AuthCache reference set in DatabaseManager");
        }

        schedulePremiumDbCleanup(plugin);

        plugin.logger.debug("✅ Cache initialized in {} ms (TTL: {} min, Max size: {}, Premium cache: 10000)",
                System.currentTimeMillis() - startTime,
                plugin.settings.getCacheTtlMinutes(),
                plugin.settings.getCacheMaxSize());
    }

    private static void schedulePremiumDbCleanup(VeloAuth plugin) {
        long premiumTtlMinutes = (long) plugin.settings.getPremiumTtlHours() * 60;
        if (premiumTtlMinutes <= 0 || plugin.databaseManager == null) {
            return;
        }
        plugin.premiumDbCleanupScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "VeloAuth-PremiumDbCleanup");
            thread.setDaemon(true);
            return thread;
        });
        plugin.premiumDbCleanupScheduler.scheduleAtFixedRate(
                () -> cleanExpiredPremiumUuids(plugin, premiumTtlMinutes), 1, 1, TimeUnit.HOURS);
    }

    private static void cleanExpiredPremiumUuids(VeloAuth plugin, long premiumTtlMinutes) {
        try {
            int cleaned = plugin.databaseManager.getPremiumUuidDao()
                    .cleanExpiredEntries(premiumTtlMinutes);
            if (cleaned > 0) {
                plugin.logger.info("Cleaned {} expired premium UUID cache entries from database", cleaned);
            }
        } catch (Exception e) {
            plugin.logger.error("Error during premium UUID DB cleanup", e);
        }
    }

    private static void initializeCommands(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("⌨️ [5/8] Registering commands...");
        }
        long startTime = System.currentTimeMillis();

        plugin.commandHandler = new CommandHandler(
                plugin, plugin.databaseManager, plugin.authCache, plugin.settings, plugin.messages);
        plugin.commandHandler.registerCommands();

        plugin.logger.debug("✅ Commands registered in {} ms", System.currentTimeMillis() - startTime);
    }

    private static void initializeConnectionManager(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("🔌 [6/8] Initializing connection manager...");
        }
        long startTime = System.currentTimeMillis();

        plugin.authServerProvider = AuthServerProvider.create(
                plugin.server, plugin.settings, plugin.messages, plugin.logger, plugin.dataDirectory);
        plugin.authServerProvider.start();
        plugin.connectionManager = new ConnectionManager(
                plugin, plugin.authCache, plugin.settings, plugin.messages, plugin.authServerProvider);
        plugin.authTimeoutScheduler = new AuthTimeoutScheduler(
                plugin, plugin.settings, plugin.messages, plugin.authCache, plugin.connectionManager);
        plugin.sessionKeepAlive = new SessionKeepAlive(plugin, plugin.authCache, plugin.connectionManager);

        plugin.logger.debug("✅ Connection manager initialized in {} ms (auth timeout: {}s)",
                System.currentTimeMillis() - startTime,
                plugin.settings.getAuthServerTimeoutSeconds());
    }

    private static void initializePremiumResolver(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("👑 [7/8] Initializing premium resolver service...");
        }
        long startTime = System.currentTimeMillis();

        if (plugin.settings.getAlertSettings().isEnabled()) {
            plugin.premiumResolverAlertService = new PremiumResolverAlertService(plugin.settings);
            plugin.logger.info("Premium resolver Discord alerts enabled (webhook configured: {})",
                    plugin.settings.getAlertSettings().isDiscordEnabled());
        }

        plugin.premiumResolverService = new PremiumResolverService(
                plugin.logger, plugin.settings, plugin.databaseManager.getPremiumUuidDao(),
                plugin.premiumResolverAlertService);

        plugin.logger.debug("✅ Premium resolver initialized in {} ms (Enabled: {}, Alerts: {})",
                System.currentTimeMillis() - startTime,
                plugin.settings.isPremiumCheckEnabled(),
                plugin.premiumResolverAlertService != null);
    }

    private static void initializeListeners(VeloAuth plugin) {
        if (plugin.logger.isDebugEnabled()) {
            plugin.logger.debug("🎧 [8/8] Registering event listeners...");
        }
        long startTime = System.currentTimeMillis();

        // CRITICAL: Create handlers BEFORE AuthListener
        var preLoginHandler = ListenerFactory.createPreLoginHandler(
                plugin.authCache, plugin.premiumResolverService, plugin.settings,
                plugin.databaseManager, plugin.messages, plugin.logger);
        plugin.logger.debug("PreLoginHandler created successfully");

        var postLoginHandler = ListenerFactory.createPostLoginHandler(
                plugin.authCache, plugin.databaseManager, plugin.settings,
                plugin.messages, plugin.logger);
        plugin.logger.debug("PostLoginHandler created successfully");

        plugin.authListener = new AuthListener(
                plugin, plugin.authCache, plugin.settings,
                preLoginHandler, postLoginHandler, plugin.connectionManager,
                plugin.databaseManager, plugin.messages);

        plugin.server.getEventManager().register(plugin, plugin.authListener);
        plugin.logger.debug("✅ Event listeners registered in {} ms (PreLoginHandler + PostLoginHandler + AuthListener)",
                System.currentTimeMillis() - startTime);
    }

    /**
     * Creates database configuration from settings.
     * Uses HikariCP for remote databases (MySQL, PostgreSQL).
     */
    private static DatabaseConfig createDatabaseConfig(VeloAuth plugin) {
        String storageType = plugin.settings.getDatabaseStorageType();
        DatabaseType dbType = DatabaseType.fromName(storageType);

        if (dbType != null && dbType.isLocalDatabase()) {
            // Local databases - standard JDBC in the plugin data directory; legacy files
            // from the proxy working directory are migrated (or kept as fallback) once.
            return DatabaseConfig.forLocalDatabaseWithMigration(
                    storageType, plugin.settings.getDatabaseName(),
                    plugin.settings.getDataDirectory(), plugin.logger);
        }
        // Remote databases - use HikariCP for better performance
        return DatabaseConfig.forRemoteWithHikari(
                HikariConfigParams.builder()
                        .storageType(storageType)
                        .hostname(plugin.settings.getDatabaseHostname())
                        .port(plugin.settings.getDatabasePort())
                        .database(plugin.settings.getDatabaseName())
                        .user(plugin.settings.getDatabaseUser())
                        .password(plugin.settings.getDatabasePassword())
                        .connectionPoolSize(plugin.settings.getDatabaseConnectionPoolSize())
                        .maxLifetime(plugin.settings.getDatabaseMaxLifetimeMillis())
                        .connectionParameters(plugin.settings.getDatabaseConnectionParameters())
                        .postgreSQLSettings(plugin.settings.getPostgreSQLSettings())
                        .debugEnabled(plugin.settings.isDebugEnabled())
                        .build()
        );
    }

    private static void logErrorAndRethrow(
            VeloAuth plugin, String message, Exception cause, RuntimeException toThrow) {
        if (plugin.logger.isErrorEnabled()) {
            plugin.logger.error(message, cause);
        }
        throw toThrow;
    }
}
