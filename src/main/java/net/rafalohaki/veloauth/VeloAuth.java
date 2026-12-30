package net.rafalohaki.veloauth;

import jakarta.inject.Inject;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.Dependency;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.command.CommandHandler;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.connection.AuthTimeoutScheduler;
import net.rafalohaki.veloauth.connection.SessionKeepAlive;
import net.rafalohaki.veloauth.connection.ConnectionManager;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.listener.AuthListener;
import net.rafalohaki.veloauth.listener.ListenerFactory;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.alert.PremiumResolverAlertService;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.auth.totp.PendingTotpStore;
import net.rafalohaki.veloauth.auth.totp.TotpReplayGuard;
import net.rafalohaki.veloauth.auth.totp.TotpService;
import net.rafalohaki.veloauth.authserver.AuthServerProvider;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import net.rafalohaki.veloauth.update.ModrinthVersionClient;
import net.rafalohaki.veloauth.update.UpdateCheckService;
import net.rafalohaki.veloauth.util.FloodgateDetector;
import net.rafalohaki.veloauth.util.PlayerMessages;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.bstats.velocity.Metrics;
import org.slf4j.Logger;

import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Velocity proxy authentication plugin.
 * Manages player auth flows between Velocity, a configurable auth server, and backend servers.
 */
@Plugin(
        id = "veloauth",
        name = "VeloAuth",
        version = BuildConstants.VERSION,
        description = "Complete Velocity Authentication Plugin with BCrypt, Virtual Threads and multi-database support",
    authors = {"Rafal"},
    dependencies = {
        @Dependency(id = "floodgate", optional = true)
    }
)
public class VeloAuth {

    private static final int BSTATS_PLUGIN_ID = 28142;

    final ProxyServer server;
    final Logger logger;
    final Path dataDirectory;
    private final Metrics.Factory metricsFactory;
    private final ConnectionLifecycleRegistry connectionLifecycleRegistry =
            new ConnectionLifecycleRegistry();

    private volatile Metrics metrics;

    Settings settings;
    Messages messages;
    DatabaseManager databaseManager;
    AuthCache authCache;
    CommandHandler commandHandler;
    ConnectionManager connectionManager;
    AuthServerProvider authServerProvider;
    AuthTimeoutScheduler authTimeoutScheduler;
    SessionKeepAlive sessionKeepAlive;
    /**
     * Volatile: read by EarlyLoginBlocker from the initialization future's dependent stage.
     * The future's happens-before already covers the phase-8 assignment, but the field is
     * published safely on its own so no future call site has to re-derive that reasoning.
     */
    volatile AuthListener authListener;
    PremiumResolverService premiumResolverService;
    PremiumResolverAlertService premiumResolverAlertService;
    AuditLogService auditLogService;
    TotpService totpService;
    PendingTotpStore pendingTotpStore;
    TotpReplayGuard totpReplayGuard;
    net.rafalohaki.veloauth.report.ReportService reportService;
    ScheduledExecutorService premiumDbCleanupScheduler;
    ScheduledExecutorService auditLogCleanupScheduler;
    volatile UpdateCheckService updateCheckService;
    private volatile ModrinthVersionClient.Release latestPluginRelease;

    // CRITICAL: blocks early connections until every component initialized; reset on shutdown.
    private volatile boolean initialized = false;
    private volatile boolean shutdownStarted = false;

    // Connections arriving during init wait on this future instead of getting kicked.
    private final CompletableFuture<Void> initializationFuture = new CompletableFuture<>();
    private final ReentrantLock lifecycleLock = new ReentrantLock();

    /** Creates the plugin with its Velocity-provided collaborators. */
    @Inject
    public VeloAuth(ProxyServer server, Logger logger, @DataDirectory Path dataDirectory, Metrics.Factory metricsFactory) {
        this.server = server;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
        this.metricsFactory = metricsFactory;
        
        logger.info("VeloAuth instance created.");
                
        if (logger.isDebugEnabled()) {
            logger.debug("VeloAuth konstruktor - Java {}, Velocity API {}",
                    Runtime.version(),
                    server.getVersion().getVersion());
        }
    }

    /** Inicjalizacja pluginu przy starcie proxy. */
    @Subscribe
    public void onProxyInitialize(ProxyInitializeEvent event) {
        logVersion();
        logEnvironment();

        if (!registerEarlyLoginBlocker()) {
            return;
        }

        // Inicjalizacja asynchroniczna z Virtual Threads
        // skipcq: JAVA-W1087 - Future is properly handled with whenComplete
        long initializationStartTime = System.currentTimeMillis();
        
        CompletableFuture.runAsync(this::initializePlugin, VirtualThreadExecutorProvider.getVirtualExecutor())
                .whenComplete((result, throwable) -> handleInitializationResult(throwable, initializationStartTime));
    }

    private void logVersion() {
        try {
            logger.info("Loading VeloAuth v{}...", getVersion());
        } catch (Exception e) {
            logger.error("Failed to retrieve version from BuildConstants", e);
            logger.info("Loading VeloAuth (version unknown)...");
        }
    }

    private void logEnvironment() {
        if (logger.isDebugEnabled()) {
            logger.debug("Java: {}, Virtual Threads: {}",
                    Runtime.version(),
                    Thread.currentThread().isVirtual() ? "Available" : "Unavailable");
        }
    }

    private boolean registerEarlyLoginBlocker() {
        // CRITICAL: Register early PreLogin blocker BEFORE starting async initialization
        // This prevents players from connecting before authentication handlers are ready
        if (logger.isDebugEnabled()) {
            logger.debug("Registering early PreLogin blocker for initialization protection...");
        }
        try {
            var earlyBlocker = ListenerFactory.createEarlyLoginBlocker(this);
            server.getEventManager().register(this, earlyBlocker);
            if (logger.isDebugEnabled()) {
                logger.debug("✅ EarlyLoginBlocker registered BEFORE initialization - PreLogin protection active");
            }
            return true;
        } catch (Exception e) {
            logger.error("Failed to register early PreLogin blocker", e);
            return false;
        }
    }

    private void handleInitializationResult(Throwable throwable, long startTime) {
        long initializationDuration = System.currentTimeMillis() - startTime;
        
        if (throwable != null) {
            logger.error("❌ VeloAuth initialization FAILED after {} ms", initializationDuration, throwable);
            // CRITICAL: Keep initialized flag as FALSE to prevent connections to broken plugin
            logger.warn("⚠️ Initialization flag remains FALSE - all player connections will be blocked");
            initializationFuture.completeExceptionally(throwable);
            // This callback runs on a worker of the executor that shutdown() terminates.
            // Awaiting termination or interrupting from that worker would stall the failed
            // start for the full grace period and log a misleading interruption warning.
            Thread.ofPlatform()
                    .name("VeloAuth-init-failure-shutdown")
                    .daemon(true)
                    .start(this::shutdown);
        } else {
            finalizeInitialization(initializationDuration);
        }
    }

    private void finalizeInitialization(long initializationDuration) {
        // Clear any stale cache entries from previous server runs
        if (databaseManager != null) {
            databaseManager.clearCache();
        }
        if (authCache != null) {
            authCache.clearAll();
        }

        lifecycleLock.lock();
        try {
            if (shutdownStarted) {
                logger.warn("Skipping initialization completion because shutdown already started");
                return;
            }

            initialized = true;
            initializationFuture.complete(null);
        } finally {
            lifecycleLock.unlock();
        }

        initializeMetricsSafely();
        logStartupInfo(initializationDuration);
        startUpdateCheckerIfEnabled();
        if (sessionKeepAlive != null) {
            sessionKeepAlive.start(settings.getCacheTtlMinutes(), settings.getSessionTimeoutMinutes());
        }
        scheduleEmbeddedProtocolUpdate();
    }

    /**
     * Starts the optional Modrinth release check after successful initialization. A failure to
     * start it is debug-logged and never affects proxy startup or authentication.
     */
    void startUpdateCheckerIfEnabled() {
        Settings.UpdateSettings updateSettings;
        try {
            updateSettings = settings.getUpdateSettings();
        } catch (RuntimeException _) {
            logger.debug("VeloAuth update settings could not be read; skipping release check");
            return;
        }
        if (updateSettings == null || !updateSettings.isCheckEnabled()) {
            logger.debug("VeloAuth Modrinth update check is disabled");
            return;
        }

        try {
            publishUpdateCheckService(updateSettings.getCheckIntervalHours());
        } catch (RuntimeException exception) {
            logger.debug("VeloAuth Modrinth update check could not be started ({})",
                    exception.getClass().getSimpleName());
        }
    }

    private void publishUpdateCheckService(int checkIntervalHours) {
        UpdateCheckService candidate = new UpdateCheckService(
                getVersion(), logger, new ModrinthVersionClient()::check,
                this::publishPluginRelease);
        boolean published = false;
        lifecycleLock.lock();
        try {
            if (!shutdownStarted && updateCheckService == null) {
                updateCheckService = candidate;
                published = true;
            }
        } finally {
            lifecycleLock.unlock();
        }

        if (published) {
            candidate.start(checkIntervalHours);
        } else {
            candidate.shutdown();
        }
    }

    /** Publishes a successful comparison unless the shutdown fence already closed. */
    void publishPluginRelease(ModrinthVersionClient.Release release) {
        Objects.requireNonNull(release, "release");
        lifecycleLock.lock();
        try {
            if (!shutdownStarted) {
                latestPluginRelease = release;
            }
        } finally {
            lifecycleLock.unlock();
        }
    }

    private void scheduleEmbeddedProtocolUpdate() {
        AuthServerProvider provider = authServerProvider;
        if (provider == null || !provider.isProtocolRuntimeUpdateEnabled()) {
            return;
        }
        if (!VirtualThreadExecutorProvider.submitTask(provider::stageProtocolRuntimeUpdate)) {
            logger.debug("Reviewed embedded protocol runtime check was skipped during shutdown");
        }
    }

    private void initializeMetricsSafely() {
        Metrics candidate = null;
        try {
            candidate = Objects.requireNonNull(
                    metricsFactory.make(this, BSTATS_PLUGIN_ID),
                    "bStats metrics factory returned null");
            BStatsCharts.register(candidate, server, settings);
        } catch (RuntimeException e) {
            closeMetricsSafely(candidate);
            logger.warn("bStats initialization failed; VeloAuth will continue without metrics", e);
            return;
        }

        boolean published;
        lifecycleLock.lock();
        try {
            published = !shutdownStarted && metrics == null;
            if (published) {
                metrics = candidate;
            }
        } finally {
            lifecycleLock.unlock();
        }

        if (!published) {
            closeMetricsSafely(candidate);
            logger.debug("bStats initialization discarded because the plugin is stopping or metrics already exist");
        }
    }

    void shutdownMetricsSafely() {
        Metrics activeMetrics;
        lifecycleLock.lock();
        try {
            activeMetrics = metrics;
            metrics = null;
        } finally {
            lifecycleLock.unlock();
        }
        closeMetricsSafely(activeMetrics);
    }

    private void closeMetricsSafely(Metrics metricsToClose) {
        if (metricsToClose == null) {
            return;
        }
        try {
            metricsToClose.shutdown();
        } catch (RuntimeException exception) {
            logger.warn("bStats shutdown failed; continuing VeloAuth cleanup", exception);
        }
    }

    /**
     * Zamknięcie pluginu przy wyłączaniu proxy.
     */
    @Subscribe
    public void onProxyShutdown(ProxyShutdownEvent event) {
        // Operator-facing log: hardcoded English (matches the 1.2.0 P1.2 strategy that converted
        // every operator log out of i18n). Avoids encoding-mismatch artifacts when the host
        // container ships without UTF-8 locale (Polish "Zamknięty" would render as "Zamkni?ty").
        if (logger.isInfoEnabled()) {
            logger.info("=== VeloAuth - Shutdown ===");
        }

        shutdown();

        if (logger.isInfoEnabled()) {
            logger.info("=== VeloAuth - Closed ===");
        }
    }

    /**
     * Shows an already-known newer release to administrators. This handler performs no network
     * I/O, schedules nothing, and keeps no player reference.
     */
    @Subscribe
    public void onPostLogin(PostLoginEvent event) {
        ModrinthVersionClient.Release release = latestPluginRelease;
        if (release == null || !release.updateAvailable()) {
            return;
        }
        Player player = event.getPlayer();
        if (!player.isActive() || !player.hasPermission("veloauth.admin")) {
            return;
        }
        Settings activeSettings = settings;
        Messages activeMessages = messages;
        if (activeSettings == null || activeMessages == null) {
            return;
        }
        PlayerMessages.sendIfNotEmpty(player, PlayerMessages.playerMessage(
                player, activeSettings, activeMessages,
                "update.available", NamedTextColor.YELLOW,
                release.latestVersion(), getVersion(), ModrinthVersionClient.PROJECT_URL));
    }

    /**
     * Inicjalizuje wszystkie komponenty pluginu.
     */
    private void initializePlugin() {
        VeloAuthStartup.initializePlugin(this);
    }

    /**
     * Transitions the plugin into shutdown once; a duplicate request is a no-op.
     */
    boolean beginShutdown() {
        lifecycleLock.lock();
        try {
            if (shutdownStarted) {
                logger.debug("Shutdown already in progress - skipping duplicate shutdown request");
                return false;
            }

            shutdownStarted = true;
            initialized = false;
            initializationFuture.completeExceptionally(new IllegalStateException("Plugin shutting down"));
            return true;
        } finally {
            lifecycleLock.unlock();
        }
    }

    /**
     * Zamyka wszystkie komponenty pluginu z graceful shutdown.
     */
    private void shutdown() {
        VeloAuthShutdown.shutdown(this);
    }

    /** Clears only state owned by a concrete connection; it performs no database or backend I/O. */
    public void clearConnectionBoundState(
            Player player, AuthCache connectionAuthCache,
            ConnectionManager connectionManagerOwner) {
        Objects.requireNonNull(player, "player");
        clearConnectionBoundState(
                player, player.getUniqueId(), connectionAuthCache, connectionManagerOwner);
    }

    /** Variant for async/lifecycle paths that captured the UUID while the Player was valid. */
    public void clearConnectionBoundState(
            Player player, java.util.UUID playerId, AuthCache connectionAuthCache,
            ConnectionManager connectionManagerOwner) {
        Objects.requireNonNull(player, "player");
        Objects.requireNonNull(playerId, "playerId");
        Objects.requireNonNull(connectionAuthCache, "connectionAuthCache");
        Objects.requireNonNull(connectionManagerOwner, "connectionManagerOwner");
        runConnectionCleanup("authorization cache", playerId,
                () -> connectionAuthCache.removeAuthorizedPlayer(playerId));
        runConnectionCleanup("session cache", playerId,
                () -> connectionAuthCache.endSession(playerId));
        if (pendingTotpStore != null) {
            runConnectionCleanup("pending two-factor state", playerId,
                    () -> pendingTotpStore.invalidate(playerId));
        }
        runConnectionCleanup("connection-manager state", playerId,
                () -> connectionManagerOwner.clearTransferState(player));
        if (authTimeoutScheduler != null) {
            runConnectionCleanup("authentication timeout", playerId,
                    () -> authTimeoutScheduler.cancel(playerId));
        }
    }

    private void runConnectionCleanup(String component, java.util.UUID playerId, Runnable cleanup) {
        try {
            cleanup.run();
        } catch (RuntimeException exception) {
            logger.error("Failed to clear {} for retired connection {}",
                    component, playerId, exception);
        }
    }

    void logStartupInfo(long initializationDuration) {
        if (logger.isInfoEnabled()) {
            if (authServerProvider != null) {
                logger.info("Auth server '{}' configured (mode={}, client compatibility={})",
                        authServerProvider.serverName(),
                        authServerProvider.mode().getConfigValue(),
                        authServerProvider.compatibilityDescription());
            } else {
                logger.info("Auth server '{}' configured", settings.getAuthServerName());
            }
            String effectiveFloodgatePrefix = FloodgateDetector.getPlayerPrefix()
                    .orElse(settings.getFloodgateUsernamePrefix());
            logger.info("Floodgate support: {} (effective prefix='{}', auth bypass={})",
                    settings.isFloodgateIntegrationEnabled() ? "enabled" : "disabled",
                    effectiveFloodgatePrefix,
                    settings.isFloodgateBypassAuthServerEnabled());
            
            String dbType = settings.getDatabaseStorageType();
            String language = settings.getLanguage();
            
            logger.info("Initialized in {} ms ({} database, {} language, bStats integration {})",
                    initializationDuration, dbType, language, metrics == null ? "unavailable" : "initialized");
            logger.info("Ready - player connections allowed");
        }
    }

    /**
     * Przeładowuje konfigurację pluginu i pliki językowe.
     *
     * @return true jeśli sukces
     */
    public boolean reloadConfig() {
        return VeloAuthReload.reload(this);
    }

    /** Zwraca ProxyServer instance. */
    public ProxyServer getServer() {
        return server;
    }

    /** Zwraca Logger instance. */
    public Logger getLogger() {
        return logger;
    }

    /** Zwraca katalog danych pluginu. */
    public Path getDataDirectory() {
        return dataDirectory;
    }

    /** Zwraca ustawienia pluginu. */
    public Settings getSettings() {
        return settings;
    }

    /** Zwraca system wiadomości (i18n). */
    public Messages getMessages() {
        return messages;
    }

    /** Zwraca manager bazy danych. */
    public DatabaseManager getDatabaseManager() {
        return databaseManager;
    }

    /** Zwraca cache autoryzacji. */
    public AuthCache getAuthCache() {
        return authCache;
    }

    /** Zwraca audit log service (zawsze nie-null; no-op gdy wyłączony). */
    public AuditLogService getAuditLogService() {
        return auditLogService;
    }

    /** Zwraca connection manager. */
    public ConnectionManager getConnectionManager() {
        return connectionManager;
    }

    /** @return concrete-player lifecycle generations used by listeners and command operations. */
    public ConnectionLifecycleRegistry getConnectionLifecycleRegistry() {
        return connectionLifecycleRegistry;
    }

    /** Returns the restart-scoped owner of the external or embedded auth-server topology. */
    public AuthServerProvider getAuthServerProvider() {
        return authServerProvider;
    }

    /** @return auth-server timeout scheduler (kicks players who linger unauthenticated). */
    public AuthTimeoutScheduler getAuthTimeoutScheduler() {
        return authTimeoutScheduler;
    }

    /** @return shared RFC 6238 TOTP verifier (stateless). */
    public TotpService getTotpService() {
        return totpService;
    }

    /** @return store of in-flight 2FA verification states (post-BCrypt and pending /2fa setup). */
    public PendingTotpStore getPendingTotpStore() {
        return pendingTotpStore;
    }

    /** @return diagnostic report service for /vauth report (mclo.gs integration). */
    public net.rafalohaki.veloauth.report.ReportService getReportService() {
        return reportService;
    }

    /** @return per-player TOTP replay guard (RFC 6238 §5.2 — one-time-only enforcement). */
    public TotpReplayGuard getTotpReplayGuard() {
        return totpReplayGuard;
    }

    /** Sprawdza czy plugin jest zainicjalizowany. */
    public boolean isInitialized() {
        return initialized;
    }

    /**
     * Returns the fully wired auth listener, or {@code null} until phase 8 of initialization
     * has registered it. EarlyLoginBlocker delegates queued PreLogin events here, because a
     * listener registered while an event dispatch is suspended never receives that event —
     * Velocity snapshots the handler list at fire time.
     */
    public AuthListener getAuthListener() {
        return authListener;
    }

    /**
     * Returns a future that completes when the plugin is fully initialized.
     * Used by EarlyLoginBlocker to queue connections during startup.
     *
     * @return CompletableFuture that completes on successful initialization
     */
    public CompletableFuture<Void> getInitializationFuture() {
        return initializationFuture.copy();
    }

    /** Zwraca wersję pluginu. */
    public String getVersion() {
        return BuildConstants.VERSION;
    }

    /**
     * Returns the last successful Modrinth release comparison, or empty when no check has
     * succeeded. Never performs network I/O.
     */
    public Optional<ModrinthVersionClient.Release> getLatestPluginRelease() {
        return Optional.ofNullable(latestPluginRelease);
    }
}
