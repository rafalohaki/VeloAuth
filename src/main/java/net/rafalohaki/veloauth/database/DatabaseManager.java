package net.rafalohaki.veloauth.database;

import com.github.benmanes.caffeine.cache.Cache;
import com.j256.ormlite.dao.Dao;
import com.j256.ormlite.dao.DaoManager;
import com.j256.ormlite.jdbc.DataSourceConnectionSource;
import com.j256.ormlite.jdbc.JdbcConnectionSource;
import com.j256.ormlite.misc.TransactionManager;
import com.j256.ormlite.support.ConnectionSource;
import net.rafalohaki.veloauth.cache.VeloAuthCaches;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Manager bazy danych z obsługą ORMLite, connection pooling i thread-safety.
 * Obsługuje PostgreSQL, MySQL, H2 i SQLite z automatycznym tworzeniem tabel.
 * <p>
 * Używa Virtual Threads dla wydajnych operacji I/O i ograniczonego cache Caffeine.
 * 
 * <h2>Extracted Components</h2>
 * <ul>
 *   <li>{@link DatabaseHealthCheck} - periodic health check monitoring</li>
 *   <li>{@link DatabaseMigrationService} - schema creation and migration</li>
 * </ul>
 * 
 * <h2>Cache Invalidation Strategy</h2>
 * DatabaseManager coordinates with AuthCache to maintain cache consistency:
 * <ul>
 *   <li><b>DatabaseManager.playerCache</b> - Bounded Caffeine cache of RegisteredPlayer entities
 *       by lowercase nickname for database query reduction (size + access-TTL eviction).
 *       Updated immediately on save/delete operations.</li>
 *   <li><b>AuthCache.authorizedPlayers</b> - Stores active session state by UUID.
 *       Invalidated via {@link #notifyAuthCacheOfUpdate(RegisteredPlayer)} after successful
 *       player data updates to force re-fetch from database on next access.</li>
 * </ul>
 * 
 * <h3>AuthCache Reference</h3>
 * Holds a strong reference to AuthCache. AuthCache does not retain a reference
 * back to DatabaseManager, so there is no cycle — the previous WeakReference
 * scheme was protecting against a non-existent leak and made cache invalidation
 * silently no-op once AuthCache was GC'd. The lifecycle owner ({@code VeloAuth})
 * keeps both references alive for the same duration.
 */
public class DatabaseManager {

    private static final Logger logger = LoggerFactory.getLogger(DatabaseManager.class);

    private static final String DATABASE_ERROR = "database.error";

    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");
    private static final Marker CACHE_MARKER = MarkerFactory.getMarker("CACHE");
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");

    private static final String DATABASE_NOT_CONNECTED = "Database not connected";
    private static final String EXECUTOR_SHUTTING_DOWN = ": Executor is shutting down";
    private static final long FAIL_SECURE_IP_REGISTRATION_COUNT = Long.MAX_VALUE;

    /** Bounded read-through cache for AUTH rows — caps memory on servers with large
     *  player tables (a plain map grew one entry per unique nickname, forever). */
    private static final int PLAYER_CACHE_MAX_SIZE = 10_000;
    private static final Duration PLAYER_CACHE_ACCESS_TTL = Duration.ofMinutes(15);

    private final Cache<String, RegisteredPlayer> playerCache;
    /** Idempotency guard for {@link #initialize()} — prevents two concurrent init paths from
     *  both running {@code performDatabaseInitialization()}. */
    private final AtomicBoolean initializing = new AtomicBoolean(false);
    /** Mutual exclusion between {@link #initialize()} and {@link #shutdown()}: without this,
     *  a shutdown firing while init is still assigning {@code connectionSource} could null the
     *  field mid-{@code initializeDaos()} and cause an NPE inside ORMLite's {@code DaoManager}.
     *  Held only for the duration of those two methods — neither is on a hot path. */
    private final ReentrantLock lifecycleLock = new ReentrantLock();

    /** Serializes the ORMLite transactions of this manager and of {@link PremiumUuidDao}. The local
     *  backends (H2, SQLite) give ORMLite one physical JDBC connection, and {@link TransactionManager}
     *  tracks a transaction per thread: two overlapping transactions on that connection commit or
     *  roll back each other's statements. A lock and not {@code synchronized}, because the callers
     *  are virtual threads, which pinning would stall. */
    private final ReentrantLock ormTransactionLock = new ReentrantLock();
    private final DatabaseFailureLogger failureLogger = new DatabaseFailureLogger(logger, DB_MARKER);
    /** Terminal state: once {@link #shutdown()} ran, {@link #initialize()} must not reopen
     *  connections. Guarded by {@link #lifecycleLock}. */
    private boolean closed;
    private final DatabaseConfig config;
    private final Messages messages;
    private final ExecutorService dbExecutor;
    private final DatabaseHealthCheck healthCheck;
    private final DatabaseMigrationService migrationService;
    private final DatabaseStatisticsQueryService statisticsQueryService;

    private ConnectionSource connectionSource;
    private Dao<RegisteredPlayer, String> playerDao;
    private PremiumUuidDao premiumUuidDao;
    private AuditLogDao auditLogDao;
    private SchemaVersionDao schemaVersionDao;
    private JdbcAuthDao jdbcAuthDao;
    private volatile boolean connected;
    
    private volatile net.rafalohaki.veloauth.cache.AuthCache authCache;

    /**
     * Tworzy nowy DatabaseManager.
     *
     * @param config   Konfiguracja bazy danych
     * @param messages System wiadomości i18n
     */
    public DatabaseManager(DatabaseConfig config, Messages messages) {
        if (config == null) {
            throw new IllegalArgumentException("Config cannot be null");
        }

        this.config = config;
        this.messages = messages;
        this.playerCache = VeloAuthCaches.accessTtl(PLAYER_CACHE_MAX_SIZE, PLAYER_CACHE_ACCESS_TTL);
        this.connected = false;
        this.dbExecutor = VirtualThreadExecutorProvider.getVirtualExecutor();
        this.jdbcAuthDao = new JdbcAuthDao(config);
        this.healthCheck = new DatabaseHealthCheck(jdbcAuthDao, messages);
        this.migrationService = new DatabaseMigrationService(config);
        this.statisticsQueryService = new DatabaseStatisticsQueryService(
            config,
            () -> connectionSource,
            () -> connected,
            dbExecutor,
            logger,
            DB_MARKER
        );

        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, messages.get("database.manager.created"), config.getStorageType());
        }
    }

    void setConnectedForTesting(boolean connected) {
        this.connected = connected;
    }

    void setJdbcAuthDaoForTesting(JdbcAuthDao jdbcAuthDao) {
        this.jdbcAuthDao = jdbcAuthDao;
    }

    void setPremiumUuidDaoForTesting(PremiumUuidDao premiumUuidDao) {
        this.premiumUuidDao = premiumUuidDao;
    }

    /**
     * Inicjalizuje połączenie z bazą danych i tworzy tabele.
     *
     * @return CompletableFuture<Boolean> - true jeśli sukces
     */
    public CompletableFuture<Boolean> initialize() {
        return CompletableFuture.supplyAsync(() -> {
            if (!initializing.compareAndSet(false, true)) {
                if (logger.isWarnEnabled()) {
                    logger.warn(DB_MARKER, "initialize() called concurrently — refusing duplicate call");
                }
                return connected;
            }
            lifecycleLock.lock();
            try {
                if (closed) {
                    if (logger.isWarnEnabled()) {
                        logger.warn(DB_MARKER,
                                "initialize() called after shutdown — refusing to reopen database");
                    }
                    return false;
                }
                return SchemaInitializationRetry.execute(config.getStorageType(),
                        this::performDatabaseInitialization, this::closeConnectionResources);
            } catch (SQLException e) {
                if (logger.isErrorEnabled()) {
                    logger.error(DB_MARKER, "Error during database initialization", e);
                }
                return false;
            } finally {
                lifecycleLock.unlock();
                initializing.set(false);
            }
        }, dbExecutor);
    }

    private boolean performDatabaseInitialization() throws SQLException {
        if (isAlreadyConnected()) {
            return true;
        }

        initializeConnection();
        initializeDaos();
        DatabaseMigrationService.MigrationResult migrationResult = migrationService.createTablesAndMigrate(connectionSource,
                messages.get("database.manager.creating_tables"),
                messages.get("database.manager.tables_created"));
        logger.info(DB_MARKER, "VA-1501 legacy UUID preservation candidates={}, marked={}",
                migrationResult.legacyUuidCandidates(), migrationResult.legacyUuidRowsMarked());
        recordRequiredSchemaVersion(1, "baseline v1.2.0 schema");
        recordRequiredSchemaVersion(2, "VA-1501 legacy UUID preservation backfill");
        markAsConnected();
        healthCheck.start();

        return true;
    }

    private boolean isAlreadyConnected() {
        if (connected) {
            if (logger.isWarnEnabled()) {
                logger.warn(DB_MARKER, "Database already connected");
            }
            return true;
        }
        return false;
    }

    private void initializeConnection() throws SQLException {
        config.prepareLocalStorage();
        if (config.hasDataSource()) {
            initializeHikariConnection();
        } else {
            initializeStandardJdbcConnection();
        }
    }

    private void initializeHikariConnection() throws SQLException {
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, messages.get("database.manager.hikari_init"));
        }
        connectionSource = new DataSourceConnectionSource(config.getDataSource(), config.getJdbcUrl());

        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, messages.get("database.manager.hikari_ready"), config.getStorageType());
        }
    }

    private void initializeStandardJdbcConnection() throws SQLException {
        String jdbcUrl = config.getJdbcUrl();
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "Connecting to database using standard JDBC (type: {})",
                    config.getStorageType());
        }

        connectionSource = new JdbcConnectionSource(
                jdbcUrl,
                config.getUser(),
                config.getPassword()
        );

        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, messages.get("database.manager.standard_jdbc"), config.getStorageType());
        }
    }

    private void initializeDaos() throws SQLException {
        playerDao = DaoManager.createDao(connectionSource, RegisteredPlayer.class);
        premiumUuidDao = new PremiumUuidDao(connectionSource, ormTransactionLock);
        schemaVersionDao = new SchemaVersionDao(connectionSource);
        auditLogDao = new AuditLogDao(connectionSource);
        jdbcAuthDao = new JdbcAuthDao(config);
    }

    private void recordRequiredSchemaVersion(int version, String description) throws SQLException {
        if (schemaVersionDao == null || !schemaVersionDao.recordVersion(version, description)) {
            throw new SQLException("Failed to record required schema version " + version);
        }
    }

    private void markAsConnected() {
        connected = true;
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, messages.get("database.manager.connected"), config.getStorageType());
        }
    }

    // ===== Shutdown =====

    public void shutdown() {
        try {
            healthCheck.stop();
            // Wait for any in-flight initialize() to finish its connectionSource assignment
            // before we tear down resources; otherwise we could null connectionSource while
            // initializeDaos() is mid-call.
            lifecycleLock.lock();
            try {
                closed = true;
                connected = false;
                closeConnectionResources();
            } finally {
                lifecycleLock.unlock();
            }
        } catch (RuntimeException e) {
            if (logger.isErrorEnabled()) {
                logger.error(DB_MARKER, "Error during database shutdown", e);
            }
        }
    }

    private void closeConnectionResources() {
        if (connectionSource != null) {
            try {
                connectionSource.close();
            } catch (Exception e) {
                if (logger.isErrorEnabled()) {
                    logger.error(DB_MARKER, "Error closing database connection", e);
                }
            }
            connectionSource = null;
        }
        try {
            config.closeDataSource();
        } catch (RuntimeException e) {
            if (logger.isErrorEnabled()) {
                logger.error(DB_MARKER, "Error closing database data source", e);
            }
        }
        if (logger.isInfoEnabled()) {
            logger.info(DB_MARKER, messages.get("database.manager.connection_closed"));
        }
        connected = false;
        playerCache.invalidateAll();
        if (logger.isDebugEnabled()) {
            logger.debug(CACHE_MARKER, "Player cache cleared");
        }
    }

    // ===== Player CRUD Operations =====

    /**
     * Znajduje gracza po lowercase nickname z wykorzystaniem cache + natywnego JDBC.
     */
    public CompletableFuture<DbResult<RegisteredPlayer>> findPlayerByNickname(String nickname) {
        return lookupPlayer(nickname, false);
    }

    /**
     * Enhanced player lookup with premium detection.
     */
    public CompletableFuture<DbResult<RegisteredPlayer>> findPlayerWithRuntimeDetection(String nickname) {
        return lookupPlayer(nickname, true);
    }

    /**
     * Finds an AUTH row by nickname and then by premium UUID without changing the row.
     *
     * <p>This is the safe lookup for pre-login resolver results. A resolver response is
     * not identity proof, so nickname migration is deferred until Velocity completes the
     * Mojang session-server handshake.
     */
    public CompletableFuture<DbResult<RegisteredPlayer>> findPlayerByNicknameOrPremiumUuidReadOnly(
            String nickname, UUID premiumUuid) {
        String normalizedNickname = normalizeNickname(nickname);
        if (normalizedNickname == null) {
            return CompletableFuture.completedFuture(DbResult.success(null));
        }
        return lookupPlayer(nickname, true).thenApplyAsync(byNick -> {
            if (byNick.isDatabaseError() || byNick.getValue() != null || premiumUuid == null) {
                return byNick;
            }
            DbResult<Void> connectionResult = validateDatabaseConnection();
            if (connectionResult.isDatabaseError()) {
                return DbResult.databaseError(connectionResult.getErrorMessage());
            }
            try {
                RegisteredPlayer byUuid = playerDao.queryForFirst(
                        playerDao.queryBuilder().where()
                                .eq("PREMIUMUUID", premiumUuid.toString())
                                .prepare());
                return DbResult.success(byUuid);
            } catch (SQLException e) {
                logDatabaseOperationFailure("read-only premium UUID lookup", premiumUuid.toString(), e);
                return genericDatabaseErrorResult();
            }
        }, dbExecutor);
    }

    private DbResult<RegisteredPlayer> findAndMigrateByPremiumUuid(
            String normalizedNickname, String originalNickname, UUID premiumUuid) {
        try {
            RegisteredPlayer byUuid = playerDao.queryForFirst(
                    playerDao.queryBuilder().where()
                            .eq("PREMIUMUUID", premiumUuid.toString())
                            .prepare());

            if (byUuid == null) {
                return DbResult.success(null);
            }

            String oldNick = byUuid.getNickname();
            String oldLowercaseNickname = byUuid.getLowercaseNickname();
            logger.info(DB_MARKER, "[NICK CHANGE] Premium player {} changed nickname: {} → {}",
                    premiumUuid, oldNick, originalNickname);

            runInOrmTransaction(() -> {
                // updateId() must be called BEFORE setNickname() — lowercaseNickname is the @id field,
                // and update() cannot change the id (it uses id in WHERE). See ORMLite Dao.updateId().
                playerDao.updateId(byUuid, normalizedNickname);
                byUuid.setNickname(originalNickname);
                playerDao.update(byUuid);
                return null;
            });

            // Cache mutations happen only after a successful commit so we never reflect
            // partial state from a rolled-back transaction.
            playerCache.invalidate(oldLowercaseNickname);
            playerCache.put(normalizedNickname, byUuid);

            logRuntimeDetection(originalNickname, isPlayerPremiumRuntime(byUuid), byUuid.getHash());
            return DbResult.success(byUuid);
        } catch (SQLException e) {
            if (logger.isErrorEnabled()) {
                logger.error(DB_MARKER, "Error during UUID-based player lookup for {}",
                        premiumUuid, e);
            }
            return genericDatabaseErrorResult();
        }
    }


    /**
     * Runs {@code task} as one ORMLite transaction, exclusively against every other ORMLite
     * transaction that shares this manager's connection (see {@link #ormTransactionLock}).
     */
    <T> T runInOrmTransaction(Callable<T> task) throws SQLException {
        ormTransactionLock.lock();
        try {
            return TransactionManager.callInTransaction(connectionSource, task);
        } finally {
            ormTransactionLock.unlock();
        }
    }

    /**
     * Reconciles a profile only after Velocity has cryptographically verified it with Mojang.
     * Legacy LimboAuth {@code /premium} accounts keep their historical AUTH.UUID while the
     * verified Mojang UUID is stored in AUTH.PREMIUMUUID and the disposable premium cache.
     *
     * @param username verified profile name
     * @param verifiedPremiumUuid UUID returned by the Mojang session-server handshake
     * @return backend UUID binding, or a fail-secure database error
     */
    public CompletableFuture<DbResult<PremiumProfileBinding>> reconcileVerifiedPremiumProfile(
            String username, UUID verifiedPremiumUuid) {
        String normalizedNickname = normalizeNickname(username);
        if (normalizedNickname == null || verifiedPremiumUuid == null) {
            return CompletableFuture.completedFuture(DbResult.databaseError(genericDatabaseErrorMessage()));
        }
        return submitConnectedTask(() -> executeVerifiedProfileReconciliation(
                normalizedNickname, username, verifiedPremiumUuid));
    }

    private DbResult<PremiumProfileBinding> executeVerifiedProfileReconciliation(
            String normalizedNickname, String username, UUID verifiedPremiumUuid) {
        try {
            RegisteredPlayer player = jdbcAuthDao.findPlayerByLowercaseNickname(normalizedNickname);
            if (player == null) {
                return reconcileMissingPlayer(normalizedNickname, username, verifiedPremiumUuid);
            }
            return reconcileExistingPlayer(player, username, verifiedPremiumUuid);
        } catch (SQLException | RuntimeException e) {
            logDatabaseOperationFailure("verified premium profile reconciliation", username, e);
            return genericDatabaseErrorResult();
        }
    }

    private DbResult<PremiumProfileBinding> reconcileMissingPlayer(
            String normalizedNickname, String username, UUID verifiedPremiumUuid) {
        DbResult<RegisteredPlayer> migrated = findAndMigrateByPremiumUuid(
                normalizedNickname, username, verifiedPremiumUuid);
        if (migrated.isDatabaseError()) {
            return DbResult.databaseError(migrated.getErrorMessage());
        }
        RegisteredPlayer player = migrated.getValue();
        if (player == null) {
            synchronizePremiumUuidCacheBestEffort(username, verifiedPremiumUuid);
            return DbResult.success(PremiumProfileBinding.standard(verifiedPremiumUuid));
        }
        return reconcileExistingPlayer(player, username, verifiedPremiumUuid);
    }

    private DbResult<PremiumProfileBinding> reconcileExistingPlayer(
            RegisteredPlayer player, String username, UUID verifiedPremiumUuid) {
        if (isPasswordAccountWithoutPremiumIdentity(player)) {
            // A password account whose nickname also belongs to a Mojang account: the verified
            // player is a second identity under that nickname, never the owner of this account.
            // The row stays untouched so its owner can still log in with the password.
            logger.info(PREMIUM_MARKER,
                    "Mojang-verified player {} joins beside the password account of the same nickname",
                    username);
            synchronizePremiumUuidCacheBestEffort(username, verifiedPremiumUuid);
            return DbResult.success(PremiumProfileBinding.standard(verifiedPremiumUuid));
        }

        UUID backendUuid = player.getUuidAsUUID();
        if (backendUuid == null) {
            logger.error(PREMIUM_MARKER, "Invalid backend UUID in AUTH row for verified player {}", username);
            return genericDatabaseErrorResult();
        }

        UUID storedPremiumUuid = parseUuid(player.getPremiumUuid());
        boolean pendingLegacyBinding = isPendingLegacyPremiumBinding(
                player, backendUuid, storedPremiumUuid);
        if (storedPremiumUuid != null && !storedPremiumUuid.equals(verifiedPremiumUuid)
                && !pendingLegacyBinding) {
            logger.error(PREMIUM_MARKER,
                    "Verified Mojang UUID mismatch for AUTH row {}: stored premium identity differs from handshake",
                    username);
            return genericDatabaseErrorResult();
        }

        return persistVerifiedBinding(player, username, verifiedPremiumUuid,
                backendUuid, storedPremiumUuid, pendingLegacyBinding);
    }

    /**
     * A password account belongs to whoever knows its password and has no Mojang identity bound
     * to it; a preserved UUID marks a migrated premium account instead.
     *
     * <p>Public because command flows must distinguish the password owner from a Mojang-verified
     * player who merely shares the nickname: only the former may manage the account.
     */
    public static boolean isPasswordAccountWithoutPremiumIdentity(RegisteredPlayer player) {
        return parseUuid(player.getPremiumUuid()) == null
                && player.hasPassword() && !player.isPreserveUuid();
    }

    /**
     * Persists the verified premium identity onto an existing AUTH row and builds the binding.
     * Decision order is exactly the extracted tail of the reconciliation: stamp the premium
     * UUID, recompute preserve-uuid, save only when something changed, then expose either the
     * legacy backend UUID or the verified one.
     */
    private DbResult<PremiumProfileBinding> persistVerifiedBinding(
            RegisteredPlayer player, String username, UUID verifiedPremiumUuid,
            UUID backendUuid, UUID storedPremiumUuid, boolean pendingLegacyBinding) {
        boolean requiresSave = false;
        if (shouldStampPremiumUuid(storedPremiumUuid, verifiedPremiumUuid, pendingLegacyBinding)) {
            player.setPremiumUuid(verifiedPremiumUuid.toString());
            requiresSave = true;
        }
        boolean preserveBackendUuid = (player.isPreserveUuid() || pendingLegacyBinding)
                && !backendUuid.equals(verifiedPremiumUuid);
        if (player.isPreserveUuid() != preserveBackendUuid) {
            player.setPreserveUuid(preserveBackendUuid);
            requiresSave = true;
        }

        if (!persistBindingChanges(player, requiresSave)) {
            return genericDatabaseErrorResult();
        }

        synchronizePremiumUuidCacheBestEffort(username, verifiedPremiumUuid);
        UUID exposedUuid = preserveBackendUuid ? backendUuid : verifiedPremiumUuid;

        if (preserveBackendUuid) {
            logger.warn(PREMIUM_MARKER,
                    "Preserving legacy LimboAuth backend UUID for {} after Mojang verification; "
                            + "AUTH.UUID remains authoritative for backend data",
                    username);
        }
        return DbResult.success(new PremiumProfileBinding(
                exposedUuid, verifiedPremiumUuid, preserveBackendUuid));
    }

    private static boolean shouldStampPremiumUuid(
            UUID storedPremiumUuid, UUID verifiedPremiumUuid, boolean pendingLegacyBinding) {
        return storedPremiumUuid == null
                || (pendingLegacyBinding && !storedPremiumUuid.equals(verifiedPremiumUuid));
    }

    private boolean persistBindingChanges(RegisteredPlayer player, boolean requiresSave) {
        if (!requiresSave) {
            return true;
        }
        DbResult<Boolean> saveResult = executePlayerSave(player, true);
        return !saveResult.isDatabaseError() && Boolean.TRUE.equals(saveResult.getValue());
    }

    private boolean isPendingLegacyPremiumBinding(RegisteredPlayer player, UUID backendUuid,
                                                  UUID storedPremiumUuid) {
        if (player.getHash() != null && !player.getHash().isBlank()) {
            return false;
        }
        if (player.isPreserveUuid()) {
            return storedPremiumUuid == null || storedPremiumUuid.equals(backendUuid);
        }

        // Recovery path for an operator who already started an older VeloAuth build against
        // LimboAuth before this marker existed. LimboAuth's default save-uuid flow stores the
        // deterministic offline UUID in both UUID columns after /premium.
        UUID expectedOfflineUuid = UUID.nameUUIDFromBytes(
                ("OfflinePlayer:" + player.getNickname()).getBytes(StandardCharsets.UTF_8));
        return backendUuid.equals(expectedOfflineUuid)
                && (storedPremiumUuid == null || storedPremiumUuid.equals(backendUuid));
    }

    private void synchronizePremiumUuidCacheBestEffort(String username, UUID premiumUuid) {
        try {
            if (!premiumUuidDao.saveOrUpdateStrict(premiumUuid, username)) {
                logger.warn(PREMIUM_MARKER,
                        "PREMIUM_UUIDS cache did not accept verified profile for {}; AUTH remains authoritative",
                        username);
            }
        } catch (SQLException | RuntimeException e) {
            logger.warn(PREMIUM_MARKER,
                    "Could not refresh PREMIUM_UUIDS cache for {}; AUTH/verified handshake remain authoritative",
                    username);
            if (logger.isDebugEnabled()) {
                logger.debug(PREMIUM_MARKER, "PREMIUM_UUIDS refresh failure details for {}", username, e);
            }
        }
    }

    private static UUID parseUuid(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    private CompletableFuture<DbResult<RegisteredPlayer>> lookupPlayer(String nickname, boolean runtimeDetection) {
        String normalizedNickname = normalizeNickname(nickname);
        CompletableFuture<DbResult<RegisteredPlayer>> earlyExit = validateLookupPreconditions(normalizedNickname);
        if (earlyExit != null) {
            return earlyExit;
        }

        return CompletableFuture.supplyAsync(() -> performPlayerLookup(normalizedNickname, nickname, runtimeDetection), dbExecutor);
    }

    private <T> CompletableFuture<DbResult<T>> validateLookupPreconditions(String normalizedNickname) {
        if (normalizedNickname == null) {
            return CompletableFuture.completedFuture(DbResult.success(null));
        }
        DbResult<T> executorState = checkExecutorState();
        if (executorState != null) {
            return CompletableFuture.completedFuture(executorState);
        }
        return null;
    }

    private String normalizeNickname(String nickname) {
        if (nickname == null || nickname.isBlank()) {
            return null;
        }
        return nickname.toLowerCase(Locale.ROOT);
    }

    private <T> DbResult<T> checkExecutorState() {
        if (dbExecutor.isShutdown()) {
            return DbResult.databaseError(messages.get(DATABASE_ERROR) + EXECUTOR_SHUTTING_DOWN);
        }
        return null;
    }

    private DbResult<RegisteredPlayer> performPlayerLookup(String normalizedNickname, String originalNickname, boolean runtimeDetection) {
        DbResult<RegisteredPlayer> cacheResult = checkCacheSafe(normalizedNickname);
        
        if (isCacheResultUsable(cacheResult, normalizedNickname, runtimeDetection)) {
            return cacheResult;
        }

        if (runtimeDetection && logger.isDebugEnabled()) {
            logger.debug(CACHE_MARKER, "Runtime detection - cache MISS: {}", normalizedNickname);
        }

        DbResult<Void> connectionResult = validateDatabaseConnection();
        if (connectionResult.isDatabaseError()) {
            return DbResult.databaseError(connectionResult.getErrorMessage());
        }

        return queryAndCachePlayer(normalizedNickname, originalNickname, runtimeDetection);
    }

    private boolean isCacheResultUsable(DbResult<RegisteredPlayer> cacheResult, String normalizedNickname, boolean runtimeDetection) {
        if (cacheResult.isDatabaseError() || cacheResult.getValue() != null) {
            if (runtimeDetection && cacheResult.getValue() != null && logger.isDebugEnabled()) {
                logger.debug(CACHE_MARKER, "Runtime detection - cache HIT: {}", normalizedNickname);
            }
            return true;
        }
        return false;
    }

    private DbResult<RegisteredPlayer> queryAndCachePlayer(String normalizedNickname, String originalNickname, boolean runtimeDetection) {
        try {
            RegisteredPlayer player = jdbcAuthDao.findPlayerByLowercaseNickname(normalizedNickname);
            if (player == null) {
                logPlayerNotFound(normalizedNickname);
                return DbResult.success(null);
            }
            cacheAndLogLookup(normalizedNickname, originalNickname, runtimeDetection, player);
            return DbResult.success(player);
        } catch (SQLException e) {
            return handleDatabaseError(normalizedNickname, e);
        }
    }

    private void cacheAndLogLookup(String normalizedNickname, String originalNickname,
                                    boolean runtimeDetection, RegisteredPlayer player) {
        if (!player.getLowercaseNickname().equals(normalizedNickname)) {
            if (logger.isWarnEnabled()) {
                logger.warn(CACHE_MARKER, "Database inconsistency for {} - expected {}, found {}",
                        normalizedNickname, normalizedNickname, player.getLowercaseNickname());
            }
            return;
        }
        playerCache.put(normalizedNickname, player);
        if (runtimeDetection) {
            logRuntimeDetection(originalNickname, isPlayerPremiumRuntime(player), player.getHash());
        } else if (logger.isDebugEnabled()) {
            logger.debug(CACHE_MARKER, "Cache MISS -> DB HIT dla gracza: {}", normalizedNickname);
        }
    }

    private boolean isCacheCorrupted(RegisteredPlayer cached, String normalizedNickname) {
        return !cached.getLowercaseNickname().equals(normalizedNickname);
    }

    private void handleCacheCorruption(String normalizedNickname) {
        playerCache.invalidate(normalizedNickname);
        if (logger.isWarnEnabled()) {
            logger.warn(CACHE_MARKER, "Cache corruption detected for {} - removing invalid entry", normalizedNickname);
        }
    }

    private void logCacheHit(String normalizedNickname) {
        if (logger.isDebugEnabled()) {
            logger.debug(CACHE_MARKER, "Cache HIT dla gracza: {}", normalizedNickname);
        }
    }

    private void logPlayerNotFound(String normalizedNickname) {
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "Player not found: {}", normalizedNickname);
        }
    }

    private DbResult<RegisteredPlayer> handleDatabaseError(String normalizedNickname, SQLException e) {
        logDatabaseOperationFailure("player lookup", normalizedNickname, e);
        return genericDatabaseErrorResult();
    }

    private String genericDatabaseErrorMessage() {
        return messages.get(DATABASE_ERROR);
    }

    private <T> DbResult<T> genericDatabaseErrorResult() {
        return DbResult.databaseError(genericDatabaseErrorMessage());
    }

    private void logDatabaseOperationFailure(String operation, String identifier, Throwable throwable) {
        failureLogger.log(operation, identifier, throwable);
    }

    /**
     * Zapisuje lub aktualizuje gracza w bazie danych z użyciem natywnego JDBC.
     * The authorization entry of the saved player is dropped, so the next action re-reads the row.
     */
    public CompletableFuture<DbResult<Boolean>> savePlayer(RegisteredPlayer player) {
        return submitPlayerSave(player, true);
    }

    /**
     * Saves the player row and keeps the current authorization entry.
     * <p>
     * For writers that only touch fields absent from
     * {@link net.rafalohaki.veloauth.model.CachedAuthUser}, for example the TOTP token: dropping
     * the authorized entry would force an already authenticated player back through {@code /login}.
     * The player data cache is refreshed either way.
     */
    public CompletableFuture<DbResult<Boolean>> savePlayerKeepingSession(RegisteredPlayer player) {
        return submitPlayerSave(player, false);
    }

    private CompletableFuture<DbResult<Boolean>> submitPlayerSave(
            RegisteredPlayer player, boolean invalidateAuthorization) {
        if (player == null) {
            return CompletableFuture.completedFuture(DbResult.success(false));
        }

        return submitConnectedTask(() -> executePlayerSave(player, invalidateAuthorization));
    }

    /**
     * Persists only the login timestamp and IP of an existing row.
     * <p>
     * Used by the login flow instead of {@link #savePlayer(RegisteredPlayer)} so a stale cached
     * row can neither overwrite a concurrently changed password/TOTP token nor re-insert an
     * account deleted on another proxy. A {@code false} value means the row no longer exists.
     */
    public CompletableFuture<DbResult<Boolean>> updateLoginData(RegisteredPlayer player) {
        if (player == null) {
            return CompletableFuture.completedFuture(DbResult.success(false));
        }

        return submitConnectedTask(() -> executeTargetedWrite(
                "login data update", player, jdbcAuthDao::updateLoginData));
    }

    /**
     * Marks an existing row as in nickname conflict with a targeted update: the cached row is
     * never written back wholesale and a deleted account is never re-created.
     *
     * @return {@code true} when a row was updated, {@code false} when the account no longer exists
     */
    public CompletableFuture<DbResult<Boolean>> markNicknameConflict(RegisteredPlayer player) {
        return submitConnectedTask(() -> executeTargetedWrite(
                "nickname conflict mark", player, jdbcAuthDao::markNicknameConflict));
    }

    /**
     * Atomically creates a registration while preserving any existing nickname owner.
     * The general {@link #savePlayer(RegisteredPlayer)} upsert remains available for
     * authenticated account updates and migrations.
     *
     * @return {@code true} when created, {@code false} when the nickname already exists
     */
    public CompletableFuture<DbResult<Boolean>> registerPlayerIfAbsent(RegisteredPlayer player) {
        if (player == null) {
            return CompletableFuture.completedFuture(DbResult.success(false));
        }

        RegistrationCommitPermit permit = new RegistrationCommitPermit();
        return registerPlayerIfAbsent(player, permit).thenApply(result -> {
            if (result.isDatabaseError()) {
                return DbResult.databaseError(result.getErrorMessage());
            }
            RegistrationResult outcome = result.getValue();
            if (outcome == RegistrationResult.COMMIT_UNKNOWN) {
                return genericDatabaseErrorResult();
            }
            return DbResult.success(outcome == RegistrationResult.CREATED);
        });
    }

    /**
     * Creates a registration using a timeout-aware commit permit shared with the command layer.
     * The permit linearizes timeout cancellation against the database commit boundary: either the
     * timeout cancels before commit, or the transaction owns the right to finish committing.
     */
    public CompletableFuture<DbResult<RegistrationResult>> registerPlayerIfAbsent(
            RegisteredPlayer player, RegistrationCommitPermit permit) {
        Objects.requireNonNull(permit, "permit must not be null");
        if (player == null) {
            return CompletableFuture.completedFuture(DbResult.success(RegistrationResult.CANCELLED));
        }

        return submitConnectedTask(() -> executePlayerRegistration(player, permit));
    }

    private DbResult<Void> validateDatabaseConnection() {
        if (!connected) {
            if (logger.isWarnEnabled()) {
                logger.warn(DB_MARKER, DATABASE_NOT_CONNECTED);
            }
            return DbResult.databaseError(DATABASE_NOT_CONNECTED);
        }
        return DbResult.success(null);
    }

    private DbResult<Boolean> executePlayerSave(
            RegisteredPlayer player, boolean invalidateAuthorization) {
        try {
            boolean success = jdbcAuthDao.upsertPlayer(player);
            if (success) {
                playerCache.put(player.getLowercaseNickname(), player);
                logger.debug(DB_MARKER, "Saved player (upsert): {}", player.getNickname());

                if (invalidateAuthorization) {
                    notifyAuthCacheOfUpdate(player);
                }
            }
            return DbResult.success(success);
        } catch (SQLException e) {
            logDatabaseOperationFailure("player save", player.getNickname(), e);
            return genericDatabaseErrorResult();
        }
    }

    /** One column-scoped write on an existing AUTH row; it never inserts. */
    @FunctionalInterface
    private interface TargetedWrite {
        boolean execute(RegisteredPlayer player) throws SQLException;
    }

    private DbResult<Boolean> executeTargetedWrite(
            String operation, RegisteredPlayer player, TargetedWrite write) {
        try {
            return DbResult.success(write.execute(player));
        } catch (SQLException e) {
            logDatabaseOperationFailure(operation, player.getNickname(), e);
            return genericDatabaseErrorResult();
        }
    }

    private DbResult<RegistrationResult> executePlayerRegistration(
            RegisteredPlayer player, RegistrationCommitPermit permit) {
        try {
            RegistrationResult outcome = jdbcAuthDao.insertPlayerIfAbsent(player, permit);
            if (outcome == RegistrationResult.COMMIT_UNKNOWN) {
                logger.error(DB_MARKER,
                        "Registration commit outcome is unknown for {}", player.getNickname());
            }
            publishCreatedRegistration(player, outcome);
            return DbResult.success(outcome);
        } catch (SQLException e) {
            permit.markFailed();
            RegistrationResult resolvedOutcome = permit.resolvedResult();
            if (resolvedOutcome != null) {
                publishCreatedRegistration(player, resolvedOutcome);
                return DbResult.success(resolvedOutcome);
            }
            logDatabaseOperationFailure("player registration", player.getNickname(), e);
            return genericDatabaseErrorResult();
        }
    }

    private void publishCreatedRegistration(
            RegisteredPlayer player, RegistrationResult outcome) {
        if (outcome != RegistrationResult.CREATED) {
            return;
        }
        playerCache.put(player.getLowercaseNickname(), player);
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "Registered new player: {}", player.getNickname());
        }
    }
    
    private void notifyAuthCacheOfUpdate(RegisteredPlayer player) {
        net.rafalohaki.veloauth.cache.AuthCache cache = resolveAuthCacheForUpdate();
        if (cache == null) {
            return;
        }

        invalidateAuthCachePlayerData(cache, player);
    }

    private net.rafalohaki.veloauth.cache.AuthCache resolveAuthCacheForUpdate() {
        return authCache;
    }

    private void invalidateAuthCachePlayerData(net.rafalohaki.veloauth.cache.AuthCache authCache,
                                               RegisteredPlayer player) {
        UUID playerUuid = player.getUuidAsUUID();
        if (playerUuid == null) {
            logger.warn(DB_MARKER, "Cannot invalidate authorization of {} without a valid UUID: {}",
                    player.getNickname(), player.getUuid());
            return;
        }
        try {
            authCache.invalidatePlayerData(playerUuid);
            logger.debug(DB_MARKER, "Notified AuthCache of update for player: {} (UUID: {})",
                    player.getNickname(), playerUuid);
        } catch (RuntimeException e) {
            logger.error(DB_MARKER, "Error notifying AuthCache of player update: {}",
                    player.getNickname(), e);
        }
    }

    /**
     * Usuwa gracza z bazy danych i odświeża cache.
     */
    public CompletableFuture<DbResult<Boolean>> deletePlayer(String nickname) {
        String normalizedNickname = normalizeNickname(nickname);
        if (normalizedNickname == null) {
            return CompletableFuture.completedFuture(DbResult.success(false));
        }

        return submitConnectedTask(() -> executePlayerDelete(normalizedNickname));
    }

    /**
     * Counts registrations from a specific IP address.
     */
    public CompletableFuture<Long> countRegistrationsByIp(String ip) {
        return countRegistrationsByIpResult(ip).thenApply(result -> {
            if (result.isDatabaseError()) {
                if (logger.isWarnEnabled()) {
                    logger.warn(DB_MARKER, "Fail-secure IP registration count fallback for {}", ip);
                }
                return FAIL_SECURE_IP_REGISTRATION_COUNT;
            }
            Long value = result.getValue();
            return value == null ? 0L : value;
        });
    }

    public CompletableFuture<DbResult<Long>> countRegistrationsByIpResult(String ip) {
        if (ip == null || ip.isBlank()) {
            return CompletableFuture.completedFuture(DbResult.success(0L));
        }
        return submitConnectedTask(() -> executeRegistrationCount(ip));
    }

    private DbResult<Long> executeRegistrationCount(String ip) {
        try {
            return DbResult.success(jdbcAuthDao.countRegistrationsByIp(ip));
        } catch (SQLException e) {
            logDatabaseOperationFailure("count registrations by IP", ip, e);
            return genericDatabaseErrorResult();
        }
    }

    private <T> CompletableFuture<DbResult<T>> submitConnectedTask(Supplier<DbResult<T>> task) {
        DbResult<T> executorState = checkExecutorState();
        if (executorState != null) {
            return CompletableFuture.completedFuture(executorState);
        }

        return CompletableFuture.supplyAsync(() -> {
            DbResult<Void> connectionResult = validateDatabaseConnection();
            if (connectionResult.isDatabaseError()) {
                return DbResult.databaseError(connectionResult.getErrorMessage());
            }

            return task.get();
        }, dbExecutor);
    }

    private DbResult<Boolean> executePlayerDelete(String lowercaseNickname) {
        try {
            boolean deleted = jdbcAuthDao.deletePlayer(lowercaseNickname);
            playerCache.invalidate(lowercaseNickname);

            if (deleted) {
                if (logger.isDebugEnabled()) {
                    logger.debug(DB_MARKER, "Deleted player: {}", lowercaseNickname);
                }
                return DbResult.success(true);
            }

            if (logger.isDebugEnabled()) {
                logger.debug(DB_MARKER, "Player not found for deletion: {}", lowercaseNickname);
            }
            return DbResult.success(false);
        } catch (SQLException e) {
            logDatabaseOperationFailure("player delete", lowercaseNickname, e);
            return genericDatabaseErrorResult();
        }
    }

    /**
     * Checks premium status with AUTH as the source of truth and PREMIUM_UUIDS as
     * a secondary cache for verified profiles without an AUTH row.
     */
    public CompletableFuture<DbResult<Boolean>> isPremium(String username) {
        if (username == null || username.isBlank()) {
            return CompletableFuture.completedFuture(DbResult.success(false));
        }

        return submitConnectedTask(() -> {
            try {
                String normalizedNickname = normalizeNickname(username);
                RegisteredPlayer authPlayer = jdbcAuthDao.findPlayerByLowercaseNickname(normalizedNickname);
                if (authPlayer != null) {
                    return authoritativePremiumStatus(username, authPlayer);
                }

                boolean premium = premiumUuidDao.findByNicknameStrict(username).isPresent();
                if (logger.isDebugEnabled()) {
                    logger.debug(DB_MARKER, "Premium status from PREMIUM_UUIDS fallback for {}: {}",
                            username, premium);
                }
                return DbResult.success(premium);
            } catch (SQLException | RuntimeException e) {
                logDatabaseOperationFailure("premium status check", username, e);
                return genericDatabaseErrorResult();
            }
        });
    }

    private DbResult<Boolean> authoritativePremiumStatus(String username, RegisteredPlayer authPlayer) {
        boolean premium = isPlayerPremiumRuntime(authPlayer);
        UUID authPremiumUuid = premium ? parseUuid(authPlayer.getPremiumUuid()) : null;
        if (authPremiumUuid != null) {
            synchronizePremiumUuidCacheBestEffort(username, authPremiumUuid);
        }
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER,
                    "Premium status from authoritative AUTH for {}: {}",
                    username, premium);
        }
        return DbResult.success(premium);
    }

    // ===== Cache Operations =====

    public void clearCache() {
        playerCache.invalidateAll();
        if (logger.isDebugEnabled()) {
            logger.debug(CACHE_MARKER, "Cache graczy wyczyszczony");
        }
    }

    public int getCacheSize() {
        return (int) playerCache.estimatedSize();
    }

    private DbResult<RegisteredPlayer> checkCacheSafe(String normalizedNickname) {
        RegisteredPlayer cached = playerCache.getIfPresent(normalizedNickname);
        
        if (cached == null) {
            return DbResult.success(null);
        }
        
        if (isCacheCorrupted(cached, normalizedNickname)) {
            handleCacheCorruption(normalizedNickname);
            return DbResult.success(null);
        }
        
        logCacheHit(normalizedNickname);
        return DbResult.success(cached);
    }

    // ===== Accessors =====

    /**
     * Indicates whether the database pool is initialized and the manager has not been shut down.
     * <p>
     * Admin commands gate on this method so they do not falsely report "database not connected"
     * after initialization and before the first scheduled health-check retry.
     */
    public boolean isConnected() {
        return connected;
    }

    public DatabaseConfig getConfig() {
        return config;
    }

    public PremiumUuidDao getPremiumUuidDao() {
        return premiumUuidDao;
    }

    public AuditLogDao getAuditLogDao() {
        return auditLogDao;
    }

    public SchemaVersionDao getSchemaVersionDao() {
        return schemaVersionDao;
    }

    /**
     * Saves or updates a premium UUID entry in the PREMIUM_UUIDS table.
     * Keeps PREMIUM_UUIDS in sync with AUTH.PREMIUMUUID field.
     *
     * @param username    player nickname
     * @param premiumUuid player's premium UUID
     * @return future resolving to true if saved successfully
     */
    public CompletableFuture<DbResult<Boolean>> savePremiumUuid(String username, UUID premiumUuid) {
        if (username == null || username.isBlank() || premiumUuid == null) {
            return CompletableFuture.completedFuture(DbResult.success(false));
        }

        return submitConnectedTask(() -> {
            try {
                boolean success = premiumUuidDao.saveOrUpdateStrict(premiumUuid, username);
                if (logger.isDebugEnabled()) {
                    logger.debug(DB_MARKER, "Synced PREMIUM_UUIDS for {}: {} (success={})",
                            username, premiumUuid, success);
                }
                return DbResult.success(success);
            } catch (SQLException | RuntimeException e) {
                logDatabaseOperationFailure("premium UUID sync", username, e);
                return genericDatabaseErrorResult();
            }
        });
    }
    
    public void setAuthCacheReference(net.rafalohaki.veloauth.cache.AuthCache authCache) {
        if (authCache != null) {
            this.authCache = authCache;
            if (logger.isDebugEnabled()) {
                logger.debug(DB_MARKER, "AuthCache reference set for cache invalidation coordination");
            }
        }
    }

    // ===== Statistics Queries =====

    public CompletableFuture<Integer> getTotalNonPremiumAccounts() {
        return statisticsQueryService.getTotalNonPremiumAccounts();
    }

    public CompletableFuture<Integer> getTotalRegisteredAccounts() {
        return statisticsQueryService.getTotalRegisteredAccounts();
    }

    public CompletableFuture<Integer> getTotalPremiumAccounts() {
        return statisticsQueryService.getTotalPremiumAccounts();
    }

    // ===== Runtime Detection =====

    public boolean isPlayerPremiumRuntime(RegisteredPlayer player) {
        if (player == null) {
            return false;
        }

        // Primary: premiumUuid is the authoritative premium marker (set only by
        // reconcileVerifiedPremiumProfile after Mojang verification, never by offline auth).
        String premiumUuid = player.getPremiumUuid();
        if (premiumUuid != null && !premiumUuid.isEmpty()) {
            return true;
        }

        // Fallback: LimboAuth compatibility — premium players have null/empty hash.
        // Keeps isPlayerPremiumRuntime consistent with getTotalPremiumAccounts() SQL:
        //   PREMIUMUUID IS NOT NULL OR HASH IS NULL OR HASH = ''
        String hash = player.getHash();
        return hash == null || hash.isEmpty();
    }

    private void logRuntimeDetection(String nickname, boolean isPremium, String hash) {
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "[RUNTIME DETECTION] {} -> {} (hash empty: {})", 
                       nickname, isPremium ? "PREMIUM" : "OFFLINE", 
                       hash == null || hash.isEmpty());
        }
    }

    // ===== Conflict Mode =====

    public CompletableFuture<List<RegisteredPlayer>> findPlayersInConflictMode() {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return jdbcAuthDao.findAllPlayersInConflictMode();
            } catch (SQLException e) {
                logger.error(DB_MARKER, "Database error while finding players in conflict mode", e);
                return List.of();
            }
        }, dbExecutor);
    }

    /**
     * Result of binding a Mojang-verified identity to the UUID exposed downstream.
     *
     * @param backendUuid UUID Velocity should expose to backend servers
     * @param verifiedPremiumUuid UUID verified by Mojang for this connection
     * @param legacyUuidPreserved whether backendUuid intentionally comes from legacy AUTH.UUID
     */
    public record PremiumProfileBinding(UUID backendUuid, UUID verifiedPremiumUuid,
                                        boolean legacyUuidPreserved) {
        public PremiumProfileBinding {
            Objects.requireNonNull(backendUuid, "backendUuid must not be null");
            Objects.requireNonNull(verifiedPremiumUuid, "verifiedPremiumUuid must not be null");
            if (!legacyUuidPreserved && !backendUuid.equals(verifiedPremiumUuid)) {
                throw new IllegalArgumentException(
                        "Non-legacy backend UUID must equal the verified premium UUID");
            }
        }

        public static PremiumProfileBinding standard(UUID verifiedPremiumUuid) {
            return new PremiumProfileBinding(verifiedPremiumUuid, verifiedPremiumUuid, false);
        }
    }

    /** Terminal result of the insert-only registration transaction. */
    public enum RegistrationResult {
        CREATED,
        DUPLICATE,
        CANCELLED,
        COMMIT_UNKNOWN
    }

    /** Player-message decision when the command deadline races the transaction. */
    public enum RegistrationTimeoutDisposition {
        CANCELLED_BEFORE_COMMIT,
        COMMIT_IN_PROGRESS,
        COMMIT_COMPLETED,
        COMMIT_UNKNOWN,
        NO_ACTION
    }

    /**
     * Single-use linearization permit shared by the registration command and JDBC transaction.
     * A timeout may cancel only while the state is {@code PRE_COMMIT}; the DAO atomically claims
     * {@code COMMITTING} immediately before {@link java.sql.Connection#commit()}.
     */
    public static final class RegistrationCommitPermit {
        private final AtomicReference<RegistrationCommitState> state =
                new AtomicReference<>(RegistrationCommitState.PRE_COMMIT);
        private final AtomicBoolean timeoutObserved = new AtomicBoolean(false);
        private final AtomicBoolean commitUnknownMessageClaimed = new AtomicBoolean(false);

        public RegistrationTimeoutDisposition onTimeout() {
            if (!timeoutObserved.compareAndSet(false, true)) {
                return RegistrationTimeoutDisposition.NO_ACTION;
            }
            if (state.compareAndSet(
                    RegistrationCommitState.PRE_COMMIT,
                    RegistrationCommitState.CANCELLED)) {
                return RegistrationTimeoutDisposition.CANCELLED_BEFORE_COMMIT;
            }
            return switch (state.get()) {
                case COMMITTING -> RegistrationTimeoutDisposition.COMMIT_IN_PROGRESS;
                case COMMITTED -> RegistrationTimeoutDisposition.COMMIT_COMPLETED;
                case COMMIT_UNKNOWN -> RegistrationTimeoutDisposition.COMMIT_UNKNOWN;
                case PRE_COMMIT, CANCELLED, COMPLETED_WITHOUT_COMMIT, DUPLICATE, FAILED ->
                        RegistrationTimeoutDisposition.NO_ACTION;
            };
        }

        /**
         * Claims an early terminal command decision that will never reach JDBC commit.
         * This CAS shares the timeout linearization point, so exactly one side may publish its
         * player-facing outcome.
         */
        public boolean tryCompleteWithoutCommit() {
            return state.compareAndSet(
                    RegistrationCommitState.PRE_COMMIT,
                    RegistrationCommitState.COMPLETED_WITHOUT_COMMIT);
        }

        public boolean tryBeginCommit() {
            return state.compareAndSet(
                    RegistrationCommitState.PRE_COMMIT,
                    RegistrationCommitState.COMMITTING);
        }

        public boolean isCancelled() {
            return state.get() == RegistrationCommitState.CANCELLED;
        }

        public boolean claimCommitUnknownMessage() {
            return commitUnknownMessageClaimed.compareAndSet(false, true);
        }

        void markCommitted() {
            transitionFromCommitting(RegistrationCommitState.COMMITTED);
        }

        void markCommitUnknown() {
            transitionFromCommitting(RegistrationCommitState.COMMIT_UNKNOWN);
        }

        RegistrationResult resolveDuplicateAfterRollback() {
            if (state.compareAndSet(
                    RegistrationCommitState.PRE_COMMIT,
                    RegistrationCommitState.DUPLICATE)) {
                return RegistrationResult.DUPLICATE;
            }
            if (state.get() == RegistrationCommitState.CANCELLED) {
                return RegistrationResult.CANCELLED;
            }
            throw new IllegalStateException(
                    "Registration duplicate outcome raced an unexpected permit state");
        }

        void markFailed() {
            state.compareAndSet(
                    RegistrationCommitState.PRE_COMMIT,
                    RegistrationCommitState.FAILED);
        }

        private void transitionFromCommitting(RegistrationCommitState terminalState) {
            if (!state.compareAndSet(RegistrationCommitState.COMMITTING, terminalState)) {
                throw new IllegalStateException(
                        "Registration commit permit left COMMITTING unexpectedly");
            }
        }

        private RegistrationResult resolvedResult() {
            return switch (state.get()) {
                case COMMITTED -> RegistrationResult.CREATED;
                case COMMIT_UNKNOWN -> RegistrationResult.COMMIT_UNKNOWN;
                case DUPLICATE -> RegistrationResult.DUPLICATE;
                case CANCELLED -> RegistrationResult.CANCELLED;
                case PRE_COMMIT, COMPLETED_WITHOUT_COMMIT, COMMITTING, FAILED -> null;
            };
        }
    }

    private enum RegistrationCommitState {
        PRE_COMMIT,
        CANCELLED,
        COMPLETED_WITHOUT_COMMIT,
        COMMITTING,
        COMMITTED,
        COMMIT_UNKNOWN,
        DUPLICATE,
        FAILED
    }

    /**
     * Result wrapper for database operations that distinguishes between
     * "not found" and "database error" states for fail-secure behavior.
     *
     * @param <T> the type of value returned by the database operation
     */
    public static final class DbResult<T> {
        private final T value;
        private final boolean isDatabaseError;
        private final String errorMessage;

        private DbResult(T value, boolean isDatabaseError, String errorMessage) {
            this.value = value;
            this.isDatabaseError = isDatabaseError;
            this.errorMessage = errorMessage;
        }

        public static <T> DbResult<T> success(T value) {
            return new DbResult<>(value, false, null);
        }

        public static <T> DbResult<T> databaseError(String errorMessage) {
            return new DbResult<>(null, true, errorMessage);
        }

        @javax.annotation.Nullable
        public T getValue() {
            return value;
        }

        @javax.annotation.Nonnull
        public boolean isDatabaseError() {
            return isDatabaseError;
        }

        @javax.annotation.Nullable
        public String getErrorMessage() {
            return errorMessage;
        }

        public boolean isSuccess() {
            return !isDatabaseError;
        }
    }
}
