package net.rafalohaki.veloauth.database;

import com.github.benmanes.caffeine.cache.Cache;
import com.j256.ormlite.dao.Dao;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Binds a Mojang-verified premium identity to its AUTH row and keeps the disposable
 * PREMIUM_UUIDS cache in sync; writes use the manager's saver and ORM transaction lock.
 */
final class PremiumProfileReconciler {

    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");
    private static final String DATABASE_ERROR = "database.error";

    @FunctionalInterface
    interface TransactionRunner {
        <T> T inTransaction(Callable<T> task) throws SQLException;
    }

    @FunctionalInterface
    interface PlayerSaver {
        DatabaseManager.DbResult<Boolean> save(RegisteredPlayer player, boolean invalidateAuthorization);
    }

    /** Late-bound DAO handles: the manager replaces its DAOs after the connection opens and in tests. */
    record DaoAccess(Supplier<JdbcAuthDao> auth,
                     Supplier<Dao<RegisteredPlayer, String>> players,
                     Supplier<PremiumUuidDao> premium) {
    }

    /** Message source, logger and failure reporter used while reconciling a premium profile. */
    record Reporting(Messages messages, Logger logger, DatabaseFailureLogger failureLogger) {
    }

    private final DaoAccess daos;
    private final Cache<String, RegisteredPlayer> playerCache;
    private final TransactionRunner transactions;
    private final PlayerSaver playerSaver;
    private final Predicate<RegisteredPlayer> premiumDetector;
    private final Messages messages;
    private final Logger logger;
    private final DatabaseFailureLogger failureLogger;

    PremiumProfileReconciler(DaoAccess daos,
                             Cache<String, RegisteredPlayer> playerCache,
                             TransactionRunner transactions,
                             PlayerSaver playerSaver,
                             Predicate<RegisteredPlayer> premiumDetector,
                             Reporting reporting) {
        this.daos = daos;
        this.playerCache = playerCache;
        this.transactions = transactions;
        this.playerSaver = playerSaver;
        this.premiumDetector = premiumDetector;
        this.messages = reporting.messages();
        this.logger = reporting.logger();
        this.failureLogger = reporting.failureLogger();
    }

    DatabaseManager.DbResult<DatabaseManager.PremiumProfileBinding> reconcile(
            String normalizedNickname, String username, UUID verifiedPremiumUuid) {
        try {
            RegisteredPlayer player = daos.auth().get().findPlayerByLowercaseNickname(normalizedNickname);
            if (player == null) {
                return reconcileMissingPlayer(normalizedNickname, username, verifiedPremiumUuid);
            }
            return reconcileExistingPlayer(player, username, verifiedPremiumUuid);
        } catch (SQLException | RuntimeException e) {
            failureLogger.log("verified premium profile reconciliation", username, e);
            return genericDatabaseErrorResult();
        }
    }

    private DatabaseManager.DbResult<DatabaseManager.PremiumProfileBinding> reconcileMissingPlayer(
            String normalizedNickname, String username, UUID verifiedPremiumUuid) {
        DatabaseManager.DbResult<RegisteredPlayer> migrated =
                findAndMigrateByPremiumUuid(normalizedNickname, username, verifiedPremiumUuid);
        if (migrated.isDatabaseError()) {
            return DatabaseManager.DbResult.databaseError(migrated.getErrorMessage());
        }
        RegisteredPlayer player = migrated.getValue();
        if (player == null) {
            synchronizePremiumUuidCacheBestEffort(username, verifiedPremiumUuid);
            return DatabaseManager.DbResult.success(
                    DatabaseManager.PremiumProfileBinding.standard(verifiedPremiumUuid));
        }
        return reconcileExistingPlayer(player, username, verifiedPremiumUuid);
    }

    private DatabaseManager.DbResult<RegisteredPlayer> findAndMigrateByPremiumUuid(
            String normalizedNickname, String originalNickname, UUID premiumUuid) {
        try {
            RegisteredPlayer byUuid = daos.players().get().queryForFirst(
                    daos.players().get().queryBuilder().where()
                            .eq("PREMIUMUUID", premiumUuid.toString())
                            .prepare());
            if (byUuid == null) {
                return DatabaseManager.DbResult.success(null);
            }
            String oldLowercaseNickname = byUuid.getLowercaseNickname();
            logger.info(DB_MARKER, "[NICK CHANGE] Premium player {} changed nickname: {} → {}",
                    premiumUuid, byUuid.getNickname(), originalNickname);
            transactions.inTransaction(() -> {
                // updateId() must run BEFORE setNickname(): lowercaseNickname is the @id field,
                // and update() cannot change the id (it uses id in WHERE). See Dao.updateId().
                daos.players().get().updateId(byUuid, normalizedNickname);
                byUuid.setNickname(originalNickname);
                daos.players().get().update(byUuid);
                return null;
            });
            // Cache mutations happen only after a successful commit so we never reflect
            // partial state from a rolled-back transaction.
            playerCache.invalidate(oldLowercaseNickname);
            playerCache.put(normalizedNickname, byUuid);
            DatabaseManager.logRuntimeDetection(
                    originalNickname, premiumDetector.test(byUuid), byUuid.getHash());
            return DatabaseManager.DbResult.success(byUuid);
        } catch (SQLException e) {
            if (logger.isErrorEnabled()) {
                logger.error(DB_MARKER, "Error during UUID-based player lookup for {}", premiumUuid, e);
            }
            return genericDatabaseErrorResult();
        }
    }

    private DatabaseManager.DbResult<DatabaseManager.PremiumProfileBinding> reconcileExistingPlayer(
            RegisteredPlayer player, String username, UUID verifiedPremiumUuid) {
        if (isPasswordAccountWithoutPremiumIdentity(player)) {
            // A password account whose nickname also belongs to a Mojang account: the verified
            // player is a second identity under that nickname, never the owner of this account.
            logger.info(PREMIUM_MARKER,
                    "Mojang-verified player {} joins beside the password account of the same nickname",
                    username);
            synchronizePremiumUuidCacheBestEffort(username, verifiedPremiumUuid);
            return DatabaseManager.DbResult.success(
                    DatabaseManager.PremiumProfileBinding.standard(verifiedPremiumUuid));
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
     * to it; a preserved UUID marks a migrated premium account instead. Switching premium on
     * for the account hands it to the Mojang owner of the nickname.
     */
    static boolean isPasswordAccountWithoutPremiumIdentity(RegisteredPlayer player) {
        return parseUuid(player.getPremiumUuid()) == null
                && player.hasPassword() && !player.isPreserveUuid()
                && !player.isPremiumForced();
    }

    /** Stamps the verified identity, recomputes preserve-uuid and saves only when needed. */
    private DatabaseManager.DbResult<DatabaseManager.PremiumProfileBinding> persistVerifiedBinding(
            RegisteredPlayer player, String username, UUID verifiedPremiumUuid,
            UUID backendUuid, UUID storedPremiumUuid, boolean pendingLegacyBinding) {
        boolean requiresSave = false;
        if (shouldStampPremiumUuid(storedPremiumUuid, verifiedPremiumUuid, pendingLegacyBinding)) {
            player.setPremiumUuid(verifiedPremiumUuid.toString());
            requiresSave = true;
        }
        // A password account switched to premium keeps the UUID its backend data is keyed on.
        boolean switchedFromPassword = player.isPremiumForced()
                && storedPremiumUuid == null && player.hasPassword();
        boolean preserveBackendUuid =
                (player.isPreserveUuid() || pendingLegacyBinding || switchedFromPassword)
                        && !backendUuid.equals(verifiedPremiumUuid);
        if (player.isPreserveUuid() != preserveBackendUuid) {
            player.setPreserveUuid(preserveBackendUuid);
            requiresSave = true;
        }
        // The website has settled who owns the nickname, so an earlier conflict mark is stale.
        if (player.isPremiumForced() && player.getConflictMode()) {
            player.setConflictMode(false);
            player.setConflictTimestamp(0L);
            player.setOriginalNickname(null);
            requiresSave = true;
        }
        if (!persistBindingChanges(player, requiresSave)) {
            return genericDatabaseErrorResult();
        }
        synchronizePremiumUuidCacheBestEffort(username, verifiedPremiumUuid);
        UUID exposedUuid = preserveBackendUuid ? backendUuid : verifiedPremiumUuid;
        if (preserveBackendUuid) {
            logger.warn(PREMIUM_MARKER,
                    "Preserving the historical backend UUID for {} after Mojang verification; "
                            + "AUTH.UUID remains authoritative for backend data",
                    username);
        }
        return DatabaseManager.DbResult.success(new DatabaseManager.PremiumProfileBinding(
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
        DatabaseManager.DbResult<Boolean> saveResult = playerSaver.save(player, true);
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

    void synchronizePremiumUuidCacheBestEffort(String username, UUID premiumUuid) {
        try {
            if (!daos.premium().get().saveOrUpdateStrict(premiumUuid, username)) {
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

    static UUID parseUuid(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    private <T> DatabaseManager.DbResult<T> genericDatabaseErrorResult() {
        return DatabaseManager.DbResult.databaseError(messages.get(DATABASE_ERROR));
    }
}
