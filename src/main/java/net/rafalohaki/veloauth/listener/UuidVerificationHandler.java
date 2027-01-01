package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.proxy.Player;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.auth.ConflictModeService;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.database.DatabaseManager.DbResult;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.AuthenticationErrorHandler;
import net.rafalohaki.veloauth.util.UuidUtils;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.time.Instant;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Verifies a player's UUID against the database, including PREMIUMUUID and conflict mode. */
class UuidVerificationHandler {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");

    private final DatabaseManager databaseManager;
    private final AuthCache authCache;
    private final Logger logger;
    private final Supplier<AuditLogService> auditLogServiceSupplier;
    private final ConflictModeService conflictModeService;

    UuidVerificationHandler(DatabaseManager databaseManager, AuthCache authCache, Logger logger) {
        this(databaseManager, authCache, logger, () -> null, new ConflictModeService(databaseManager, 0));
    }

    UuidVerificationHandler(DatabaseManager databaseManager, AuthCache authCache, Logger logger,
                            Supplier<AuditLogService> auditLogServiceSupplier) {
        this(databaseManager, authCache, logger, auditLogServiceSupplier,
                new ConflictModeService(databaseManager, 0));
    }

    UuidVerificationHandler(DatabaseManager databaseManager, AuthCache authCache, Logger logger,
                            Supplier<AuditLogService> auditLogServiceSupplier,
                            ConflictModeService conflictModeService) {
        this.databaseManager = databaseManager;
        this.authCache = authCache;
        this.logger = logger;
        this.auditLogServiceSupplier = auditLogServiceSupplier != null ? auditLogServiceSupplier : () -> null;
        this.conflictModeService = conflictModeService != null ? conflictModeService
                : new ConflictModeService(databaseManager, 0);
    }

    enum VerificationOutcome {
        MATCHED,
        NOT_REGISTERED,
        UUID_MISMATCH,
        DATABASE_ERROR
    }

    public java.util.concurrent.CompletableFuture<Boolean> verifyPlayerUuid(Player player) {
        return verifyPlayerUuid(player, Runnable::run);
    }

    java.util.concurrent.CompletableFuture<Boolean> verifyPlayerUuid(
            Player player, Consumer<Runnable> connectionEffectGuard) {
        return verifyPlayerUuidDetailed(player, connectionEffectGuard)
                .thenApply(outcome -> outcome == VerificationOutcome.MATCHED);
    }

    java.util.concurrent.CompletableFuture<VerificationOutcome> verifyPlayerUuidDetailed(
            Player player, Consumer<Runnable> connectionEffectGuard) {
        try {
            if (player.isOnlineMode()) {
                handlePremiumPlayer(player);
                return java.util.concurrent.CompletableFuture.completedFuture(VerificationOutcome.MATCHED);
            }
            return verifyCrackedPlayerUuidAsync(player, connectionEffectGuard);
        } catch (RuntimeException e) {
            handleVerificationError(player, e, connectionEffectGuard);
            return java.util.concurrent.CompletableFuture.completedFuture(VerificationOutcome.DATABASE_ERROR);
        }
    }

    private void handlePremiumPlayer(Player player) {
        if (logger.isDebugEnabled()) {
            logger.debug("Premium player {} - skipping UUID verification", player.getUsername());
        }
    }

    private java.util.concurrent.CompletableFuture<VerificationOutcome> verifyCrackedPlayerUuidAsync(
            Player player, Consumer<Runnable> connectionEffectGuard) {
        String username = player.getUsername();
        return databaseManager.findPlayerByNickname(username)
                .thenApply(dbResult -> {
                    if (dbResult == null || dbResult.isDatabaseError()) {
                        return handleDatabaseVerificationError(
                                player, dbResult, connectionEffectGuard);
                    }
                    return performUuidVerificationDetailed(
                            player, dbResult.getValue(), connectionEffectGuard);
                })
                .exceptionally(t -> {
                    Exception e = t instanceof Exception ex ? ex : new RuntimeException(t);
                    return handleAsyncVerificationError(player, e, connectionEffectGuard);
                });
    }

    private VerificationOutcome handleDatabaseVerificationError(
            Player player, DbResult<RegisteredPlayer> dbResult,
            Consumer<Runnable> connectionEffectGuard) {
        logger.error(SECURITY_MARKER, "[DATABASE ERROR] UUID verification failed for {}: {}",
                player.getUsername(), dbResult != null ? dbResult.getErrorMessage() : "null result");
        connectionEffectGuard.accept(() -> AuthenticationErrorHandler.handleVerificationFailure(
                player, player.getUniqueId(), authCache, logger));
        return VerificationOutcome.DATABASE_ERROR;
    }

    public boolean performUuidVerification(Player player, RegisteredPlayer dbPlayer) {
        return performUuidVerificationDetailed(player, dbPlayer, Runnable::run)
                == VerificationOutcome.MATCHED;
    }

    private VerificationOutcome performUuidVerificationDetailed(
            Player player, RegisteredPlayer dbPlayer,
            Consumer<Runnable> connectionEffectGuard) {
        if (dbPlayer == null) {
            logMissingDbPlayer(player);
            return VerificationOutcome.NOT_REGISTERED;
        }

        if (dbPlayer.getConflictMode() && conflictModeService.isActive(dbPlayer)) {
            // Conflict window still open: allow despite UUID mismatch (legitimate
            // nickname-collision resolution). uuidMatches is still computed and WARN-logged
            // so a real hijack attempt leaves a trail.
            logConflictModeActive(player, dbPlayer);
            logConflictModeUuidMismatchIfAny(player, dbPlayer);
            return VerificationOutcome.MATCHED;
        }
        if (dbPlayer.getConflictMode()) {
            // TTL expired: the conflict entry is stale. Fall through to full UUID verification
            // instead of unconditionally allowing. This bounds the relaxed-verification window
            // to conflict-mode-ttl-hours (default 7 days), closing the pre-1.3.3 hole where a
            // single conflict mark disabled UUID verification forever.
            logger.info(SECURITY_MARKER,
                    "[CONFLICT_MODE EXPIRED] Player {} conflict entry older than TTL ({}h) - performing full UUID verification",
                    player.getUsername(), conflictModeService.getConflictTtlHours());
        }

        return verifyUuidMatch(player, dbPlayer, connectionEffectGuard);
    }

    private void logMissingDbPlayer(Player player) {
        if (logger.isDebugEnabled()) {
            logger.debug("No UUID in database for player {}", player.getUsername());
        }
    }

    private void logConflictModeActive(Player player, RegisteredPlayer dbPlayer) {
        logger.info(SECURITY_MARKER,
                "[CONFLICT_MODE ACTIVE] Player {} (UUID: {}) is in conflict resolution mode - " +
                        "allowing access despite potential UUID mismatch. Conflict timestamp: {}",
                player.getUsername(),
                player.getUniqueId(),
                dbPlayer.getConflictTimestamp() > 0 ?
                        Instant.ofEpochMilli(dbPlayer.getConflictTimestamp()) : "not set");
    }

    private void logConflictModeUuidMismatchIfAny(Player player, RegisteredPlayer dbPlayer) {
        UUID playerUuid = player.getUniqueId();
        UUID storedUuid = UuidUtils.parseUuidSafely(dbPlayer.getUuid());
        UUID storedPremiumUuid = UuidUtils.parseUuidSafely(dbPlayer.getPremiumUuid());
        boolean uuidMatches = (storedUuid != null && playerUuid.equals(storedUuid))
                || (storedPremiumUuid != null && playerUuid.equals(storedPremiumUuid));
        if (uuidMatches) {
            return;
        }
        logger.warn(SECURITY_MARKER,
                "[CONFLICT_MODE] UUID mismatch for {} - player UUID: {}, stored: {}, premium: {}",
                player.getUsername(), playerUuid, storedUuid, storedPremiumUuid);
    }

    private VerificationOutcome verifyUuidMatch(
            Player player, RegisteredPlayer dbPlayer,
            Consumer<Runnable> connectionEffectGuard) {
        UUID playerUuid = player.getUniqueId();
        UUID storedUuid = UuidUtils.parseUuidSafely(dbPlayer.getUuid());
        UUID storedPremiumUuid = UuidUtils.parseUuidSafely(dbPlayer.getPremiumUuid());

        if (storedUuid != null && playerUuid.equals(storedUuid)) {
            return VerificationOutcome.MATCHED;
        }

        if (storedPremiumUuid != null && playerUuid.equals(storedPremiumUuid)) {
            if (logger.isDebugEnabled()) {
                logger.debug("UUID matched against PREMIUMUUID for player {}", player.getUsername());
            }
            return VerificationOutcome.MATCHED;
        }

        handleUuidMismatch(player, playerUuid, storedUuid, storedPremiumUuid,
                dbPlayer, connectionEffectGuard);
        return VerificationOutcome.UUID_MISMATCH;
    }

    private void handleUuidMismatch(
            Player player, UUID playerUuid, UUID storedUuid,
            UUID storedPremiumUuid, RegisteredPlayer dbPlayer,
            Consumer<Runnable> connectionEffectGuard) {
        connectionEffectGuard.accept(() -> AuthenticationErrorHandler.handleUuidMismatch(
                    new AuthenticationErrorHandler.UuidMismatchContext(
                            player, playerUuid, storedUuid, storedPremiumUuid, dbPlayer),
                    authCache, logger, auditLogServiceSupplier.get()));
    }

    private VerificationOutcome handleAsyncVerificationError(
            Player player, Exception exception, Consumer<Runnable> connectionEffectGuard) {
        connectionEffectGuard.accept(() -> AuthenticationErrorHandler.handleVerificationError(
                player, exception, authCache, logger));
        return VerificationOutcome.DATABASE_ERROR;
    }

    private void handleVerificationError(
            Player player, Exception exception, Consumer<Runnable> connectionEffectGuard) {
        connectionEffectGuard.accept(() -> AuthenticationErrorHandler.handleVerificationError(
                player, exception, authCache, logger));
    }
}
