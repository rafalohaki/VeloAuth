package net.rafalohaki.veloauth.listener;

import com.github.benmanes.caffeine.cache.Cache;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.cache.VeloAuthCaches;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.premium.PremiumResolution;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.InetAddress;
import java.time.Duration;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static java.util.Objects.requireNonNull;

/** Detects and records nickname conflicts between password and Mojang accounts, and name snipes. */
final class NicknameConflictResolver {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");
    private static final Duration CONFLICT_RECHECK_INTERVAL = Duration.ofHours(6);
    private static final int CONFLICT_RECHECK_CACHE_MAX_SIZE = 10_000;

    /** Latest namesake answer per nickname: the premium UUID, or empty when Mojang has none. */
    private final Cache<String, Optional<UUID>> namesakeChecks =
            VeloAuthCaches.writeTtl(CONFLICT_RECHECK_CACHE_MAX_SIZE, CONFLICT_RECHECK_INTERVAL);

    private final PremiumResolverService premiumResolverService;
    private final Settings settings;
    private final DatabaseManager databaseManager;
    private final Messages messages;
    private final Logger logger;

    NicknameConflictResolver(PremiumResolverService premiumResolverService,
                             Settings settings,
                             DatabaseManager databaseManager,
                             Messages messages,
                             Logger logger) {
        this.premiumResolverService = requireNonNull(premiumResolverService, "premiumResolverService");
        this.settings = requireNonNull(settings, "settings");
        this.databaseManager = requireNonNull(databaseManager, "databaseManager");
        this.messages = requireNonNull(messages, "messages");
        this.logger = requireNonNull(logger, "logger");
    }

    /**
     * Asks Mojang whether an offline AUTH row's nickname has a premium owner, at most once per
     * recheck interval. The answer is used for conflict tracking only.
     */
    CompletableFuture<Optional<UUID>> detectNicknameConflict(
            String username, InetAddress sourceAddress, RegisteredPlayer authPlayer) {
        if (!settings.isPremiumCheckEnabled()) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        String key = username.toLowerCase(Locale.ROOT);
        Optional<UUID> cached = namesakeChecks.getIfPresent(key);
        if (cached != null) { // NOSONAR - Caffeine getIfPresent returns null for an absent entry
            markNicknameConflictIfPresent(cached, authPlayer, username);
            return CompletableFuture.completedFuture(cached);
        }
        return CompletableFuture.supplyAsync(() -> sourceAddress == null
                        ? premiumResolverService.resolve(username)
                        : premiumResolverService.resolve(username, sourceAddress),
                        VirtualThreadExecutorProvider.getVirtualExecutor())
                .thenApply(resolution -> cacheConclusiveNamesake(key, username, authPlayer, resolution))
                .exceptionally(throwable -> {
                    logger.warn(SECURITY_MARKER, "Nickname conflict check failed for {}: {}",
                            username, ThrowableDescription.describe(throwable));
                    return Optional.empty();
                });
    }

    /**
     * Caches an answer only when the resolver was conclusive. UNKNOWN says nothing about the
     * nickname, so caching it would keep a signed-key client on the password flow after recovery.
     */
    private Optional<UUID> cacheConclusiveNamesake(
            String key, String username, RegisteredPlayer authPlayer, PremiumResolution resolution) {
        Optional<UUID> namesake;
        if (resolution != null && resolution.isPremium() && resolution.uuid() != null) {
            namesake = Optional.of(resolution.uuid());
        } else if (resolution != null && resolution.isOffline()) {
            namesake = Optional.empty();
        } else {
            logInconclusiveNamesake(username, resolution);
            return Optional.empty();
        }
        return storeAndMarkNamesake(key, namesake, authPlayer, username);
    }

    private void logInconclusiveNamesake(String username, PremiumResolution resolution) {
        if (logger.isDebugEnabled()) {
            logger.debug(SECURITY_MARKER,
                    "Nickname conflict check for {} was inconclusive ({}: {}) - not cached",
                    username,
                    resolution == null ? "no resolution" : resolution.status(),
                    resolution == null ? "resolver returned nothing" : resolution.message());
        }
    }

    private Optional<UUID> storeAndMarkNamesake(
            String key, Optional<UUID> namesake, RegisteredPlayer authPlayer, String username) {
        namesakeChecks.put(key, namesake);
        markNicknameConflictIfPresent(namesake, authPlayer, username);
        return namesake;
    }

    private void markNicknameConflictIfPresent(
            Optional<UUID> namesake, RegisteredPlayer authPlayer, String username) {
        if (namesake.isEmpty()) {
            return;
        }
        // The row's own Mojang identity is not a conflict; only a different UUID shares the nick.
        if (namesake.get().equals(PremiumUuidBinding.parse(authPlayer, logger))) {
            return;
        }
        markNicknameConflict(authPlayer, username);
    }

    boolean isNicknameConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                               boolean existingIsPremium, UUID currentPremiumUuid) {
        if (hasBasicNicknameConflict(existingPlayer, isPremium, existingIsPremium)) {
            return true;
        }
        return isNameSnipeConflict(existingPlayer, isPremium, existingIsPremium, currentPremiumUuid);
    }

    private static boolean hasBasicNicknameConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                                                    boolean existingIsPremium) {
        return (isPremium && !existingIsPremium) || (!isPremium && existingPlayer.getConflictMode());
    }

    private boolean isNameSnipeConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                                        boolean existingIsPremium, UUID currentPremiumUuid) {
        if (!isPremium || !existingIsPremium || currentPremiumUuid == null) {
            return false;
        }
        String dbUuidStr = existingPlayer.getPremiumUuid();
        if (dbUuidStr == null || dbUuidStr.isBlank()) {
            return false;
        }
        try {
            UUID dbUuid = UUID.fromString(dbUuidStr);
            if (!dbUuid.equals(currentPremiumUuid)) {
                logger.warn("[SECURITY] Name snipe detected for {}: DB UUID={}, Current UUID={}",
                        existingPlayer.getNickname(), dbUuid, currentPremiumUuid);
                return true;
            }
            return false;
        } catch (IllegalArgumentException _) {
            logger.error("[SECURITY] Invalid UUID in database for {}: {}",
                    existingPlayer.getNickname(), dbUuidStr);
            return true;
        }
    }

    /** Flags the password account of a shared nickname; idempotent, targeted write, never re-created. */
    void markNicknameConflict(RegisteredPlayer existingPlayer, String username) {
        if (existingPlayer.getConflictMode()) {
            return;
        }
        existingPlayer.setConflictMode(true);
        existingPlayer.setConflictTimestamp(System.currentTimeMillis());
        existingPlayer.setOriginalNickname(existingPlayer.getNickname());
        databaseManager.markNicknameConflict(existingPlayer)
                .exceptionally(throwable -> {
                    logger.error(SECURITY_MARKER, "[NICKNAME CONFLICT] Failed to save conflict state for {}: {}",
                            username, throwable.getMessage());
                    return null;
                })
                .thenAccept(result -> retryConflictSaveIfNeeded(result, existingPlayer, username));
        logger.info("[NICKNAME CONFLICT] Premium player {} detected conflict with offline account", username);
    }

    /** One retry after a DB error; marking is best-effort and the listener proceeds without it. */
    private void retryConflictSaveIfNeeded(DatabaseManager.DbResult<Boolean> result,
                                           RegisteredPlayer existingPlayer, String username) {
        if (result == null || !result.isDatabaseError()) {
            return;
        }
        logger.error(SECURITY_MARKER,
                "[NICKNAME CONFLICT] Failed to save conflict state for {} — retrying once", username);
        databaseManager.markNicknameConflict(existingPlayer)
                .thenAccept(retryResult -> {
                    if (retryResult != null && retryResult.isDatabaseError()) {
                        logger.error(SECURITY_MARKER,
                                "[NICKNAME CONFLICT] Retry also failed for {}", username);
                    }
                });
    }

    void handleNicknameConflict(PreLoginEvent event, RegisteredPlayer existingPlayer,
                                boolean isPremium, UUID currentPremiumUuid) {
        String username = event.getUsername();
        if (shouldDenyNameSnipe(existingPlayer, isPremium, currentPremiumUuid)) {
            denyNameSnipe(event, username, existingPlayer, currentPremiumUuid);
            return;
        }
        if (isPremium && !hasPremiumUuid(existingPlayer)) {
            markNicknameConflict(existingPlayer, username);
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            return;
        }
        if (!isPremium && existingPlayer.getConflictMode()) {
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            logger.debug("[NICKNAME CONFLICT] Offline player {} accessing conflicted account", username);
        }
    }

    private static boolean shouldDenyNameSnipe(
            RegisteredPlayer existingPlayer, boolean isPremium, UUID currentPremiumUuid) {
        return isPremium && currentPremiumUuid != null && hasPremiumUuid(existingPlayer);
    }

    private static boolean hasPremiumUuid(RegisteredPlayer player) {
        String premiumUuid = player.getPremiumUuid();
        return premiumUuid != null && !premiumUuid.isBlank();
    }

    private void denyNameSnipe(PreLoginEvent event, String username, RegisteredPlayer existingPlayer,
                               UUID currentPremiumUuid) {
        try {
            UUID dbUuid = UUID.fromString(existingPlayer.getPremiumUuid());
            if (!dbUuid.equals(currentPremiumUuid)) {
                logger.error("[SECURITY BREACH] Name snipe BLOCKED for {}: DB owner UUID={}, Attacker UUID={}",
                        username, dbUuid, currentPremiumUuid);
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        messages.component("security.name_snipe.denied", NamedTextColor.RED)));
            } else {
                logger.debug("Premium UUID verified for {} — forcing online mode", username);
                event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
            }
        } catch (IllegalArgumentException ex) {
            logger.error(SECURITY_MARKER, "Malformed UUID for {} in database: {}", username, ex.getMessage());
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    messages.component("security.name_snipe.denied", NamedTextColor.RED)));
        }
    }
}
