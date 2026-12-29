package net.rafalohaki.veloauth.listener;

import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.cache.AuthCache.PremiumCacheEntry;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.premium.PremiumResolution;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.InetAddress;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Resolves premium status: authoritative AUTH row, then memory cache, then the API chain. */
final class PremiumStatusResolver {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");
    /** Below Velocity's 5s connection timeout, so a signed-key client still gets an answer. */
    private static final long NAMESAKE_CHECK_TIMEOUT_SECONDS = 2;

    private final AuthCache authCache;
    private final PremiumResolverService premiumResolverService;
    private final DatabaseManager databaseManager;
    private final NicknameConflictResolver nicknameConflictResolver;
    private final Logger logger;

    PremiumStatusResolver(AuthCache authCache,
                          PremiumResolverService premiumResolverService,
                          DatabaseManager databaseManager,
                          NicknameConflictResolver nicknameConflictResolver,
                          Logger logger) {
        this.authCache = requireNonNull(authCache, "authCache");
        this.premiumResolverService = requireNonNull(premiumResolverService, "premiumResolverService");
        this.databaseManager = requireNonNull(databaseManager, "databaseManager");
        this.nicknameConflictResolver = requireNonNull(nicknameConflictResolver, "nicknameConflictResolver");
        this.logger = requireNonNull(logger, "logger");
    }

    CompletableFuture<PreLoginHandler.PremiumResolutionResult> resolve(
            String username, InetAddress sourceAddress, boolean signedKey) {
        // PREMIUM_MODE is edited outside the proxy, so each login reads the row again.
        databaseManager.evictCachedPlayer(username);
        CompletableFuture<DatabaseManager.DbResult<RegisteredPlayer>> authLookup =
                databaseManager.findPlayerByNickname(username);
        if (authLookup == null) {
            logger.error(SECURITY_MARKER,
                    "AUTH lookup did not return a future for {} - denying login", username);
            return CompletableFuture.completedFuture(null);
        }
        return authLookup
                .thenCompose(dbResult -> resolveAfterAuthoritativeAuthLookup(
                        username, sourceAddress, dbResult, signedKey))
                .exceptionally(throwable -> {
                    logger.warn(SECURITY_MARKER, "Premium resolution failed for {} - denying login: {}",
                            username, ThrowableDescription.describe(throwable));
                    return null;
                });
    }

    private CompletableFuture<PreLoginHandler.PremiumResolutionResult> resolveAfterAuthoritativeAuthLookup(
            String username, InetAddress sourceAddress,
            DatabaseManager.DbResult<RegisteredPlayer> dbResult, boolean signedKey) {
        if (dbResult == null || dbResult.isDatabaseError()) {
            logger.error(SECURITY_MARKER,
                    "Cannot read authoritative AUTH premium state for {} - denying login", username);
            return CompletableFuture.completedFuture(null);
        }
        RegisteredPlayer authPlayer = dbResult.getValue();
        if (authPlayer == null) {
            return resolveFromMemoryOrApi(username, sourceAddress);
        }
        if (authPlayer.isPremiumForced() || authPlayer.isPremiumDisabled()) {
            // The per-player switch is final: no namesake lookup may override or flag it.
            return resolveAuthoritativeAuthResult(username, authPlayer);
        }
        if (Boolean.FALSE.equals(authPlayer.getPremiumMode())) {
            logger.warn(SECURITY_MARKER,
                    "Ignoring PREMIUM_MODE=false for {}: the account has no password to log in with",
                    username);
        }
        if (signedKey && !databaseManager.isPlayerPremiumRuntime(authPlayer)) {
            return resolveNamesakeForSignedKeyClient(username, sourceAddress, authPlayer);
        }
        // The row decides login mode and UUID; the namesake check runs on its own.
        nicknameConflictResolver.detectNicknameConflict(username, sourceAddress, authPlayer);
        return resolveAuthoritativeAuthResult(username, authPlayer);
    }

    private CompletableFuture<PreLoginHandler.PremiumResolutionResult> resolveAuthoritativeAuthResult(
            String username, RegisteredPlayer authPlayer) {
        boolean premium = databaseManager.isPlayerPremiumRuntime(authPlayer);
        UUID premiumUuid = premium ? PremiumUuidBinding.parse(authPlayer, logger) : null;
        if (premiumUuid != null) {
            authCache.addPremiumPlayer(username, premiumUuid);
        }
        if (logger.isDebugEnabled()) {
            logger.debug(
                    "Authoritative AUTH premium status for {}: {} (verified UUID stored: {})",
                    username, premium, premiumUuid != null);
        }
        return CompletableFuture.completedFuture(
                new PreLoginHandler.PremiumResolutionResult(premium, premiumUuid));
    }

    /**
     * A signed-key client is resolved as the premium owner when Mojang has one: the following
     * handshake proves identity, so the resolver only selects the login mode. Without a timely
     * namesake the password flow applies; the check finishes in the background and caches.
     */
    private CompletableFuture<PreLoginHandler.PremiumResolutionResult> resolveNamesakeForSignedKeyClient(
            String username, InetAddress sourceAddress, RegisteredPlayer authPlayer) {
        return nicknameConflictResolver.detectNicknameConflict(username, sourceAddress, authPlayer)
                .orTimeout(NAMESAKE_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                .exceptionally(throwable -> {
                    logger.warn(SECURITY_MARKER, "Nickname conflict check timed out for {}: {}",
                            username, ThrowableDescription.describe(throwable));
                    return Optional.empty();
                })
                .thenApply(namesake -> namesake.map(uuid -> new PreLoginHandler.PremiumResolutionResult(true, uuid))
                        .orElseGet(() -> new PreLoginHandler.PremiumResolutionResult(false, null)));
    }

    private CompletableFuture<PreLoginHandler.PremiumResolutionResult> resolveFromMemoryOrApi(
            String username, InetAddress sourceAddress) {
        PremiumCacheEntry cachedStatus = authCache.getPremiumStatus(username);
        if (cachedStatus != null) {
            logger.debug("Premium cache hit for {} -> {} (age: {}ms, TTL: {}ms)",
                    username, cachedStatus.isPremium(), cachedStatus.getAgeMillis(), cachedStatus.getTtlMillis());
            if (cachedStatus.isStale()) {
                triggerBackgroundRefresh(username);
            }
            return CompletableFuture.completedFuture(
                    new PreLoginHandler.PremiumResolutionResult(
                            cachedStatus.isPremium(), cachedStatus.getPremiumUuid()));
        }
        return CompletableFuture.supplyAsync(
                        () -> sourceAddress == null
                                ? premiumResolverService.resolve(username)
                                : premiumResolverService.resolve(username, sourceAddress),
                        VirtualThreadExecutorProvider.getVirtualExecutor())
                .thenApply(resolution -> cacheFromResolution(username, resolution));
    }

    /** Stale-while-revalidate: the current login uses the cached answer, the refresh is async. */
    private void triggerBackgroundRefresh(String username) {
        boolean submitted = VirtualThreadExecutorProvider.submitTask(() -> {
            logger.debug("Background refresh of premium status for {}", username);
            try {
                PremiumResolution resolution = premiumResolverService.resolve(username);
                cacheFromResolution(username, resolution);
                logger.debug("Background refresh completed for {}", username);
            } catch (RuntimeException e) {
                logger.warn("Background refresh failed for {}: {}", username, e.getMessage());
            }
        });
        if (!submitted) {
            logger.warn("Failed to trigger background refresh for {} - executor is shutting down", username);
        }
    }

    private PreLoginHandler.PremiumResolutionResult cacheFromResolution(
            String username, PremiumResolution resolution) {
        if (resolution.isPremium()) {
            UUID premiumUuid = resolution.uuid();
            String canonical = resolution.canonicalUsername() != null ? resolution.canonicalUsername() : username;
            authCache.addPremiumPlayer(canonical, premiumUuid);
            if (logger.isInfoEnabled()) {
                logger.info("Premium player {} confirmed (source: {}, UUID: {})",
                        username, resolution.source(), premiumUuid);
            }
            return new PreLoginHandler.PremiumResolutionResult(true, premiumUuid);
        }
        if (resolution.isOffline()) {
            authCache.addPremiumPlayer(username, null);
            logger.debug("{} is not premium (resolver: {}, info: {})", username, resolution.source(),
                    resolution.message());
            return new PreLoginHandler.PremiumResolutionResult(false, null);
        }
        // UNKNOWN: all API resolvers failed and the DB cache had no entry — deny fail-closed.
        logger.error(SECURITY_MARKER, "[SECURITY] Cannot verify premium status for {} - all API resolvers failed (resolver: {}, info: {}). Login denied for safety.",
                username, resolution.source(), resolution.message());
        return null;
    }
}
