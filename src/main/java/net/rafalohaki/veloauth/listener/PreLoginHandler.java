package net.rafalohaki.veloauth.listener;

import com.github.benmanes.caffeine.cache.Cache;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.cache.AuthCache.PremiumCacheEntry;
import net.rafalohaki.veloauth.cache.VeloAuthCaches;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.premium.PremiumResolution;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import net.rafalohaki.veloauth.util.FloodgateDetector;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.InetAddress;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static java.util.Objects.requireNonNull;

/**
 * Handles pre-login validation and conflict detection logic.
 * Extracted from AuthListener to reduce complexity and improve testability.
 */
public class PreLoginHandler {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");

    private final AuthCache authCache;
    private final PremiumResolverService premiumResolverService;
    private final DatabaseManager databaseManager;
    private final Messages messages;
    private final Logger logger;
    private final Settings settings;

    /** A nickname of an existing account is checked for a premium namesake at most this often, so
     *  returning players do not spend the Mojang request budget on every login. */
    private static final Duration CONFLICT_RECHECK_INTERVAL = Duration.ofHours(6);
    private static final int CONFLICT_RECHECK_CACHE_MAX_SIZE = 10_000;

    /** Upper bound on the namesake check a signed-key client waits for. Velocity closes the whole
     *  login after {@code connection-timeout} (5000ms by default), so this must stay well below it. */
    private static final long NAMESAKE_CHECK_TIMEOUT_SECONDS = 2;

    /** Latest namesake check per nickname: the premium UUID, or empty when Mojang has no such account. */
    private final Cache<String, java.util.Optional<UUID>> namesakeChecks =
            VeloAuthCaches.writeTtl(CONFLICT_RECHECK_CACHE_MAX_SIZE, CONFLICT_RECHECK_INTERVAL);

    /**
     * Creates a new PreLoginHandler.
     *
     * @param authCache              Cache for authorization and premium status
     * @param premiumResolverService Service for resolving premium status
         * @param settings               Plugin configuration
     * @param databaseManager        Manager for database operations
     * @param messages               i18n message system
     * @param logger                 Logger instance
     */
    PreLoginHandler(AuthCache authCache,
                   PremiumResolverService premiumResolverService,
                   Settings settings,
                   DatabaseManager databaseManager,
                   Messages messages,
                   Logger logger) {
        this.authCache = requireNonNull(authCache, "authCache");
        this.premiumResolverService = requireNonNull(premiumResolverService, "premiumResolverService");
        this.settings = requireNonNull(settings, "settings");
        this.databaseManager = requireNonNull(databaseManager, "databaseManager");
        this.messages = requireNonNull(messages, "messages");
        this.logger = requireNonNull(logger, "logger");
    }

    /**
     * Validates username format (3-16 chars, alphanumeric + underscore).
     *
     * @param username Username to validate
     * @return true if valid, false otherwise
     */
    public boolean isValidUsername(String username) {
        if (username == null || username.isEmpty()) {
            return false;
        }

        String validatedUsername = stripFloodgatePrefix(username);
        return hasValidUsernameLength(validatedUsername)
                && containsOnlyAllowedUsernameCharacters(validatedUsername);
    }

    /** Minecraft username limit: 3-16 characters. */
    private boolean hasValidUsernameLength(String username) {
        return username.length() >= 3 && username.length() <= 16;
    }

    /** Minecraft usernames: letters, numbers, underscore. */
    private boolean containsOnlyAllowedUsernameCharacters(String username) {
        for (int i = 0; i < username.length(); i++) {
            if (!isAllowedUsernameCharacter(username.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private boolean isAllowedUsernameCharacter(char c) {
        return (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '_';
    }

    private String stripFloodgatePrefix(String username) {
        Settings.FloodgateSettings floodgateSettings = settings.getFloodgateSettings();
        if (!floodgateSettings.isEnabled()) {
            return username;
        }

        // The running Floodgate instance is authoritative. The configured value remains a
        // compatibility fallback for startup and for deployments where the optional API cannot
        // be reached through the plugin classloader.
        String prefix = FloodgateDetector.getPlayerPrefix()
                .orElse(floodgateSettings.getUsernamePrefix());
        if (prefix.isEmpty() || !username.startsWith(prefix)) {
            return username;
        }

        return username.substring(prefix.length());
    }

    /**
     * Checks if IP address or username is blocked due to brute force attempts.
     *
     * @param address  IP address to check
     * @param username Username to check (nullable)
     * @return true if blocked, false otherwise
     */
    public boolean isBruteForceBlocked(InetAddress address, String username) {
        if (address == null) {
            return true; // fail-secure: block when address is unknown
        }
        return authCache.isBlocked(address, username);
    }

    /**
     * Async version of resolvePremiumStatus — returns CompletableFuture to avoid blocking Netty IO thread.
     * On cache hit, returns immediately via completedFuture.
        * On cache miss, resolves via PremiumResolverService asynchronously.
     *
     * @param username Username to check
     * @return CompletableFuture with PremiumResolutionResult (may be null on UNKNOWN/API failure)
     */
    public CompletableFuture<PremiumResolutionResult> resolvePremiumStatusAsync(String username) {
        return resolvePremiumStatusAsync(username, null);
    }

    /**
     * Resolves premium status for a connection. The source address is forwarded only to the
     * cold external-lookup admission controller; it is never part of premium identity.
     */
    public CompletableFuture<PremiumResolutionResult> resolvePremiumStatusAsync(
            String username, InetAddress sourceAddress) {
        return resolvePremiumStatus(username, sourceAddress, ClientKey.NONE);
    }

    /**
     * Resolves premium status for a client that presented a session-server signed key. Only
     * such a client can complete Mojang authentication, so a nickname that has a password
     * account and a premium namesake is resolved as premium for it: the login then goes through
     * the Mojang handshake instead of the password.
     */
    public CompletableFuture<PremiumResolutionResult> resolvePremiumStatusForSignedKeyClientAsync(
            String username, InetAddress sourceAddress) {
        return resolvePremiumStatus(username, sourceAddress, ClientKey.SIGNED);
    }

    /** Whether the client presented a session-server signed key before the login event. */
    private enum ClientKey { SIGNED, NONE }

    private CompletableFuture<PremiumResolutionResult> resolvePremiumStatus(
            String username, InetAddress sourceAddress, ClientKey clientKey) {
        CompletableFuture<DatabaseManager.DbResult<RegisteredPlayer>> authLookup =
                databaseManager.findPlayerByNickname(username);
        if (authLookup == null) {
            logger.error(SECURITY_MARKER,
                    "AUTH lookup did not return a future for {} - denying login", username);
            return CompletableFuture.completedFuture(null);
        }

        return authLookup
                .thenCompose(dbResult -> resolveAfterAuthoritativeAuthLookup(
                        username, sourceAddress, dbResult, clientKey))
                .exceptionally(throwable -> {
                    logger.warn(SECURITY_MARKER, "Premium resolution failed for {} - denying login: {}",
                            username, describeThrowable(throwable));
                    return null;
                });
    }

    private CompletableFuture<PremiumResolutionResult> resolveAfterAuthoritativeAuthLookup(
            String username, InetAddress sourceAddress,
            DatabaseManager.DbResult<RegisteredPlayer> dbResult, ClientKey clientKey) {
        if (dbResult == null || dbResult.isDatabaseError()) {
            logger.error(SECURITY_MARKER,
                    "Cannot read authoritative AUTH premium state for {} - denying login", username);
            return CompletableFuture.completedFuture(null);
        }

        RegisteredPlayer authPlayer = dbResult.getValue();
        if (authPlayer == null) {
            return resolveFromMemoryOrApi(username, sourceAddress);
        }
        if (clientKey == ClientKey.SIGNED && !databaseManager.isPlayerPremiumRuntime(authPlayer)) {
            return resolveNamesakeForSignedKeyClient(username, sourceAddress, authPlayer);
        }
        // The row decides the login mode and the UUID right away; the namesake check runs on its
        // own so a slow resolver never delays an existing account's login.
        detectNicknameConflict(username, sourceAddress, authPlayer);
        return resolveAuthoritativeAuthResult(username, authPlayer);
    }

    private CompletableFuture<PremiumResolutionResult> resolveAuthoritativeAuthResult(
            String username, RegisteredPlayer authPlayer) {
        boolean premium = databaseManager.isPlayerPremiumRuntime(authPlayer);
        UUID premiumUuid = premium ? parsePremiumUuid(authPlayer) : null;
        if (premiumUuid != null) {
            authCache.addPremiumPlayer(username, premiumUuid);
        }
        if (logger.isDebugEnabled()) {
            logger.debug(
                    "Authoritative AUTH premium status for {}: {} (verified UUID stored: {})",
                    username, premium, premiumUuid != null);
        }
        return CompletableFuture.completedFuture(
                new PremiumResolutionResult(premium, premiumUuid));
    }

    /**
     * An offline AUTH row cannot tell whether Mojang has a premium account under the same
     * nickname today, for example after a purchase or rename. The resolver can, so it is asked
     * for conflict tracking only: the row stays authoritative for the account's login mode and
     * UUID, and the resolver's UUID only ever selects the Mojang handshake for a signed-key
     * client. Runs at most once per {@link #CONFLICT_RECHECK_INTERVAL} per nickname.
     *
     * @return the premium namesake's UUID, or empty when Mojang has none or could not answer
     */
    CompletableFuture<java.util.Optional<UUID>> detectNicknameConflict(
            String username, InetAddress sourceAddress, RegisteredPlayer authPlayer) {
        if (!settings.isPremiumCheckEnabled()) {
            return CompletableFuture.completedFuture(java.util.Optional.empty());
        }
        String key = username.toLowerCase(java.util.Locale.ROOT);
        java.util.Optional<UUID> cached = namesakeChecks.getIfPresent(key);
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
                            username, describeThrowable(throwable));
                    return java.util.Optional.empty();
                });
    }

    /**
     * Records a namesake answer for the next login only when the resolver was conclusive.
     * {@code UNKNOWN} (upstream outage, rate limit, exhausted lookup budget) says nothing about
     * the nickname, so caching it as "no premium namesake" would keep a signed-key client on the
     * password flow for the whole recheck interval after the resolver recovers. An inconclusive
     * answer is returned for this call only; the next login asks again.
     */
    private java.util.Optional<UUID> cacheConclusiveNamesake(
            String key, String username, RegisteredPlayer authPlayer, PremiumResolution resolution) {
        java.util.Optional<UUID> namesake;
        if (resolution != null && resolution.isPremium() && resolution.uuid() != null) {
            namesake = java.util.Optional.of(resolution.uuid());
        } else if (resolution != null && resolution.isOffline()) {
            namesake = java.util.Optional.empty();
        } else {
            logInconclusiveNamesake(username, resolution);
            return java.util.Optional.empty();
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

    private java.util.Optional<UUID> storeAndMarkNamesake(
            String key, java.util.Optional<UUID> namesake, RegisteredPlayer authPlayer, String username) {
        namesakeChecks.put(key, namesake);
        markNicknameConflictIfPresent(namesake, authPlayer, username);
        return namesake;
    }

    /**
     * A signed-key client is resolved as the premium owner of the nickname when Mojang has one.
     * The resolver only selects the login mode here: the session-server handshake that follows
     * proves the identity, and a replayed key fails it. Without a premium namesake, or when Mojang
     * cannot answer in time, the account's password flow applies as for any other client; the
     * check itself still finishes in the background and caches its answer for the next login.
     */
    private CompletableFuture<PremiumResolutionResult> resolveNamesakeForSignedKeyClient(
            String username, InetAddress sourceAddress, RegisteredPlayer authPlayer) {
        return detectNicknameConflict(username, sourceAddress, authPlayer)
                .orTimeout(NAMESAKE_CHECK_TIMEOUT_SECONDS, java.util.concurrent.TimeUnit.SECONDS)
                .exceptionally(throwable -> {
                    logger.warn(SECURITY_MARKER, "Nickname conflict check timed out for {}: {}",
                            username, describeThrowable(throwable));
                    return java.util.Optional.empty();
                })
                .thenApply(namesake -> namesake.map(uuid -> new PremiumResolutionResult(true, uuid))
                        .orElseGet(() -> new PremiumResolutionResult(false, null)));
    }

    private void markNicknameConflictIfPresent(
            java.util.Optional<UUID> namesake, RegisteredPlayer authPlayer, String username) {
        if (namesake.isEmpty()) {
            return;
        }
        // The resolver returning the row's own Mojang identity is not a conflict: the nickname
        // has exactly one premium owner, and this account is it. Only a different UUID means a
        // second identity shares the nickname. A null/blank/unparseable PREMIUMUUID keeps the
        // conservative behaviour and is treated as "no stored premium identity".
        if (namesake.get().equals(parsePremiumUuid(authPlayer))) {
            return;
        }
        markNicknameConflict(authPlayer, username);
    }

    private UUID parsePremiumUuid(RegisteredPlayer player) {
        String value = player.getPremiumUuid();
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException _) {
            logger.error(SECURITY_MARKER,
                    "Malformed PREMIUMUUID in authoritative AUTH row for {}", player.getNickname());
            return null;
        }
    }

    private CompletableFuture<PremiumResolutionResult> resolveFromMemoryOrApi(
            String username, InetAddress sourceAddress) {
        PremiumCacheEntry cachedStatus = authCache.getPremiumStatus(username);
        if (cachedStatus != null) {
            logger.debug("Premium cache hit for {} -> {} (age: {}ms, TTL: {}ms)",
                    username, cachedStatus.isPremium(), cachedStatus.getAgeMillis(), cachedStatus.getTtlMillis());

            if (cachedStatus.isStale()) {
                triggerBackgroundRefresh(username);
            }

            return CompletableFuture.completedFuture(
                    new PremiumResolutionResult(cachedStatus.isPremium(), cachedStatus.getPremiumUuid()));
        }

        // Cache miss — async resolution (does NOT block Netty IO thread)
        return CompletableFuture.supplyAsync(
                        () -> sourceAddress == null
                                ? premiumResolverService.resolve(username)
                                : premiumResolverService.resolve(username, sourceAddress),
                        VirtualThreadExecutorProvider.getVirtualExecutor())
                .thenApply(resolution -> cacheFromResolution(username, resolution));
    }

    private String describeThrowable(Throwable throwable) {
        if (throwable == null) {
            return "unknown cause";
        }

        String message = throwable.getMessage();
        if (message != null && !message.isBlank()) {
            return message;
        }

        return throwable.getClass().getSimpleName();
    }

    /**
     * Triggers asynchronous background refresh of premium status.
     * Uses stale-while-revalidate pattern to avoid blocking current request.
     *
     * @param username Username to refresh
     */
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

    /**
     * Checks for nickname conflicts between premium and offline players,
     * and detects name sniping (premium UUID mismatch).
     *
     * @param existingPlayer    Existing player in database
     * @param isPremium         Whether current player is premium
     * @param existingIsPremium Whether existing player is premium (runtime detection)
     * @param currentPremiumUuid UUID of the current premium player (null for offline)
     * @return true if conflict exists
     */
    public boolean isNicknameConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                                      boolean existingIsPremium, UUID currentPremiumUuid) {
        if (hasBasicNicknameConflict(existingPlayer, isPremium, existingIsPremium)) {
            return true;
        }

        return isNameSnipeConflict(existingPlayer, isPremium, existingIsPremium, currentPremiumUuid);
    }

    private boolean hasBasicNicknameConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                                             boolean existingIsPremium) {
        return (isPremium && !existingIsPremium) || (!isPremium && existingPlayer.getConflictMode());
    }

    private boolean isNameSnipeConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                                        boolean existingIsPremium, UUID currentPremiumUuid) {
        if (!isPremium || !existingIsPremium || currentPremiumUuid == null) {
            return false;
        }

        String dbUuidStr = existingPlayer.getPremiumUuid();
        if (dbUuidStr == null || dbUuidStr.isEmpty()) {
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

    /**
     * Flags the password account of a nickname that also belongs to a Mojang account, so the
     * conflict is listed by {@code /vauth conflicts} and both sides are told about it. Idempotent;
     * the row is updated with a targeted write and never re-created.
     *
     * @param existingPlayer Existing player to mark
     * @param username Username for logging
     */
    public void markNicknameConflict(RegisteredPlayer existingPlayer, String username) {
        if (existingPlayer.getConflictMode()) {
            return;
        }
        existingPlayer.setConflictMode(true);
        existingPlayer.setConflictTimestamp(System.currentTimeMillis());
        existingPlayer.setOriginalNickname(existingPlayer.getNickname());
        // Fire-and-forget: don't block Netty IO thread with .join()
        databaseManager.markNicknameConflict(existingPlayer)
                .exceptionally(throwable -> {
                    logger.error(SECURITY_MARKER, "[NICKNAME CONFLICT] Failed to save conflict state for {}: {}",
                            username, throwable.getMessage());
                    return null;
                })
                .thenAccept(result -> retryConflictSaveIfNeeded(result, existingPlayer, username));
        logger.info("[NICKNAME CONFLICT] Premium player {} detected conflict with offline account", username);
    }

    /** Second attempt to persist conflict state if the first one returned a DB error. Two retries
     *  is the cap — name-conflict marking is best-effort; the listener proceeds without it. */
    private void retryConflictSaveIfNeeded(net.rafalohaki.veloauth.database.DatabaseManager.DbResult<Boolean> result,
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

    /**
     * Handles nickname conflict by forcing offline mode and tracking conflict.
     *
     * @param event          PreLoginEvent
     * @param existingPlayer Existing player in database
     * @param isPremium      Whether current player is premium
     */
    public void handleNicknameConflict(PreLoginEvent event, RegisteredPlayer existingPlayer,
                                       boolean isPremium, UUID currentPremiumUuid) {
        String username = event.getUsername();

        if (shouldDenyNameSnipe(existingPlayer, isPremium, currentPremiumUuid)) {
            denyNameSnipe(event, username, existingPlayer, currentPremiumUuid);
            return;
        }

        if (isPremium && existingPlayer.getPremiumUuid() == null) {
            markNicknameConflict(existingPlayer, username);
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            return;
        }

        if (!isPremium && existingPlayer.getConflictMode()) {
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            logger.debug("[NICKNAME CONFLICT] Offline player {} accessing conflicted account", username);
        }
    }

    private boolean shouldDenyNameSnipe(RegisteredPlayer existingPlayer, boolean isPremium, UUID currentPremiumUuid) {
        return isPremium && currentPremiumUuid != null && existingPlayer.getPremiumUuid() != null;
    }

    private void denyNameSnipe(PreLoginEvent event, String username, RegisteredPlayer existingPlayer,
                               UUID currentPremiumUuid) {
        try {
            UUID dbUuid = UUID.fromString(existingPlayer.getPremiumUuid());
            if (!dbUuid.equals(currentPremiumUuid)) {
                logger.error("[SECURITY BREACH] Name snipe BLOCKED for {}: DB owner UUID={}, Attacker UUID={}",
                        username, dbUuid, currentPremiumUuid);
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        messages.component("security.name_snipe.denied",
                                net.kyori.adventure.text.format.NamedTextColor.RED)));
            } else {
                logger.debug("Premium UUID verified for {} — forcing online mode", username);
                event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
            }
        } catch (IllegalArgumentException ex) {
            logger.error(SECURITY_MARKER, "Malformed UUID for {} in database: {}", username, ex.getMessage());
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    messages.component("security.name_snipe.denied",
                            net.kyori.adventure.text.format.NamedTextColor.RED)));
        }
    }

    /**
     * Caches premium resolution result.
     *
     * @param username   Username
     * @param resolution Resolution result
     * @return PremiumResolutionResult with status and UUID
     */
    private PremiumResolutionResult cacheFromResolution(String username, PremiumResolution resolution) {
        if (resolution.isPremium()) {
            UUID premiumUuid = resolution.uuid();
            String canonical = resolution.canonicalUsername() != null ? resolution.canonicalUsername() : username;
            authCache.addPremiumPlayer(canonical, premiumUuid);
            if (logger.isInfoEnabled()) {
                logger.info("Premium player {} confirmed (source: {}, UUID: {})",
                        username, resolution.source(), premiumUuid);
            }
            return new PremiumResolutionResult(true, premiumUuid);
        }
        if (resolution.isOffline()) {
            authCache.addPremiumPlayer(username, null);
            logger.debug("{} is not premium (resolver: {}, info: {})", username, resolution.source(),
                    resolution.message());
            return new PremiumResolutionResult(false, null);
        }

        // UNKNOWN: All API resolvers failed AND DB cache had no entry.
        // Hybrid approach: DB cache was already checked in PremiumResolverService.resolve(),
        // so reaching here means this is a new player with no cached premium status.
        // Deny login for security — cannot verify premium status.
        logger.error(SECURITY_MARKER, "[SECURITY] Cannot verify premium status for {} - all API resolvers failed (resolver: {}, info: {}). Login denied for safety.",
                username, resolution.source(), resolution.message());
        return null;
    }

    /**
     * Simple data holder for premium resolution results using Java 21 record.
     */
    public record PremiumResolutionResult(boolean premium, UUID premiumUuid) {
    }
}
