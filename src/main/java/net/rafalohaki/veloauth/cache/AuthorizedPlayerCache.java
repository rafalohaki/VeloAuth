package net.rafalohaki.veloauth.cache;

import com.github.benmanes.caffeine.cache.Cache;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import org.slf4j.Logger;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Predicate;

/** Authorized-player cache: UUID to CachedAuthUser, size-bounded, access-TTL, with hit/miss metrics. */
final class AuthorizedPlayerCache {

    private final Cache<UUID, CachedAuthUser> players;
    private final CacheMetrics metrics = new CacheMetrics();
    private final Logger logger;
    private final Messages messages;

    AuthorizedPlayerCache(int maxSize, int ttlMinutes, Logger logger, Messages messages) {
        this.players = VeloAuthCaches.accessTtl(
                maxSize, Duration.ofMinutes(Math.max(1L, ttlMinutes)));
        this.logger = logger;
        this.messages = messages;
    }

    void add(UUID uuid, CachedAuthUser user) {
        if (uuid == null || user == null) {
            throw new IllegalArgumentException("UUID and user must not be null");
        }
        players.put(uuid, user);
        if (logger.isDebugEnabled()) {
            logger.debug(messages.get("cache.debug.auth.added"), user.getNickname(), uuid);
        }
    }

    @javax.annotation.Nullable
    CachedAuthUser get(@javax.annotation.Nullable UUID uuid) {
        if (uuid == null) {
            return null;
        }
        // Caffeine hides expired entries from getIfPresent, collapsing "missing OR expired".
        CachedAuthUser user = players.getIfPresent(uuid);
        if (user == null) {
            metrics.recordMiss();
            logAccess("cache.debug.uuid.miss", uuid);
            return null;
        }
        metrics.recordHit();
        logAccess("cache.debug.hit.rate");
        return user;
    }

    Optional<CachedAuthUser> find(@javax.annotation.Nullable UUID uuid) {
        return Optional.ofNullable(get(uuid));
    }

    void remove(UUID uuid) {
        if (uuid == null) {
            return;
        }
        CachedAuthUser removed = players.asMap().remove(uuid);
        if (removed != null && logger.isDebugEnabled()) {
            logger.debug(messages.get("cache.debug.player.removed"),
                    removed.getNickname(), uuid);
        }
    }

    void invalidate(UUID playerUuid) {
        if (playerUuid == null) {
            return;
        }
        CachedAuthUser removed = players.asMap().remove(playerUuid);
        if (removed != null && logger.isDebugEnabled()) {
            logger.debug("Invalidated cached data for player UUID: {} (nickname: {})",
                    playerUuid, removed.getNickname());
        }
    }

    void removeIf(Predicate<UUID> filter) {
        players.asMap().keySet().removeIf(filter);
    }

    void clear() {
        players.invalidateAll();
    }

    void cleanUp() {
        players.cleanUp();
    }

    int size() {
        return (int) Math.min(Integer.MAX_VALUE, players.estimatedSize());
    }

    long hits() {
        return metrics.getHits();
    }

    long misses() {
        return metrics.getMisses();
    }

    long totalRequests() {
        return metrics.getTotalRequests();
    }

    String formatHitRate() {
        return metrics.formatHitRate();
    }

    private void logAccess(String messageKey, Object... args) {
        if (!logger.isDebugEnabled()) {
            return;
        }
        Object[] logArgs = new Object[args.length + 1];
        System.arraycopy(args, 0, logArgs, 0, args.length);
        logArgs[args.length] = metrics.formatHitRate();
        logger.debug(messages.get(messageKey), logArgs);
    }
}
