package net.rafalohaki.veloauth.cache;

import net.rafalohaki.veloauth.command.IPRateLimiter;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.util.UUID;

/**
 * Thread-safe authentication cache facade over Caffeine-backed collaborators:
 * {@link AuthorizedPlayerCache}, {@link PremiumStatusCache}, {@link BruteForceTracker} and
 * {@link SessionManager}. {@link CacheMaintenance} owns scheduled upkeep and metrics.
 */
public class AuthCache {

    private static final Logger logger = LoggerFactory.getLogger(AuthCache.class);

    private final AuthorizedPlayerCache authorizedPlayerCache;
    private final PremiumStatusCache premiumStatusCache;
    private final BruteForceTracker bruteForceTracker;
    private final SessionManager sessionManager;
    private final CacheMaintenance maintenance;

    private final Messages messages;

    /** Configuration parameters for AuthCache. */
    public record AuthCacheConfig(
            int ttlMinutes,
            int maxSize,
            int maxSessions,
            int maxPremiumCache,
            int maxLoginAttempts,
            int bruteForceTimeoutMinutes,
            int cleanupIntervalMinutes,
            int sessionTimeoutMinutes
    ) {}

    public AuthCache(AuthCacheConfig config, Settings settings, Messages messages) {
        String error = validateParams(
                config.ttlMinutes(), config.maxSize(), config.maxSessions(), config.maxPremiumCache(),
                config.maxLoginAttempts(), config.bruteForceTimeoutMinutes(), messages
        );
        if (error != null) {
            throw new IllegalArgumentException(error);
        }

        int ttlMinutes = config.ttlMinutes();
        int maxSize = config.maxSize();
        this.messages = messages;

        this.authorizedPlayerCache = new AuthorizedPlayerCache(
                maxSize, ttlMinutes, logger, messages);
        this.premiumStatusCache = new PremiumStatusCache(
                config.maxPremiumCache(), settings.getPremiumTtlHours(),
                settings.getPremiumRefreshThreshold(), logger, messages);

        this.bruteForceTracker = new BruteForceTracker(
                config.maxLoginAttempts(), config.bruteForceTimeoutMinutes(), messages);
        this.sessionManager = new SessionManager(
                config.maxSessions(),
                config.sessionTimeoutMinutes() > 0 ? config.sessionTimeoutMinutes() : 60,
                messages);

        this.maintenance = new CacheMaintenance(
                new CacheMaintenance.Reporting(messages, logger), settings,
                authorizedPlayerCache, premiumStatusCache, bruteForceTracker, sessionManager, config);

        if (logger.isDebugEnabled()) {
            logger.debug(messages.get("cache.auth.created"),
                    ttlMinutes, maxSize, config.maxLoginAttempts(), config.bruteForceTimeoutMinutes());
        }
    }

    public void setIpRateLimiter(IPRateLimiter ipRateLimiter) {
        maintenance.setIpRateLimiter(ipRateLimiter);
    }

    private static String validateParams(int ttlMinutes, int maxSize, int maxSessions, int maxPremiumCache,
                                         int maxLoginAttempts, int bruteForceTimeoutMinutes, Messages messages) {
        if (ttlMinutes < 0) return messages.get("validation.ttl.negative");
        if (maxSize <= 0) return messages.get("validation.maxsize.gt_zero");
        if (maxSessions <= 0) return messages.get("validation.maxsessions.gt_zero");
        if (maxPremiumCache <= 0) return messages.get("validation.maxpremiumcache.gt_zero");
        if (maxLoginAttempts <= 0) return messages.get("validation.maxloginattempts.gt_zero");
        if (bruteForceTimeoutMinutes <= 0) return messages.get("validation.bruteforcetimeout.gt_zero");
        return null;
    }

    public void authorize(UUID uuid, CachedAuthUser user, String nickname, String ip) {
        addAuthorizedPlayer(uuid, user);
        startSession(uuid, nickname, ip);
    }

    public void addAuthorizedPlayer(UUID uuid, CachedAuthUser user) {
        authorizedPlayerCache.add(uuid, user);
    }

    @javax.annotation.Nullable
    public CachedAuthUser getAuthorizedPlayer(@javax.annotation.Nullable UUID uuid) {
        return authorizedPlayerCache.get(uuid);
    }

    public java.util.Optional<CachedAuthUser> findAuthorizedPlayer(@javax.annotation.Nullable UUID uuid) {
        return authorizedPlayerCache.find(uuid);
    }

    public void removeAuthorizedPlayer(UUID uuid) {
        authorizedPlayerCache.remove(uuid);
    }

    public boolean isPlayerAuthorized(UUID uuid, String currentIp) {
        CachedAuthUser user = authorizedPlayerCache.get(uuid);
        return user != null && user.matchesIp(currentIp);
    }

    public void invalidatePlayerData(UUID playerUuid) {
        authorizedPlayerCache.invalidate(playerUuid);
    }

    public void removePremiumPlayer(String nickname) {
        premiumStatusCache.remove(nickname);
    }

    public void addPremiumPlayer(String nickname, UUID premiumUuid) {
        premiumStatusCache.add(nickname, premiumUuid);
    }

    @javax.annotation.Nullable
    public PremiumCacheEntry getPremiumStatus(@javax.annotation.Nullable String nickname) {
        return premiumStatusCache.get(nickname);
    }

    public java.util.Optional<PremiumCacheEntry> findPremiumStatus(@javax.annotation.Nullable String nickname) {
        return premiumStatusCache.find(nickname);
    }

    public boolean registerFailedLogin(InetAddress address, String username) {
        return bruteForceTracker.registerFailedLogin(address, username);
    }

    public boolean isBlocked(InetAddress address, String username) {
        return bruteForceTracker.isBlocked(address, username);
    }

    public void resetLoginAttempts(InetAddress address, String username) {
        bruteForceTracker.resetLoginAttempts(address, username);
    }

    public void startSession(UUID uuid, String nickname, String ip) {
        sessionManager.startSession(uuid, nickname, ip);
    }

    public void endSession(UUID uuid) {
        sessionManager.endSession(uuid);
    }

    public boolean hasActiveSession(UUID uuid, String nickname, String currentIp) {
        return sessionManager.hasActiveSession(uuid, nickname, currentIp);
    }

    public void clearAll() {
        try {
            authorizedPlayerCache.clear();
            premiumStatusCache.clear();
            bruteForceTracker.clear();
            sessionManager.clear();
            if (logger.isDebugEnabled()) {
                logger.debug(messages.get("cache.all_cleared"));
            }
        } catch (IllegalStateException e) {
            logger.error(messages.get("cache.error.state.clear"), e);
        }
    }

    /**
     * Clears everything except the logins of connected players. Dropping those would block their
     * chat and commands on a game server, where they cannot log in again.
     */
    public void clearKeepingConnected(java.util.function.Predicate<UUID> connected) {
        authorizedPlayerCache.removeIf(connected.negate());
        sessionManager.removeIf(connected.negate());
        premiumStatusCache.clear();
        bruteForceTracker.clear();
        if (logger.isDebugEnabled()) {
            logger.debug(messages.get("cache.all_cleared"));
        }
    }

    public void cleanupExpiredEntries() {
        maintenance.cleanupExpiredEntries();
    }

    public void shutdown() {
        if (!maintenance.shutdown()) {
            clearAll();
            if (logger.isDebugEnabled()) {
                logger.debug(messages.get("cache.shutdown"));
            }
        }
    }

    public CacheStats getStats() {
        return maintenance.getStats();
    }

    public record CacheStats(
            int authorizedPlayersCount,
            int bruteForceEntriesCount,
            int premiumCacheCount,
            long cacheHits,
            long cacheMisses,
            int maxSize,
            int ttlMinutes
    ) {
        public double getHitRate() {
            long total = cacheHits + cacheMisses;
            return total == 0 ? 0 : (double) cacheHits / total * 100;
        }

        public long getTotalRequests() {
            return cacheHits + cacheMisses;
        }
    }

    public static class PremiumCacheEntry {
        private final boolean isPremium;
        private final UUID premiumUuid;
        private final long timestamp;
        private final long ttlMillis;
        private final double refreshThreshold;

        public PremiumCacheEntry(boolean isPremium, UUID premiumUuid, long ttlMillis, double refreshThreshold) {
            this.isPremium = isPremium;
            this.premiumUuid = premiumUuid;
            this.timestamp = System.currentTimeMillis();
            this.ttlMillis = ttlMillis;
            this.refreshThreshold = refreshThreshold;
        }

        public boolean isPremium() { return isPremium; }
        public UUID getPremiumUuid() { return premiumUuid; }
        public long getTimestamp() { return timestamp; }
        public long getTtlMillis() { return ttlMillis; }

        public boolean isExpired() {
            return System.currentTimeMillis() - timestamp > ttlMillis;
        }

        public boolean isStale() {
            return System.currentTimeMillis() - timestamp > (ttlMillis * refreshThreshold);
        }

        public long getAgeMillis() {
            return System.currentTimeMillis() - timestamp;
        }
    }

    public static class ActiveSession {
        private final UUID uuid;
        private final String nickname;
        private final String ip;
        private final long sessionStartTime;
        private volatile long lastActivityTime;

        public ActiveSession(UUID uuid, String nickname, String ip) {
            this.uuid = uuid;
            this.nickname = nickname;
            this.ip = ip;
            this.sessionStartTime = System.currentTimeMillis();
            this.lastActivityTime = System.currentTimeMillis();
        }

        public boolean isActive(long timeoutMinutes) {
            long timeoutMillis = timeoutMinutes * 60L * 1000L;
            return (System.currentTimeMillis() - lastActivityTime) < timeoutMillis;
        }

        public void updateActivity() {
            this.lastActivityTime = System.currentTimeMillis();
        }

        public UUID getUuid() { return uuid; }
        public String getNickname() { return nickname; }
        public String getIp() { return ip; }
        public long getSessionStartTime() { return sessionStartTime; }
        public long getLastActivityTime() { return lastActivityTime; }
    }
}
