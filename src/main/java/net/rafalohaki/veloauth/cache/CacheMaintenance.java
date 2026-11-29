package net.rafalohaki.veloauth.cache;

import net.rafalohaki.veloauth.command.IPRateLimiter;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import org.slf4j.Logger;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Scheduled Caffeine upkeep, IP-rate-limiter cleanup, periodic metrics and orderly shutdown. */
final class CacheMaintenance {

    private static final String SCHEDULER_THREAD_NAME = "AuthCache-Scheduler";
    private static final int METRICS_INTERVAL_MINUTES = 5;

    /** Message source and logger used for cache upkeep diagnostics. */
    record Reporting(Messages messages, Logger logger) {
    }

    private final Logger logger;
    private final Messages messages;
    private final Settings settings;
    private final AuthorizedPlayerCache authorizedPlayerCache;
    private final PremiumStatusCache premiumStatusCache;
    private final BruteForceTracker bruteForceTracker;
    private final SessionManager sessionManager;
    private final int maxSize;
    private final int ttlMinutes;
    private final ScheduledExecutorService scheduler;

    private volatile IPRateLimiter ipRateLimiter;

    CacheMaintenance(Reporting reporting,
                     Settings settings,
                     AuthorizedPlayerCache authorizedPlayerCache,
                     PremiumStatusCache premiumStatusCache,
                     BruteForceTracker bruteForceTracker,
                     SessionManager sessionManager,
                     AuthCache.AuthCacheConfig config) {
        this.logger = reporting.logger();
        this.messages = reporting.messages();
        this.settings = settings;
        this.authorizedPlayerCache = authorizedPlayerCache;
        this.premiumStatusCache = premiumStatusCache;
        this.bruteForceTracker = bruteForceTracker;
        this.sessionManager = sessionManager;
        this.maxSize = config.maxSize();
        this.ttlMinutes = config.ttlMinutes();
        int cleanupIntervalMinutes = config.cleanupIntervalMinutes();
        this.scheduler = Executors.newScheduledThreadPool(1, runnable -> {
            Thread thread = new Thread(runnable, SCHEDULER_THREAD_NAME);
            thread.setDaemon(true);
            return thread;
        });
        if (cleanupIntervalMinutes > 0) {
            // skipcq: JAVA-W1087 - Periodic scheduled task, fire-and-forget.
            scheduler.scheduleAtFixedRate(this::cleanupExpiredEntries, cleanupIntervalMinutes,
                    cleanupIntervalMinutes, TimeUnit.MINUTES);
        }
        // skipcq: JAVA-W1087 - Periodic scheduled task, fire-and-forget.
        scheduler.scheduleAtFixedRate(this::logPeriodicCacheMetrics,
                METRICS_INTERVAL_MINUTES, METRICS_INTERVAL_MINUTES, TimeUnit.MINUTES);
    }

    void setIpRateLimiter(IPRateLimiter ipRateLimiter) {
        this.ipRateLimiter = ipRateLimiter;
    }

    /** Deterministic Caffeine upkeep on idle proxies, matching the legacy cleanup interval. */
    void cleanupExpiredEntries() {
        try {
            authorizedPlayerCache.cleanUp();
            premiumStatusCache.cleanUp();
            bruteForceTracker.cleanUp();
            sessionManager.cleanUp();
            IPRateLimiter limiter = this.ipRateLimiter;
            if (limiter != null) {
                limiter.cleanupExpired();
            }
        } catch (RuntimeException e) {
            logger.error("Error during cache cleanup", e);
        }
    }

    private void logPeriodicCacheMetrics() {
        try {
            if (!settings.isDebugEnabled()) {
                return;
            }
            AuthCache.CacheStats stats = getStats();
            double hitRate = stats.getHitRate();
            long totalRequests = stats.getTotalRequests();
            String hitRateStr = String.format(java.util.Locale.US, "%.2f", hitRate);

            logger.debug("=== CACHE METRICS ===");
            logger.debug("Authorized Players: {}/{} ({}% full)",
                    stats.authorizedPlayersCount(), stats.maxSize(),
                    (double) stats.authorizedPlayersCount() / Math.max(1, stats.maxSize()) * 100);
            logger.debug("Brute Force Entries: {}", stats.bruteForceEntriesCount());
            logger.debug("Premium Cache Entries: {}", stats.premiumCacheCount());
            logger.debug("Cache Performance: {} hits, {} misses, {}% hit rate",
                    stats.cacheHits(), stats.cacheMisses(), hitRateStr);
            logger.debug("Total Requests: {}", totalRequests);

            if (hitRate < 80.0 && totalRequests > 100) {
                logger.warn("Low cache hit rate ({}%) - consider increasing TTL or cache size", hitRateStr);
            }
            if (stats.authorizedPlayersCount() >= stats.maxSize() * 0.9) {
                logger.warn("Cache approaching capacity ({}/{} entries) - consider increasing maxSize",
                        stats.authorizedPlayersCount(), stats.maxSize());
            }
            logger.debug("====================");
        } catch (RuntimeException e) {
            logger.error("Error logging cache metrics", e);
        }
    }

    /** @return true when the shutdown was interrupted; the caller then skips cache clearing */
    boolean shutdown() {
        if (authorizedPlayerCache.totalRequests() > 0 && logger.isDebugEnabled()) {
            logger.debug(messages.get("cache.stats_final"),
                    authorizedPlayerCache.hits(), authorizedPlayerCache.misses(),
                    authorizedPlayerCache.formatHitRate());
        }
        try {
            scheduler.shutdown();
            if (!scheduler.awaitTermination(5, TimeUnit.SECONDS)) {
                scheduler.shutdownNow();
            }
            return false;
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
            scheduler.shutdownNow();
            if (logger.isWarnEnabled()) {
                logger.warn(messages.get("cache.interrupted_shutdown"));
            }
            return true;
        }
    }

    AuthCache.CacheStats getStats() {
        // Converge to the size cap before reading counts, so tests and the capacity warning
        // never see entries that async Caffeine maintenance has not evicted yet.
        authorizedPlayerCache.cleanUp();
        premiumStatusCache.cleanUp();
        return new AuthCache.CacheStats(
                authorizedPlayerCache.size(),
                bruteForceTracker.size(),
                premiumStatusCache.size(),
                authorizedPlayerCache.hits(),
                authorizedPlayerCache.misses(),
                maxSize,
                ttlMinutes
        );
    }
}
