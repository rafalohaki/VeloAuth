package net.rafalohaki.veloauth.premium;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Expiry;
import net.rafalohaki.veloauth.cache.VeloAuthCaches;
import net.rafalohaki.veloauth.model.PremiumUuid;

import java.util.concurrent.TimeUnit;

/**
 * Two-tier result cache: premium hits use the hit-ttl, confirmed offline names the miss-ttl,
 * UNKNOWN is never cached. A PREMIUM_UUIDS row is fresh only inside the hit-ttl window.
 */
final class PremiumResolutionCache {

    private final long premiumTtlMillis;
    private final long missTtlMillis;
    private final Cache<String, PremiumResolution> cache;

    PremiumResolutionCache(long premiumTtlMillis, long missTtlMillis, int maxSize) {
        this.premiumTtlMillis = premiumTtlMillis;
        this.missTtlMillis = missTtlMillis;
        this.cache = VeloAuthCaches.variableTtl(maxSize, perEntryExpiry());
    }

    private Expiry<String, PremiumResolution> perEntryExpiry() {
        return new Expiry<>() {
            @Override
            public long expireAfterCreate(String key, PremiumResolution value, long currentTime) {
                return computeTtlNanos(value);
            }

            @Override
            public long expireAfterUpdate(String key, PremiumResolution value,
                                          long currentTime, long currentDuration) {
                return computeTtlNanos(value);
            }

            @Override
            public long expireAfterRead(String key, PremiumResolution value,
                                        long currentTime, long currentDuration) {
                return currentDuration;
            }
        };
    }

    private long computeTtlNanos(PremiumResolution value) {
        long ttlMillis = value.isPremium() ? premiumTtlMillis : missTtlMillis;
        return ttlMillis <= 0L ? 1L : TimeUnit.MILLISECONDS.toNanos(ttlMillis);
    }

    PremiumResolution get(String key) {
        return cache.getIfPresent(key);
    }

    /**
     * A stale PREMIUM_UUIDS row must not authorize a migration after the Mojang UUID changed;
     * entries without a positive verification timestamp and disabled TTL tiers are stale.
     */
    boolean isDatabaseEntryFresh(PremiumUuid entry) {
        long lastSeen = entry.getLastSeen();
        if (lastSeen <= 0L || premiumTtlMillis <= 0L) {
            return false;
        }
        long age = System.currentTimeMillis() - lastSeen;
        return age >= 0 && age <= premiumTtlMillis;
    }

    /** A disabled TTL tier drops the entry instead of storing it with a phantom TTL. */
    void store(String key, PremiumResolution resolution) {
        if (resolution.isUnknown()) {
            cache.invalidate(key);
            return;
        }
        long ttl = resolution.isPremium() ? premiumTtlMillis : missTtlMillis;
        if (ttl <= 0L) {
            cache.invalidate(key);
            return;
        }
        cache.put(key, resolution);
    }

    /** @return the number of entries held before the clear */
    long invalidateAll() {
        long size = cache.estimatedSize();
        cache.invalidateAll();
        cache.cleanUp();
        return size;
    }
}
