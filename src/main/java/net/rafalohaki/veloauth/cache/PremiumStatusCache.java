package net.rafalohaki.veloauth.cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Expiry;
import net.rafalohaki.veloauth.i18n.Messages;
import org.slf4j.Logger;

import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Premium-status cache: lowercase nickname to entry, per-entry TTL, short negative TTL. */
final class PremiumStatusCache {

    private static final long NEGATIVE_PREMIUM_TTL_MINUTES = 5;

    private static final Expiry<String, AuthCache.PremiumCacheEntry> PREMIUM_EXPIRY =
            new Expiry<>() {
                @Override
                public long expireAfterCreate(String key, AuthCache.PremiumCacheEntry value, long currentTime) {
                    return TimeUnit.MILLISECONDS.toNanos(value.getTtlMillis());
                }

                @Override
                public long expireAfterUpdate(String key, AuthCache.PremiumCacheEntry value,
                                              long currentTime, long currentDuration) {
                    return TimeUnit.MILLISECONDS.toNanos(value.getTtlMillis());
                }

                @Override
                public long expireAfterRead(String key, AuthCache.PremiumCacheEntry value,
                                            long currentTime, long currentDuration) {
                    return currentDuration;
                }
            };

    private final Cache<String, AuthCache.PremiumCacheEntry> cache;
    private final Logger logger;
    private final Messages messages;
    private final int premiumTtlHours;
    private final double premiumRefreshThreshold;

    PremiumStatusCache(int maxPremiumCache, int premiumTtlHours, double premiumRefreshThreshold,
                       Logger logger, Messages messages) {
        this.cache = VeloAuthCaches.variableTtl(maxPremiumCache, PREMIUM_EXPIRY);
        this.premiumTtlHours = premiumTtlHours;
        this.premiumRefreshThreshold = premiumRefreshThreshold;
        this.logger = logger;
        this.messages = messages;
    }

    void remove(String nickname) {
        if (nickname == null || nickname.isEmpty()) {
            return;
        }
        AuthCache.PremiumCacheEntry removed =
                cache.asMap().remove(nickname.toLowerCase(Locale.ROOT));
        if (removed != null && logger.isDebugEnabled()) {
            logger.debug(messages.get("cache.debug.premium.removed"),
                    nickname, removed.isPremium());
        }
    }

    void add(String nickname, UUID premiumUuid) {
        if (nickname == null || nickname.isEmpty()) {
            return;
        }
        String key = nickname.toLowerCase(Locale.ROOT);
        long ttlMillis = (premiumUuid == null)
                ? TimeUnit.MINUTES.toMillis(NEGATIVE_PREMIUM_TTL_MINUTES)
                : TimeUnit.HOURS.toMillis(premiumTtlHours);
        cache.put(key, new AuthCache.PremiumCacheEntry(
                premiumUuid != null, premiumUuid, ttlMillis, premiumRefreshThreshold));
        if (logger.isDebugEnabled()) {
            logger.debug("{} | nickname: {}, premium entry: {}, TTL: {}h, threshold: {}",
                    messages.get("cache.debug.premium.added"),
                    nickname,
                    premiumUuid != null,
                    premiumTtlHours,
                    premiumRefreshThreshold);
        }
    }

    @javax.annotation.Nullable
    AuthCache.PremiumCacheEntry get(@javax.annotation.Nullable String nickname) {
        if (nickname == null || nickname.isEmpty()) {
            return null;
        }
        return cache.getIfPresent(nickname.toLowerCase(Locale.ROOT));
    }

    Optional<AuthCache.PremiumCacheEntry> find(@javax.annotation.Nullable String nickname) {
        return Optional.ofNullable(get(nickname));
    }

    void clear() {
        cache.invalidateAll();
    }

    void cleanUp() {
        cache.cleanUp();
    }

    int size() {
        return (int) Math.min(Integer.MAX_VALUE, cache.estimatedSize());
    }
}
