package net.rafalohaki.veloauth.premium;

import net.rafalohaki.veloauth.alert.PremiumResolverAlertService;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.config.Settings.PremiumResolverSettings;
import net.rafalohaki.veloauth.database.PremiumUuidDao;
import net.rafalohaki.veloauth.model.PremiumUuid;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Premium resolution facade: memory cache, database cache, then external lookups through
 * {@link ExternalLookupGate}; the resolver chain and quorum live behind {@link ResolverChain}.
 */
public class PremiumResolverService {

    private static final Pattern VALID_USERNAME = Pattern.compile("^\\w{3,16}$");
    private static final String RESOLVER_SERVICE = "resolver-service";
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");
    private static final int DEFAULT_MAX_LOOKUPS_PER_IP_PER_MINUTE = 30;
    private static final int DEFAULT_MAX_CONCURRENT_LOOKUPS = 32;

    private final Logger logger;
    private final PremiumUuidDao dao;
    private final ResolverChain chain;
    private final PremiumResolutionCache cache;
    private final ExternalLookupGate gate;

    public PremiumResolverService(Logger logger, Settings settings, PremiumUuidDao premiumUuidDao) {
        this(logger, settings, premiumUuidDao, null);
    }

    public PremiumResolverService(Logger logger, Settings settings, PremiumUuidDao premiumUuidDao,
                                  PremiumResolverAlertService alertService) {
        this.logger = Objects.requireNonNull(logger, "logger");
        PremiumResolverSettings rs = Objects.requireNonNull(settings, "settings").getPremiumResolverSettings();
        this.dao = Objects.requireNonNull(premiumUuidDao, "premiumUuidDao");

        ResolverFactory.logResolverConfiguration(logger, rs);
        List<PremiumResolver> resolvers = ResolverFactory.createDefaultResolvers(logger, rs);
        long premiumTtlMillis = Math.max(0L, rs.getHitTtlMinutes()) * 60_000L;
        long missTtlMillis = Math.max(0L, rs.getMissTtlMinutes()) * 60_000L;
        int configuredMaxSize = rs.getMemoryCacheMaxSize();
        int maxCacheSize = configuredMaxSize > 0 ? configuredMaxSize : 10_000;
        this.cache = new PremiumResolutionCache(premiumTtlMillis, missTtlMillis, maxCacheSize);
        this.chain = new ResolverChain(logger, resolvers, alertService, new PremiumQuorum(logger));
        this.gate = new ExternalLookupGate(logger,
                new PremiumLookupAdmissionController(positiveOrDefault(rs.getMaxLookupsPerIpPerMinute(),
                        DEFAULT_MAX_LOOKUPS_PER_IP_PER_MINUTE)),
                positiveOrDefault(rs.getMaxConcurrentLookups(), DEFAULT_MAX_CONCURRENT_LOOKUPS),
                cache);

        if (premiumTtlMillis == 0 && logger.isWarnEnabled()) {
            logger.warn(PREMIUM_MARKER, "[PremiumResolver] hitTtlMinutes = 0 — premium cache disabled, every login will query API!");
        }
        if (missTtlMillis == 0 && logger.isWarnEnabled()) {
            logger.warn(PREMIUM_MARKER, "[PremiumResolver] missTtlMinutes = 0 — miss cache disabled, every unknown player will query API!");
        }
        ResolverFactory.warnAboutRiskyUpstreamBudgets(logger, rs);
    }

    PremiumResolverService(Logger logger,
                           PremiumUuidDao premiumUuidDao,
                           List<PremiumResolver> resolvers,
                           long premiumTtlMillis,
                           long missTtlMillis) {
        this(logger, premiumUuidDao, resolvers, premiumTtlMillis, missTtlMillis,
                DEFAULT_MAX_LOOKUPS_PER_IP_PER_MINUTE, DEFAULT_MAX_CONCURRENT_LOOKUPS);
    }

    PremiumResolverService(Logger logger,
                           PremiumUuidDao premiumUuidDao,
                           List<PremiumResolver> resolvers,
                           long premiumTtlMillis,
                           long missTtlMillis,
                           int maxLookupsPerIpPerMinute,
                           int maxConcurrentLookups) {
        this.logger = Objects.requireNonNull(logger, "logger");
        this.dao = Objects.requireNonNull(premiumUuidDao, "premiumUuidDao");
        this.chain = new ResolverChain(logger,
                List.copyOf(Objects.requireNonNull(resolvers, "resolvers")),
                null, new PremiumQuorum(logger));
        this.cache = new PremiumResolutionCache(
                Math.max(0L, premiumTtlMillis), Math.max(0L, missTtlMillis), 10_000);
        this.gate = new ExternalLookupGate(logger,
                new PremiumLookupAdmissionController(maxLookupsPerIpPerMinute),
                maxConcurrentLookups, cache);
    }

    private static int positiveOrDefault(int configured, int fallback) {
        return configured > 0 ? configured : fallback;
    }

    public PremiumResolution resolve(String username) {
        return resolve(username, null);
    }

    /** A null address is reserved for trusted internal refreshes and tests. */
    public PremiumResolution resolve(String username, InetAddress sourceAddress) {
        if (username == null || username.isBlank()) {
            return PremiumResolution.offline(username, RESOLVER_SERVICE, "empty username");
        }
        String trimmed = username.trim();
        if (!VALID_USERNAME.matcher(trimmed).matches()) {
            return PremiumResolution.offline(trimmed, RESOLVER_SERVICE, "invalid characters");
        }
        String cacheKey = trimmed.toLowerCase(Locale.ROOT);

        PremiumResolution cached = cache.get(cacheKey);
        if (cached != null) {
            debug("[PremiumResolver] memory cache hit {} -> {}", trimmed, cached.status());
            return cached;
        }
        PremiumResolution databaseCached = resolveFromDatabaseCache(trimmed, cacheKey);
        if (databaseCached != null) {
            return databaseCached;
        }
        return gate.resolve(trimmed, cacheKey, sourceAddress,
                name -> resolveFromApi(name, cacheKey));
    }

    private void debug(String format, Object... arguments) {
        if (logger.isDebugEnabled()) {
            logger.debug(PREMIUM_MARKER, format, arguments);
        }
    }

    private PremiumResolution resolveFromDatabaseCache(String trimmed, String cacheKey) {
        Optional<PremiumUuid> dbResult = dao.findByNickname(trimmed);
        if (dbResult.isPresent() && cache.isDatabaseEntryFresh(dbResult.get())) {
            PremiumUuid premiumUuid = dbResult.get();
            PremiumResolution result = PremiumResolution.premium(
                    premiumUuid.getUuid(), trimmed, RESOLVER_SERVICE + "-db-cache");
            cache.store(cacheKey, result);
            if (logger.isInfoEnabled()) {
                logger.info(PREMIUM_MARKER, "[PremiumResolver] database cache hit {} -> {} (UUID: {})",
                        trimmed, result.status(), premiumUuid.getUuid());
            }
            return result;
        }
        if (dbResult.isPresent() && logger.isDebugEnabled()) {
            logger.debug(PREMIUM_MARKER,
                    "[PremiumResolver] DB cache entry for {} stale (lastSeen age > hit-ttl) — refreshing from API",
                    trimmed);
        }
        return null;
    }

    /** A chain with no enabled resolver keeps the historical "defaulting offline" contract. */
    private PremiumResolution resolveFromApi(String trimmed, String cacheKey) {
        PremiumResolution offlineCandidate = chain.resolveOrNull(trimmed);
        if (offlineCandidate != null) {
            cache.store(cacheKey, offlineCandidate);
            return offlineCandidate;
        }
        if (logger.isWarnEnabled()) {
            logger.warn(PREMIUM_MARKER, "[PremiumResolver] No premium resolvers enabled - defaulting offline");
        }
        PremiumResolution disabled = PremiumResolution.offline(trimmed, RESOLVER_SERVICE, "no resolvers enabled");
        cache.store(cacheKey, disabled);
        return disabled;
    }

    /** Clears the cache and releases resources; call before DatabaseManager closes. */
    public void shutdown() {
        gate.shutdown();
        long size = cache.invalidateAll();
        if (logger.isDebugEnabled()) {
            logger.debug(PREMIUM_MARKER, "[PremiumResolver] Shutdown complete — cleared {} cached entries", size);
        }
    }
}
