package net.rafalohaki.veloauth.premium;

import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.InetAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.function.Function;

/**
 * Admission control for cold external lookups: per-source budget, global concurrency ceiling
 * and single-flight deduplication per nickname. Cache and DB hits never enter this gate.
 */
final class ExternalLookupGate {

    private static final String RESOLVER_SERVICE = "resolver-service";
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");

    private final Logger logger;
    private final PremiumLookupAdmissionController admissionController;
    private final Semaphore externalLookupPermits;
    private final ConcurrentHashMap<String, CompletableFuture<PremiumResolution>> inFlight =
            new ConcurrentHashMap<>();
    private final PremiumResolutionCache cache;
    private volatile boolean shuttingDown;

    ExternalLookupGate(Logger logger,
                       PremiumLookupAdmissionController admissionController,
                       int maxConcurrentLookups,
                       PremiumResolutionCache cache) {
        if (maxConcurrentLookups <= 0) {
            throw new IllegalArgumentException("maxConcurrentLookups must be > 0");
        }
        this.logger = logger;
        this.admissionController = admissionController;
        this.externalLookupPermits = new Semaphore(maxConcurrentLookups, true);
        this.cache = cache;
    }

    /** Admits one external lookup for the source, then joins an in-flight lookup for the nickname. */
    PremiumResolution resolve(String username, String cacheKey, InetAddress sourceAddress,
                              Function<String, PremiumResolution> externalLookup) {
        if (!admissionController.tryAcquire(sourceAddress)) {
            logger.debug(PREMIUM_MARKER,
                    "[PremiumResolver] External lookup budget exhausted for source {}",
                    sourceAddress.getHostAddress());
            return PremiumResolution.unknown(RESOLVER_SERVICE, "source lookup budget exhausted");
        }
        return resolveSingleFlight(username, cacheKey, externalLookup);
    }

    private PremiumResolution resolveSingleFlight(
            String username, String cacheKey, Function<String, PremiumResolution> externalLookup) {
        if (shuttingDown) {
            return PremiumResolution.unknown(RESOLVER_SERVICE, "resolver service shutting down");
        }

        CompletableFuture<PremiumResolution> leaderFuture = new CompletableFuture<>();
        CompletableFuture<PremiumResolution> existing = inFlight.putIfAbsent(cacheKey, leaderFuture);
        if (existing != null) {
            return existing.join();
        }

        PremiumResolution refreshedCacheEntry = cache.get(cacheKey);
        if (refreshedCacheEntry != null) {
            leaderFuture.complete(refreshedCacheEntry);
            inFlight.remove(cacheKey, leaderFuture);
            return refreshedCacheEntry;
        }

        if (!externalLookupPermits.tryAcquire()) {
            PremiumResolution saturated = PremiumResolution.unknown(
                    RESOLVER_SERVICE, "global lookup capacity exhausted");
            leaderFuture.complete(saturated);
            inFlight.remove(cacheKey, leaderFuture);
            logger.debug(PREMIUM_MARKER,
                    "[PremiumResolver] Global external lookup capacity exhausted for {}", username);
            return saturated;
        }

        try {
            PremiumResolution resolution = externalLookup.apply(username);
            leaderFuture.complete(resolution);
            return resolution;
        } catch (RuntimeException e) {
            PremiumResolution failed = PremiumResolution.unknown(
                    RESOLVER_SERVICE, "external lookup failed");
            leaderFuture.complete(failed);
            logger.warn(PREMIUM_MARKER,
                    "[PremiumResolver] External lookup failed for {}: {}", username, e.getMessage());
            return failed;
        } finally {
            if (!leaderFuture.isDone()) {
                leaderFuture.complete(PremiumResolution.unknown(
                        RESOLVER_SERVICE, "external lookup failed"));
            }
            externalLookupPermits.release();
            inFlight.remove(cacheKey, leaderFuture);
        }
    }

    /** Releases pending single-flight waiters; later lookups fail closed as shutting down. */
    void shutdown() {
        shuttingDown = true;
        PremiumResolution shutdownResolution = PremiumResolution.unknown(
                RESOLVER_SERVICE, "resolver service shutting down");
        inFlight.values().forEach(future -> future.complete(shutdownResolution));
        inFlight.clear();
        admissionController.clear();
    }
}
