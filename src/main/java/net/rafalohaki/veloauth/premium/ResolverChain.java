package net.rafalohaki.veloauth.premium;

import net.rafalohaki.veloauth.alert.PremiumResolverAlertService;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/** Executes every enabled resolver in parallel; {@link PremiumQuorum} decides the verdict. */
final class ResolverChain {

    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");

    private final Logger logger;
    private final List<PremiumResolver> resolvers;
    private final PremiumResolverAlertService alertService;
    private final PremiumQuorum quorum;

    ResolverChain(Logger logger, List<PremiumResolver> resolvers,
                  PremiumResolverAlertService alertService, PremiumQuorum quorum) {
        this.logger = logger;
        this.resolvers = resolvers;
        this.alertService = alertService;
        this.quorum = quorum;
    }

    /** @return the quorum verdict, or null when no resolver is enabled */
    PremiumResolution resolveOrNull(String trimmed) {
        List<PremiumResolver> enabledResolvers = resolvers.stream()
                .filter(PremiumResolver::enabled)
                .toList();
        if (enabledResolvers.isEmpty()) {
            return null;
        }
        List<PremiumResolver> fallbackResolvers = enabledResolvers.stream()
                .filter(resolver -> isFallbackOnly(resolver.id()))
                .toList();
        List<PremiumResolver> primaryResolvers = enabledResolvers.stream()
                .filter(resolver -> !isFallbackOnly(resolver.id()))
                .toList();
        ResolverResults results = executeResolversInParallel(primaryResolvers, trimmed);
        if (shouldUseMinecraftServicesFallback(results, fallbackResolvers)) {
            results = results.merge(executeResolversInParallel(fallbackResolvers, trimmed));
        }
        return quorum.selectBestResult(results, trimmed);
    }

    private static boolean isFallbackOnly(String resolverId) {
        return ResolverResults.MINECRAFT_SERVICES_ID.equals(resolverId);
    }

    private static boolean shouldUseMinecraftServicesFallback(
            ResolverResults results, List<PremiumResolver> fallbackResolvers) {
        if (fallbackResolvers.isEmpty()) {
            return false;
        }
        PremiumResolution mojang = results.byId(ResolverResults.MOJANG_ID);
        if (mojang == null || !mojang.isUnknown()) {
            return false;
        }
        String reason = mojang.message();
        return !"upstream rate limit".equals(reason) && !"http 429".equals(reason);
    }

    private ResolverResults executeResolversInParallel(
            List<PremiumResolver> enabledResolvers, String trimmed) {
        ConcurrentHashMap<String, PremiumResolution> byResolver = new ConcurrentHashMap<>();
        List<CompletableFuture<Void>> futures = enabledResolvers.stream()
                .map(resolver -> createResolverFuture(resolver, trimmed, byResolver))
                .toList();
        awaitResolverFutures(futures);
        return new ResolverResults(Map.copyOf(byResolver));
    }

    private CompletableFuture<Void> createResolverFuture(
            PremiumResolver resolver, String trimmed,
            ConcurrentHashMap<String, PremiumResolution> byResolver) {
        return CompletableFuture.runAsync(
                () -> byResolver.put(resolver.id(), executeResolver(resolver, trimmed)),
                VirtualThreadExecutorProvider.getVirtualExecutor());
    }

    private PremiumResolution executeResolver(PremiumResolver resolver, String trimmed) {
        try {
            PremiumResolution resolution = normalizeResolution(resolver, resolver.resolve(trimmed), trimmed);
            logResolution(resolver, trimmed, resolution);
            // API responded (premium or offline) = success; unknown = treated as failure for alerting
            recordAlertMetric(resolver.id(), !resolution.isUnknown());
            return resolution;
        } catch (Exception e) {
            logResolverFailure(resolver, trimmed, e);
            recordAlertMetric(resolver.id(), false);
            return PremiumResolution.unknown(resolver.id(), e.getMessage());
        }
    }

    private PremiumResolution normalizeResolution(
            PremiumResolver resolver, PremiumResolution resolution, String requestName) {
        String source = resolver.id();
        if (resolution == null) {
            return PremiumResolution.unknown(source, "null resolution");
        }
        source = resolution.source() != null ? resolution.source() : source;
        String canonical = resolution.canonicalUsername() != null
                ? resolution.canonicalUsername() : requestName;
        if (resolution.status() == PremiumResolution.PremiumStatus.PREMIUM) {
            return validatePremiumResolution(resolution, source, canonical, requestName);
        } else if (resolution.status() == PremiumResolution.PremiumStatus.OFFLINE) {
            return PremiumResolution.offline(requestName, source, resolution.message());
        } else {
            return PremiumResolution.unknown(source, resolution.message());
        }
    }

    private PremiumResolution validatePremiumResolution(
            PremiumResolution resolution, String source, String canonical, String requestName) {
        if (resolution.uuid() == null) {
            return PremiumResolution.unknown(source, "missing uuid");
        }
        if (!canonical.equalsIgnoreCase(requestName)) {
            if (logger.isDebugEnabled()) {
                logger.debug(PREMIUM_MARKER,
                        "[PremiumResolver] username mismatch {} vs {} from {}",
                        canonical, requestName, source);
            }
            return PremiumResolution.offline(requestName, source, "username mismatch with canonical name");
        }
        return PremiumResolution.premium(resolution.uuid(), canonical, source);
    }

    private void recordAlertMetric(String resolverId, boolean success) {
        if (alertService != null) {
            alertService.recordResolution(resolverId, success);
        }
    }

    private void logResolution(PremiumResolver resolver, String trimmed, PremiumResolution resolution) {
        if (!logger.isDebugEnabled()) {
            return;
        }
        if (resolution.isPremium()) {
            logger.debug(PREMIUM_MARKER, "[PARALLEL] {} returned PREMIUM for {}", resolver.id(), trimmed);
        } else if (resolution.isOffline()) {
            logger.debug(PREMIUM_MARKER, "[PARALLEL] {} returned OFFLINE for {}", resolver.id(), trimmed);
        } else {
            logger.debug(PREMIUM_MARKER, "[PARALLEL] {} returned UNKNOWN for {}: {}",
                    resolver.id(), trimmed, resolution.message());
        }
    }

    private void logResolverFailure(PremiumResolver resolver, String trimmed, Exception e) {
        if (logger.isWarnEnabled()) {
            logger.warn(PREMIUM_MARKER, "[PARALLEL] {} failed for {}: {}",
                    resolver.id(), trimmed, e.getMessage());
        }
    }

    private void awaitResolverFutures(List<CompletableFuture<Void>> futures) {
        try {
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]))
                    .join();
        } catch (Exception e) {
            if (logger.isDebugEnabled()) {
                logger.debug(PREMIUM_MARKER, "[PARALLEL] Error waiting for resolvers: {}", e.getMessage());
            }
        }
    }
}
