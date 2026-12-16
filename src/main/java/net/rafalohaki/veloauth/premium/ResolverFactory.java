package net.rafalohaki.veloauth.premium;

import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.config.Settings.PremiumResolverSettings;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Builds the configured resolver chain and reports its configuration. */
final class ResolverFactory {

    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");
    /** Below this, an upstream ceiling refuses ordinary logins instead of pacing them. */
    private static final int MIN_SANE_REQUESTS_PER_MINUTE = 10;

    private ResolverFactory() {
    }

    static List<PremiumResolver> createDefaultResolvers(Logger logger, PremiumResolverSettings settings) {
        int timeoutMs = Math.max(100, settings.getRequestTimeoutMs());
        int maxWaitMs = settings.getRateLimit().getMaxWaitMillis();
        List<PremiumResolver> resolverList = new ArrayList<>();
        Map<String, UpstreamRateLimiter> rateLimiters = new HashMap<>();
        for (ResolverConfig config : ResolverConfig.values()) {
            UpstreamRateLimiter limiter = rateLimiters.computeIfAbsent(
                    config.rateLimitGroup(), group -> UpstreamRateLimiter.perMinute(
                            group, requestsPerMinute(config, settings), maxWaitMs));
            resolverList.add(new ConfigurablePremiumResolver(
                    logger, isEnabled(config, settings), timeoutMs, config, limiter));
        }
        return Collections.unmodifiableList(resolverList);
    }

    static void logResolverConfiguration(Logger logger, PremiumResolverSettings rs) {
        if (!logger.isInfoEnabled()) {
            return;
        }
        logger.info(PREMIUM_MARKER,
                "[PremiumResolver] Config - Mojang (with official Minecraft Services fallback): {}, "
                        + "Ashcon: {}, Wpme: {}",
                rs.isMojangEnabled(), rs.isAshconEnabled(), rs.isWpmeEnabled());
        Settings.ResolverRateLimitSettings limits = rs.getRateLimit();
        logger.info(PREMIUM_MARKER,
                "[PremiumResolver] Upstream request ceiling per minute - Mojang: {}, Ashcon: {}, "
                        + "Wpme: {} (max wait {}ms, 0 = unlimited)",
                limits.getMojangRequestsPerMinute(),
                limits.getAshconRequestsPerMinute(),
                limits.getWpmeRequestsPerMinute(),
                limits.getMaxWaitMillis());
    }

    /** Flags ceilings that are more likely a mistake than a choice; both directions are silent otherwise. */
    static void warnAboutRiskyUpstreamBudgets(Logger logger, PremiumResolverSettings rs) {
        if (!logger.isWarnEnabled()) {
            return;
        }
        for (ResolverConfig config : ResolverConfig.values()) {
            if (isEnabled(config, rs) && !config.isFallbackOnly()) {
                warnAboutUpstreamBudget(logger, config.id(), requestsPerMinute(config, rs),
                        config.reportedLimitPerMinute());
            }
        }
    }

    private static void warnAboutUpstreamBudget(Logger logger, String resolverId, int requestsPerMinute,
                                                int reportedProviderLimit) {
        if (requestsPerMinute == 0) {
            logger.warn(PREMIUM_MARKER,
                    "[PremiumResolver] {} request ceiling disabled — a join wave of new players can "
                            + "exceed the provider's own limit", resolverId);
        } else if (requestsPerMinute < MIN_SANE_REQUESTS_PER_MINUTE) {
            logger.warn(PREMIUM_MARKER,
                    "[PremiumResolver] {} ceiling of {}/min is very low — ordinary logins will be "
                            + "refused rather than paced", resolverId, requestsPerMinute);
        } else if (reportedProviderLimit != ResolverConfig.UNKNOWN_REPORTED_LIMIT
                && requestsPerMinute > reportedProviderLimit) {
            logger.warn(PREMIUM_MARKER,
                    "[PremiumResolver] {} ceiling of {}/min exceeds the commonly reported {}/min "
                            + "limit, and an idle burst adds up to 25% more",
                    resolverId, requestsPerMinute, reportedProviderLimit);
        }
    }

    private static boolean isEnabled(ResolverConfig config, PremiumResolverSettings settings) {
        return switch (config) {
            case MOJANG -> settings.isMojangEnabled();
            case ASHCON -> settings.isAshconEnabled();
            case WPME -> settings.isWpmeEnabled();
            case MINECRAFT_SERVICES -> settings.isMojangEnabled();
        };
    }

    private static int requestsPerMinute(ResolverConfig config, PremiumResolverSettings settings) {
        Settings.ResolverRateLimitSettings limits = settings.getRateLimit();
        return switch (config) {
            case MOJANG -> limits.getMojangRequestsPerMinute();
            case ASHCON -> limits.getAshconRequestsPerMinute();
            case WPME -> limits.getWpmeRequestsPerMinute();
            case MINECRAFT_SERVICES -> limits.getMojangRequestsPerMinute();
        };
    }
}
