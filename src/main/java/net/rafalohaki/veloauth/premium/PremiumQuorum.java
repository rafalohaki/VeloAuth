package net.rafalohaki.veloauth.premium;

import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.List;

/**
 * Quorum policy: (1) all PREMIUM answers must agree on the UUID, Mojang first, conflict =
 * UNKNOWN; (2) authoritative OFFLINE is trusted; (3) authoritative endpoints silent = UNKNOWN
 * (a stale mirror negative opens a name-sniping window); (4) all mirrors OFFLINE only when both
 * authoritative endpoints are disabled; (5) otherwise UNKNOWN (login denied fail-closed).
 */
final class PremiumQuorum {

    private static final String RESOLVER_SERVICE = "resolver-service";
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");

    private final Logger logger;

    PremiumQuorum(Logger logger) {
        this.logger = logger;
    }

    PremiumResolution selectBestResult(ResolverResults results, String trimmed) {
        PremiumResolution premium = selectConsistentPremium(results, trimmed);
        if (premium != null) {
            return finishPremiumSelection(premium, trimmed);
        }
        PremiumResolution authoritativeOffline = results.authoritativeOfflineResult();
        if (authoritativeOffline != null) {
            return logAuthoritativeOffline(trimmed, authoritativeOffline);
        }
        List<PremiumResolution> nonMojang = results.nonAuthoritativeResults();
        PremiumResolution mirrorOffline = selectMirrorOffline(
                nonMojang, !results.authoritativeParticipated(), trimmed);
        if (mirrorOffline != null) {
            return mirrorOffline;
        }
        logQuorumFailure(results, trimmed);
        return PremiumResolution.unknown(RESOLVER_SERVICE,
                "no quorum: mojang=" + statusSummary(results.byId(ResolverResults.MOJANG_ID))
                        + ", minecraft-services=" + statusSummary(results.byId(ResolverResults.MINECRAFT_SERVICES_ID))
                        + ", non-mojang=" + nonMojangSummary(nonMojang));
    }

    private PremiumResolution finishPremiumSelection(PremiumResolution premium, String trimmed) {
        if (premium.isUnknown()) {
            return premium;
        }
        if (logger.isInfoEnabled()) {
            logger.info(PREMIUM_MARKER, "[PARALLEL] Premium confirmed for {} from {}",
                    trimmed, premium.source());
        }
        return premium;
    }

    private PremiumResolution logAuthoritativeOffline(
            String trimmed, PremiumResolution authoritativeOffline) {
        if (logger.isDebugEnabled()) {
            logger.debug(PREMIUM_MARKER,
                    "[PARALLEL] {} resolved as OFFLINE by authoritative resolver ({})",
                    trimmed, authoritativeOffline.source());
        }
        return authoritativeOffline;
    }

    private PremiumResolution selectMirrorOffline(
            List<PremiumResolution> nonMojang, boolean mirrorsOnly, String trimmed) {
        if (!mirrorsOnly || nonMojang.isEmpty()
                || !nonMojang.stream().allMatch(PremiumResolution::isOffline)) {
            return null;
        }
        PremiumResolution offline = nonMojang.get(0);
        debug("[PARALLEL] {} resolved as OFFLINE by mirror quorum ({} resolvers agreed)",
                trimmed, nonMojang.size());
        return offline;
    }

    private PremiumResolution selectConsistentPremium(ResolverResults results, String trimmed) {
        List<PremiumResolution> premiumResults = results.premiumResultsByPriority();
        if (premiumResults.isEmpty()) {
            return null;
        }
        PremiumResolution selected = premiumResults.get(0);
        for (int i = 1; i < premiumResults.size(); i++) {
            PremiumResolution candidate = premiumResults.get(i);
            if (!selected.uuid().equals(candidate.uuid())) {
                logger.error(PREMIUM_MARKER,
                        "[PARALLEL] Conflicting premium UUIDs for {} from {} and {} - denying login",
                        trimmed, selected.source(), candidate.source());
                return PremiumResolution.unknown(RESOLVER_SERVICE,
                        "premium resolver UUID disagreement");
            }
        }
        return selected;
    }

    private void logQuorumFailure(ResolverResults results, String trimmed) {
        if (!logger.isWarnEnabled()) {
            return;
        }
        PremiumResolution mojang = results.byId(ResolverResults.MOJANG_ID);
        PremiumResolution minecraftServices = results.byId(ResolverResults.MINECRAFT_SERVICES_ID);
        List<PremiumResolution> nonMojang = results.nonAuthoritativeResults();
        logger.warn(PREMIUM_MARKER,
                "[PARALLEL] {} UNKNOWN: mojang={} minecraft-services={} non-mojang={} "
                        + "— login will be denied (fail-closed)",
                trimmed, statusSummary(mojang), statusSummary(minecraftServices), nonMojangSummary(nonMojang));
    }

    private void debug(String format, Object... arguments) {
        if (logger.isDebugEnabled()) {
            logger.debug(PREMIUM_MARKER, format, arguments);
        }
    }

    private static String statusLabel(PremiumResolution resolution) {
        if (resolution == null) {
            return "absent";
        }
        if (resolution.isPremium()) {
            return "PREMIUM";
        }
        if (resolution.isOffline()) {
            return "OFFLINE";
        }
        return "UNKNOWN";
    }

    private static String statusSummary(PremiumResolution resolution) {
        String status = statusLabel(resolution);
        if (resolution == null || !resolution.isUnknown()
                || resolution.message() == null || resolution.message().isBlank()) {
            return status;
        }
        StringBuilder safeReason = new StringBuilder();
        for (int index = 0; index < resolution.message().length() && safeReason.length() < 120; index++) {
            char character = resolution.message().charAt(index);
            safeReason.append(Character.isISOControl(character) ? ' ' : character);
        }
        return status + " (" + safeReason + ")";
    }

    private static String nonMojangSummary(List<PremiumResolution> nonMojang) {
        if (nonMojang.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < nonMojang.size(); i++) {
            PremiumResolution r = nonMojang.get(i);
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(r.source()).append('=').append(statusSummary(r));
        }
        return sb.append(']').toString();
    }
}
