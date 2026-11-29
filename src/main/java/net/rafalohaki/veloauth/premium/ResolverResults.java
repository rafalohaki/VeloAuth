package net.rafalohaki.veloauth.premium;

import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Per-resolver result bag keyed by resolver id. */
record ResolverResults(Map<String, PremiumResolution> byResolver) {

    static final String MOJANG_ID = ResolverConfig.MOJANG.id();
    static final String MINECRAFT_SERVICES_ID = ResolverConfig.MINECRAFT_SERVICES.id();
    static final Set<String> AUTHORITATIVE_IDS = Set.of(MOJANG_ID, MINECRAFT_SERVICES_ID);

    ResolverResults merge(ResolverResults other) {
        Map<String, PremiumResolution> merged = new HashMap<>(byResolver);
        merged.putAll(other.byResolver);
        return new ResolverResults(Map.copyOf(merged));
    }

    List<PremiumResolution> premiumResultsByPriority() {
        List<Map.Entry<String, PremiumResolution>> entries = byResolver.entrySet().stream()
                .filter(entry -> entry.getValue() != null && entry.getValue().isPremium())
                .sorted(Comparator
                        .comparingInt((Map.Entry<String, PremiumResolution> entry) ->
                                resolverPriority(entry.getKey()))
                        .thenComparing(Map.Entry::getKey))
                .toList();
        return entries.stream().map(Map.Entry::getValue).toList();
    }

    PremiumResolution byId(String id) {
        return byResolver.get(id);
    }

    boolean authoritativeParticipated() {
        return byResolver.containsKey(MOJANG_ID)
                || byResolver.containsKey(MINECRAFT_SERVICES_ID);
    }

    PremiumResolution authoritativeOfflineResult() {
        PremiumResolution mojang = byResolver.get(MOJANG_ID);
        if (mojang != null && mojang.isOffline()) {
            return mojang;
        }
        PremiumResolution minecraftServices = byResolver.get(MINECRAFT_SERVICES_ID);
        return minecraftServices != null && minecraftServices.isOffline()
                ? minecraftServices
                : null;
    }

    List<PremiumResolution> nonAuthoritativeResults() {
        return byResolver.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .filter(entry -> !AUTHORITATIVE_IDS.contains(entry.getKey())
                        && entry.getValue() != null)
                .map(Map.Entry::getValue)
                .toList();
    }

    private static int resolverPriority(String resolverId) {
        if (MOJANG_ID.equals(resolverId)) {
            return 0;
        }
        return AUTHORITATIVE_IDS.contains(resolverId) ? 1 : 2;
    }
}
