package net.rafalohaki.veloauth.authserver.runtime;

import com.viaversion.viaversion.api.Via;
import com.viaversion.viaversion.api.protocol.ProtocolManager;
import com.viaversion.viaversion.api.protocol.version.ProtocolVersion;
import com.viaversion.viaversion.api.protocol.version.VersionType;

import java.time.Duration;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Complete release protocol matrix exposed once the private ViaVersion mappings are usable. */
record ViaProtocolDiscovery(
        Set<Integer> supportedProtocols, int maximumProtocol, String maximumVersionName) {

    private static final int MINIMUM_PROTOCOL = 47; // Minecraft 1.8.x
    private static final String MINIMUM_VERSION_NAME = "1.8";
    private static final Duration MAPPING_TIMEOUT = Duration.ofSeconds(30);

    static ViaProtocolDiscovery awaitReady() {
        awaitMappings();
        return discover();
    }

    private static void awaitMappings() {
        ProtocolManager manager = Via.getManager().getProtocolManager();
        long deadline = System.nanoTime() + MAPPING_TIMEOUT.toNanos();
        while (!manager.hasLoadedMappings()) {
            if (manager.checkForMappingCompletion(true)) {
                continue;
            }
            if (System.nanoTime() >= deadline) {
                throw new IllegalStateException("ViaVersion mappings did not load within "
                        + MAPPING_TIMEOUT.toSeconds() + " seconds");
            }
            try {
                TimeUnit.MILLISECONDS.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted while loading ViaVersion mappings", e);
            }
        }
    }

    private static ViaProtocolDiscovery discover() {
        requireLegacyBase();
        ProtocolManager manager = Via.getManager().getProtocolManager();
        Set<Integer> supported = new HashSet<>();
        ProtocolVersion maximum = ProtocolVersion.v1_8;
        String maximumName = MINIMUM_VERSION_NAME;
        for (ProtocolVersion client : ProtocolVersion.getProtocols()) {
            if (!isSupportedRelease(client)) {
                continue;
            }
            requireProtocolPath(manager, client);
            supported.add(client.getVersion());
            if (client.getVersion() > maximum.getVersion()) {
                maximum = client;
                maximumName = client.getName();
            }
        }
        requireCompleteMatrix(supported, maximum.getVersion());
        return new ViaProtocolDiscovery(
                Set.copyOf(supported), maximum.getVersion(), maximumName);
    }

    private static void requireLegacyBase() {
        if (ProtocolVersion.v1_8.getVersion() != MINIMUM_PROTOCOL
                || ProtocolVersion.v1_8.getVersionType() != VersionType.RELEASE) {
            throw new IllegalStateException(
                    "Downloaded ViaVersion does not expose the Minecraft 1.8 base protocol");
        }
    }

    private static boolean isSupportedRelease(ProtocolVersion client) {
        return client.getVersionType() == VersionType.RELEASE
                && client.getVersion() >= MINIMUM_PROTOCOL;
    }

    private static void requireProtocolPath(ProtocolManager manager, ProtocolVersion client) {
        if (client.getVersion() != MINIMUM_PROTOCOL
                && manager.getProtocolPath(client, ProtocolVersion.v1_8) == null) {
            throw new IllegalStateException(
                    "ViaVersion has no required protocol path " + client.getName() + " -> 1.8");
        }
    }

    private static void requireCompleteMatrix(Set<Integer> supported, int maximumProtocol) {
        if (!supported.contains(MINIMUM_PROTOCOL) || !supported.contains(maximumProtocol)) {
            throw new IllegalStateException(
                    "ViaVersion does not expose a complete Minecraft 1.8+ protocol matrix");
        }
    }
}
