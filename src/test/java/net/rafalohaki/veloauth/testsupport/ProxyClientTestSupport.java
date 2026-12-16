package net.rafalohaki.veloauth.testsupport;

import org.geysermc.mcprotocollib.auth.GameProfile;
import org.geysermc.mcprotocollib.network.ClientSession;
import org.geysermc.mcprotocollib.network.factory.ClientNetworkSessionFactory;
import org.geysermc.mcprotocollib.protocol.MinecraftProtocol;

import java.util.UUID;

/** Real-client fixtures shared by the opt-in Velocity smoke and journey tests. */
public final class ProxyClientTestSupport {

    private ProxyClientTestSupport() {
    }

    public record OptInServer(String host, int port) {
    }

    public static OptInServer requireOptInServer(
            String hostProperty, String portProperty, String scriptHint) {
        String host = System.getProperty(hostProperty);
        org.junit.jupiter.api.Assumptions.assumeTrue(
                host != null && !host.isBlank(), "Run through " + scriptHint);
        return new OptInServer(host, Integer.getInteger(portProperty, 25565));
    }

    public static ClientSession createClient(String host, int port, UUID playerId, String username) {
        MinecraftProtocol protocol = new MinecraftProtocol(new GameProfile(playerId, username), null);
        return ClientNetworkSessionFactory.factory()
                .setAddress(host, port)
                .setProtocol(protocol)
                .setPacketHandlerExecutor(Runnable::run)
                .create();
    }

    public static void disconnectIfConnected(ClientSession client, String reason) {
        if (client != null && client.isConnected()) {
            client.disconnect(reason);
        }
    }
}
