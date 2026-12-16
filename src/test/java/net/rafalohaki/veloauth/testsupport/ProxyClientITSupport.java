package net.rafalohaki.veloauth.testsupport;

import org.geysermc.mcprotocollib.network.ClientSession;
import org.junit.jupiter.api.AfterEach;

/** Shared client lifecycle for the opt-in Velocity integration tests. */
public abstract class ProxyClientITSupport {

    protected ClientSession client;

    @AfterEach
    void disconnectClient() {
        ProxyClientTestSupport.disconnectIfConnected(client, disconnectReason());
    }

    protected abstract String disconnectReason();
}
