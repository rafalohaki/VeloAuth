package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.connection.ConnectionManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry.Operation;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;

/** Applies pre-connect outcomes only while the connection generation is current. */
final class ServerRouteGuard {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");

    private final ConnectionLifecycleRegistry connectionLifecycleRegistry;
    private final ConnectionManager connectionManager;
    private final Settings settings;
    private final Messages messages;
    private final Logger logger;

    ServerRouteGuard(ConnectionLifecycleRegistry connectionLifecycleRegistry,
                     ConnectionManager connectionManager,
                     Settings settings,
                     Messages messages,
                     Logger logger) {
        this.connectionLifecycleRegistry = connectionLifecycleRegistry;
        this.connectionManager = connectionManager;
        this.settings = settings;
        this.messages = messages;
        this.logger = logger;
    }

    boolean isCurrent(Operation operation) {
        return connectionLifecycleRegistry.isCurrent(operation);
    }

    boolean allowIfCurrent(
            ServerPreConnectEvent event, RegisteredServer targetServer, Operation operation) {
        boolean allowed = connectionLifecycleRegistry.runIfCurrent(operation,
                () -> event.setResult(ServerPreConnectEvent.ServerResult.allowed(targetServer)));
        if (!allowed) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
        }
        return allowed;
    }

    boolean prepareAuthServerIfCurrent(
            ServerPreConnectEvent event, Player player, RegisteredServer targetServer,
            Operation operation) {
        AtomicBoolean prepared = new AtomicBoolean();
        boolean executed = connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            if (connectionManager.prepareAuthServerConnection(player)) {
                prepared.set(true);
                event.setResult(ServerPreConnectEvent.ServerResult.allowed(targetServer));
            }
        });
        if (!executed || !prepared.get()) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
        }
        return executed && prepared.get();
    }

    boolean isInitialBypassStillAllowed(BooleanSupplier bypassStillAllowed) {
        try {
            return bypassStillAllowed.getAsBoolean();
        } catch (RuntimeException exception) {
            logger.error(SECURITY_MARKER,
                    "Failed to revalidate auth-server bypass after backend selection", exception);
            return false;
        }
    }

    /** Denies the initial connection and closes it; a bare denial would leave the client waiting. */
    void denyInitialConnection(
            ServerPreConnectEvent event, Player player, String messageKey) {
        event.setResult(ServerPreConnectEvent.ServerResult.denied());
        if (player.isActive()) {
            player.disconnect(playerMessage(player, settings, messages, messageKey, NamedTextColor.RED));
        }
    }
}
