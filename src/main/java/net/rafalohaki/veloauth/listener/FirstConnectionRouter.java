package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.connection.ConnectionManager;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry.Operation;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.function.BooleanSupplier;

/** Routes a first server connection: premium/Floodgate bypass, auth-server hop, forced-host capture. */
final class FirstConnectionRouter {

    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");
    private static final String MSG_CONNECTION_ERROR_GENERIC = "connection.error.generic";
    private static final String MSG_CONNECTION_ERROR_NO_SERVERS = "connection.error.no_servers";

    private final ConnectionManager connectionManager;
    private final ConnectionLifecycleRegistry connectionLifecycleRegistry;
    private final ServerRouteGuard guard;
    private final Logger logger;

    FirstConnectionRouter(ConnectionManager connectionManager,
                          ConnectionLifecycleRegistry connectionLifecycleRegistry,
                          ServerRouteGuard guard,
                          Logger logger) {
        this.connectionManager = connectionManager;
        this.connectionLifecycleRegistry = connectionLifecycleRegistry;
        this.guard = guard;
        this.logger = logger;
    }

    EventTask handle(ServerPreConnectEvent event,
                     Player player,
                     RegisteredServer targetServer,
                     String targetServerName,
                     Settings.PremiumSettings premiumSettings,
                     Settings.FloodgateSettings floodgateSettings,
                     Operation operation) {
        boolean targetIsAuthServer = connectionManager.isAuthServer(targetServer);
        if (RoutingPolicy.shouldBypassAuthServerForPremium(player, premiumSettings)) {
            return handlePremiumBypass(event, player, targetServer, targetServerName,
                    targetIsAuthServer, premiumSettings, operation);
        }
        // Floodgate authenticated Bedrock during the handshake; limbo redirects break Geyser.
        if (RoutingPolicy.shouldBypassAuthServer(player, floodgateSettings)) {
            return handleFloodgateBypass(event, player, targetServer, targetServerName,
                    targetIsAuthServer, floodgateSettings, operation);
        }
        routeUnauthenticated(event, player, targetServer, targetServerName,
                targetIsAuthServer, operation);
        return null;
    }

    private EventTask handlePremiumBypass(
            ServerPreConnectEvent event, Player player, RegisteredServer targetServer,
            String targetServerName, boolean targetIsAuthServer,
            Settings.PremiumSettings premiumSettings, Operation operation) {
        if (targetIsAuthServer) {
            return EventTask.resumeWhenComplete(selectInitialBackendAsync(
                    event, player, () -> RoutingPolicy.shouldBypassAuthServerForPremium(player, premiumSettings),
                    PREMIUM_MARKER, "Premium", operation));
        }
        logger.info(PREMIUM_MARKER, "Premium player {} -> {} (skipping auth server)",
                player.getUsername(), targetServerName);
        guard.allowIfCurrent(event, targetServer, operation);
        return null;
    }

    private EventTask handleFloodgateBypass(
            ServerPreConnectEvent event, Player player, RegisteredServer targetServer,
            String targetServerName, boolean targetIsAuthServer,
            Settings.FloodgateSettings floodgateSettings, Operation operation) {
        if (targetIsAuthServer) {
            return EventTask.resumeWhenComplete(selectInitialBackendAsync(
                    event, player, () -> RoutingPolicy.shouldBypassAuthServer(player, floodgateSettings),
                    AUTH_MARKER, "Floodgate", operation));
        }
        logger.info("[FLOODGATE] Bedrock player {} -> {} (skipping auth server)",
                player.getUsername(), targetServerName);
        guard.allowIfCurrent(event, targetServer, operation);
        return null;
    }

    private void routeUnauthenticated(
            ServerPreConnectEvent event, Player player, RegisteredServer targetServer,
            String targetServerName, boolean targetIsAuthServer, Operation operation) {
        if (targetIsAuthServer) {
            if (guard.prepareAuthServerIfCurrent(event, player, targetServer, operation)) {
                logger.debug("First connection {} -> auth server - allowing", player.getUsername());
            }
            return;
        }

        // Velocity already resolved forced-hosts; capture the target before the redirect.
        connectionLifecycleRegistry.runIfCurrent(operation,
                () -> connectionManager.setForcedHostTarget(player, targetServerName));

        Optional<RegisteredServer> authServer = connectionManager.resolveAuthServer();
        if (authServer.isPresent()) {
            if (guard.prepareAuthServerIfCurrent(event, player, authServer.get(), operation)) {
                logger.debug("First connection {} -> {} - redirecting to auth server (forced host target saved)",
                        player.getUsername(), targetServerName);
            }
        } else {
            logger.error("Auth server '{}' not found! Player {} cannot connect.",
                    connectionManager.getAuthServerName(), player.getUsername());
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
        }
    }

    private CompletableFuture<Void> selectInitialBackendAsync(
            ServerPreConnectEvent event, Player player, BooleanSupplier bypassStillAllowed,
            Marker marker, String bypassType, Operation operation) {
        return connectionManager.findAvailableBackendServerForInitialConnectionAsync(player)
                .handle((backend, throwable) -> {
                    Optional<RegisteredServer> resolvedBackend =
                            Objects.requireNonNullElse(backend, Optional.empty());
                    boolean applied = connectionLifecycleRegistry.runIfCurrent(operation, () ->
                            applyInitialBackendSelection(event, player, resolvedBackend, throwable,
                                    bypassStillAllowed, marker, bypassType));
                    if (!applied) {
                        event.setResult(ServerPreConnectEvent.ServerResult.denied());
                    }
                    return null;
                });
    }

    private void applyInitialBackendSelection(
            ServerPreConnectEvent event, Player player, Optional<RegisteredServer> backend,
            Throwable throwable, BooleanSupplier bypassStillAllowed, Marker marker, String bypassType) {
        if (throwable != null) {
            logger.error(marker, "Failed to select initial backend for {} player {}",
                    bypassType, player.getUsername(), throwable);
            guard.denyInitialConnection(event, player, MSG_CONNECTION_ERROR_GENERIC);
        } else if (!player.isActive()) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
        } else if (!guard.isInitialBypassStillAllowed(bypassStillAllowed)) {
            guard.denyInitialConnection(event, player, MSG_CONNECTION_ERROR_GENERIC);
        } else if (backend.isPresent()) {
            RegisteredServer target = backend.get();
            logger.info(marker, "{} player {} -> {} (skipping auth server)",
                    bypassType, player.getUsername(), target.getServerInfo().getName());
            event.setResult(ServerPreConnectEvent.ServerResult.allowed(target));
        } else {
            logger.error(marker, "No backend available for {} player {} while bypassing auth server",
                    bypassType, player.getUsername());
            guard.denyInitialConnection(event, player, MSG_CONNECTION_ERROR_NO_SERVERS);
        }
    }
}
