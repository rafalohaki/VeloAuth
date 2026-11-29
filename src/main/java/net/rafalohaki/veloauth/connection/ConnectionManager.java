package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerPing;
import com.velocitypowered.api.scheduler.ScheduledTask;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.authserver.AuthServerProvider;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import org.slf4j.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/** Owns player transfer generations and routes players between Velocity, auth and backends. */
public class ConnectionManager {

    private final ConcurrentMap<UUID, PlayerTransferState> transferStates = new ConcurrentHashMap<>();
    private final AtomicLong transferGeneration = new AtomicLong();

    private final ReentrantLock taskLifecycleLock = new ReentrantLock();
    private final AtomicBoolean closed = new AtomicBoolean();

    private final VeloAuth plugin;
    private final Settings settings;
    private final Logger logger;
    private final Messages messages;
    private final AuthServerProvider authServerProvider;
    private final BackendSelector backendSelector;
    private final BackendTransferCoordinator backendTransferCoordinator;
    private final AuthServerTransfer authServerTransfer;

    public ConnectionManager(VeloAuth plugin,
                             AuthCache authCache, Settings settings, Messages messages) {
        this(plugin, authCache, settings, messages,
                initializedExternalProvider(plugin, settings));
    }

    /** Creates a connection manager against the restart-scoped auth-server topology. */
    public ConnectionManager(VeloAuth plugin,
                             AuthCache authCache, Settings settings, Messages messages,
                             AuthServerProvider authServerProvider) {
        this.plugin = plugin;
        this.settings = settings;
        this.logger = plugin.getLogger();
        this.messages = messages;
        this.authServerProvider = authServerProvider;
        this.backendSelector = new BackendSelector(
                plugin.getServer(), authServerProvider, settings, logger, this);
        this.backendTransferCoordinator = new BackendTransferCoordinator(
                this, backendSelector, authCache, settings, logger, messages);
        this.authServerTransfer = new AuthServerTransfer(this, settings, messages, logger);

        if (logger.isDebugEnabled()) {
            logger.debug(messages.get("connection.manager.initialized", authServerProvider.serverName()));
        }
    }

    private static AuthServerProvider initializedExternalProvider(VeloAuth plugin, Settings settings) {
        AuthServerProvider provider = AuthServerProvider.forExternal(
                plugin.getServer(), settings.getAuthServerName(), plugin.getLogger());
        provider.start();
        return provider;
    }

    /** Starts a new concrete-player generation; only this boundary may replace another owner. */
    public void beginTransferSession(Player player) {
        UUID playerId = player.getUniqueId();
        PlayerTransferState replacement = new PlayerTransferState(
                playerId, player, transferGeneration.incrementAndGet());
        PlayerTransferState displaced;
        taskLifecycleLock.lock();
        try {
            if (closed.get()) {
                return;
            }
            displaced = transferStates.put(playerId, replacement);
        } finally {
            taskLifecycleLock.unlock();
        }
        if (displaced != null) {
            displaced.cancelTasks();
        }
    }

    @SuppressWarnings("PMD.CompareObjectsWithEquals") // Concrete Velocity Player identity owns the generation.
    PlayerTransferState currentState(Player player) {
        UUID playerId = player.getUniqueId();
        taskLifecycleLock.lock();
        try {
            if (closed.get()) {
                return null;
            }
            PlayerTransferState current = transferStates.get(playerId);
            // PostLogin is the sole generation-creation boundary. Never lazily recreate state for
            // a concrete Player retired by /logout or DisconnectEvent.
            return current != null && current.owner() == player ? current : null;
        } finally {
            taskLifecycleLock.unlock();
        }
    }

    @SuppressWarnings("PMD.CompareObjectsWithEquals") // State identity is the generation token.
    private boolean isCurrent(PlayerTransferState state) {
        return transferStates.get(state.playerId()) == state;
    }

    boolean isStale(PlayerTransferState state) {
        return closed.get() || !isCurrent(state);
    }

    boolean resetTasksIfCurrent(PlayerTransferState state, boolean clearForcedHostTarget) {
        if (!isCurrent(state)) {
            return false;
        }
        state.cancelTasks();
        if (clearForcedHostTarget) {
            state.forcedHostTarget().set(null);
        }
        return true;
    }

    boolean finishIfCurrent(PlayerTransferState state, boolean clearForcedHostTarget) {
        if (!transferStates.remove(state.playerId(), state)) {
            return false;
        }
        state.cancelTasks();
        if (clearForcedHostTarget) {
            state.forcedHostTarget().set(null);
        }
        return true;
    }

    /** Transfers the player to the auth server once a ping confirms it is ready. */
    public CompletableFuture<Boolean> transferToAuthServerAsync(Player player) {
        PlayerTransferState state = currentState(player);
        return state == null
                ? CompletableFuture.completedFuture(false)
                : authServerTransfer.transfer(player, state);
    }

    RegisteredServer validateAndGetAuthServer(
            Player player, @javax.annotation.Nullable PlayerTransferState state) {
        Optional<RegisteredServer> authServer = authServerProvider.resolve();

        if (authServer.isEmpty()) {
            if (state != null && isStale(state)) {
                return null;
            }
            logger.error("Auth server '{}' is not registered!",
                    authServerProvider.serverName());

            if (state == null || !isStale(state)) {
                player.disconnect(playerMessage(
                        player, settings, messages,
                        "connection.error.auth_server", NamedTextColor.RED));
            }
            return null;
        }

        return authServer.get();
    }

    CompletableFuture<ConnectionRequestBuilder.Result> startConnectionIfCurrent(
            Player player, PlayerTransferState state, RegisteredServer targetServer) {
        return startIoIfAllowed(state, () -> player.createConnectionRequest(targetServer)
                .connect()
                .orTimeout(settings.getConnectionTimeoutSeconds(), TimeUnit.SECONDS));
    }

    CompletableFuture<ServerPing> startPingIfAllowed(
            @javax.annotation.Nullable PlayerTransferState state, RegisteredServer targetServer) {
        return startIoIfAllowed(state, () -> targetServer.ping()
                .orTimeout(settings.getPingTimeoutMillis(), TimeUnit.MILLISECONDS));
    }

    private <T> CompletableFuture<T> startIoIfAllowed(
            @javax.annotation.Nullable PlayerTransferState state,
            Supplier<CompletableFuture<T>> initiation) {
        taskLifecycleLock.lock();
        try {
            if (isIoOwnerUnavailable(state)) {
                return null;
            }
            return initiation.get();
        } finally {
            taskLifecycleLock.unlock();
        }
    }

    boolean isIoOwnerUnavailable(@javax.annotation.Nullable PlayerTransferState state) {
        return closed.get() || (state != null && !isCurrent(state));
    }

    /** Transfers a player to a backend server, reporting whether the request was accepted. */
    public boolean transferToBackend(Player player) {
        return backendTransferCoordinator.transfer(player).accepted();
    }

    /** Selects the first reachable non-auth backend in {@code try} order, honoring strict forced hosts. */
    public CompletableFuture<Optional<RegisteredServer>> findAvailableBackendServerForInitialConnectionAsync(
            Player player) {
        return backendSelector.findAvailableBackendServerForInitialConnectionAsync(player);
    }

    /** Saves the intended server before the auth redirect so forced-host routing survives it. */
    public void setForcedHostTarget(Player player, String serverName) {
        PlayerTransferState state = currentState(player);
        if (state == null || isStale(state)) {
            return;
        }
        state.forcedHostTarget().set(serverName);
        if (logger.isDebugEnabled()) {
            logger.debug("Saved forced host target '{}' for player UUID: {}",
                    serverName, player.getUniqueId());
        }
    }

    /** Checks whether the player currently sits on the auth server (limbo). */
    public boolean isPlayerOnAuthServer(Player player) {
        return player.getCurrentServer()
                .map(ServerConnection::getServer)
                .map(authServerProvider::isAuthServer)
                .orElse(false);
    }

    /** Returns the restart-scoped auth-server name used by routing and forced-host exclusion. */
    public String getAuthServerName() {
        return authServerProvider.serverName();
    }

    /** Returns the usable auth-server registration, never a partially started embedded listener. */
    public Optional<RegisteredServer> resolveAuthServer() {
        return authServerProvider.resolve();
    }

    /** Checks the exact auth-server identity for the current topology. */
    public boolean isAuthServer(RegisteredServer server) {
        return authServerProvider.isAuthServer(server);
    }

    /** Correlates UUID and name for the embedded redirect; failures disconnect and fail closed. */
    public boolean prepareAuthServerConnection(Player player) {
        AuthServerProvider.Preparation preparation = authServerProvider.prepare(player);
        if (preparation == AuthServerProvider.Preparation.READY) {
            return true;
        }

        String messageKey = switch (preparation) {
            case CAPACITY_REACHED -> "embedded.disconnect.overloaded";
            case UNSUPPORTED_PROTOCOL -> "embedded.disconnect.unsupported_protocol";
            case UNAVAILABLE -> "embedded.disconnect.unavailable";
            case READY -> throw new IllegalStateException("READY preparation handled above");
        };
        logger.warn("Auth-server preparation rejected player {} (reason={})",
                player.getUsername(), preparation);
        if (preparation == AuthServerProvider.Preparation.UNSUPPORTED_PROTOCOL) {
            player.disconnect(playerMessage(
                    player, settings, messages, messageKey, NamedTextColor.RED,
                    authServerProvider.compatibilityDescription()));
        } else {
            player.disconnect(playerMessage(
                    player, settings, messages, messageKey, NamedTextColor.RED));
        }
        return false;
    }

    /** Auto-transfers a verified player after the ViaVersion synchronization delay. */
    public void autoTransferFromAuthServerToBackend(Player player) {
        backendTransferCoordinator.autoTransferFromAuthServerToBackend(player);
    }

    boolean scheduleOwnedTask(
            PlayerTransferState state,
            AtomicReference<ScheduledTask> taskSlot,
            long delay,
            TimeUnit unit,
            Runnable action) {
        ScheduledTaskRegistry.PreparedTask prepared;
        taskLifecycleLock.lock();
        try {
            if (isStale(state)) {
                return false;
            }
            prepared = ScheduledTaskRegistry.prepare(taskSlot, () -> {
                if (!isStale(state)) {
                    action.run();
                }
            });
        } finally {
            taskLifecycleLock.unlock();
        }
        prepared.cancelPrevious();
        prepared.schedule(callback ->
                plugin.getServer().getScheduler().buildTask(plugin, callback)
                        .delay(delay, unit)
                        .schedule());
        return true;
    }

    /** Clears transfer state only when the concrete disconnecting connection still owns it. */
    @SuppressWarnings("PMD.CompareObjectsWithEquals") // Concrete Velocity Player identity owns the state.
    public void clearTransferState(Player player) {
        PlayerTransferState state = transferStates.get(player.getUniqueId());
        if (state == null || state.owner() != player
                || !transferStates.remove(state.playerId(), state)) {
            return;
        }
        state.forcedHostTarget().set(null);
        state.cancelTasks();
    }

    /** Closes the manager, cancelling every pending transfer task and clearing all state. */
    public void shutdown() {
        List<PlayerTransferState> statesToCancel;
        taskLifecycleLock.lock();
        try {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            statesToCancel = new ArrayList<>(transferStates.values());
            transferStates.clear();
        } finally {
            taskLifecycleLock.unlock();
        }

        statesToCancel.forEach(PlayerTransferState::cancelTasks);

        logger.info("ConnectionManager shut down");
    }

    /** Logs every registered server and the configured auth-server resolution at debug level. */
    public void debugServers() {
        if (logger.isDebugEnabled()) {
            logger.debug(messages.get("connection.servers.available"));

            plugin.getServer().getAllServers().forEach(server -> {
                String name = server.getServerInfo().getName();
                String address = server.getServerInfo().getAddress().toString();
                logger.debug("  - {} ({})", name, address);
            });

            logger.debug(messages.get("connection.picolimbo.server", authServerProvider.serverName()));
        }

        Optional<RegisteredServer> authServer = authServerProvider.resolve();

        if (authServer.isEmpty()) {
            if (logger.isErrorEnabled()) {
                logger.error(messages.get("connection.picolimbo.error"),
                    authServerProvider.serverName());
            }
        } else {
            if (logger.isDebugEnabled()) {
                logger.debug(messages.get("connection.picolimbo.found",
                        authServerProvider.serverName(),
                        authServer.get().getServerInfo().getAddress()));
            }
        }
    }
}
