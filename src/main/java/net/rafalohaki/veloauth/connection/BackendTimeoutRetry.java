package net.rafalohaki.veloauth.connection;

import net.rafalohaki.veloauth.util.PlayerMessages;

import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import org.slf4j.Logger;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Retries a timed-out backend connection once without leaving the auth server. */
final class BackendTimeoutRetry {

    private static final int MAX_RETRY_ATTEMPTS = 3;

    private final ConnectionManager lifecycle;
    private final Settings settings;
    private final Messages messages;
    private final Logger logger;
    private final TransferNotifier notifier;

    BackendTimeoutRetry(
            ConnectionManager lifecycle,
            Settings settings,
            Messages messages,
            Logger logger,
            TransferNotifier notifier) {
        this.lifecycle = lifecycle;
        this.settings = settings;
        this.messages = messages;
        this.logger = logger;
        this.notifier = notifier;
    }

    boolean handleTimeoutRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts) {
        if (!validateTimeoutRetryConditions(player, state, attempts)) {
            return false;
        }

        state.retryAttempts().incrementAndGet();
        if (lifecycle.isStale(state)) {
            return false;
        }
        PlayerMessages.sendIfNotEmpty(player, playerMessage(
                player, settings, messages, "connection.retry", NamedTextColor.YELLOW));

        schedule(player, state, targetServer, serverName);
        return true;
    }

    private boolean validateTimeoutRetryConditions(
            Player player, PlayerTransferState state, int attempts) {
        if (lifecycle.isStale(state) || !player.isActive() || attempts >= MAX_RETRY_ATTEMPTS) {
            return false;
        }
        if (!state.timeoutRetryActive().compareAndSet(false, true)) {
            return false;
        }
        return !lifecycle.isStale(state);
    }

    private void schedule(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        lifecycle.scheduleOwnedTask(state, state.timeoutRetry(), 400, TimeUnit.MILLISECONDS,
                () -> executeRetry(player, state, targetServer, serverName));
    }

    private void executeRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        try {
            if (lifecycle.isStale(state)) {
                return;
            }
            if (!isPlayerActiveOnAuthServer(player)) {
                state.timeoutRetryActive().set(false);
                return;
            }
            if (!state.beginBackendConnection(lifecycle)) {
                resetRetryActiveIfCurrent(state);
                logger.debug("Backend transfer already active for {} - skipping timeout retry",
                        player.getUsername());
                return;
            }
            executeClaimedRetry(player, state, targetServer, serverName);
        } catch (RuntimeException failure) {
            state.endBackendConnection(lifecycle);
            if (!lifecycle.isStale(state)) {
                state.timeoutRetryActive().set(false);
                logger.error("Error scheduling retry after timeout for {}: {}",
                        player.getUsername(), failure.getMessage());
            }
        }
    }

    private void executeClaimedRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (lifecycle.isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            resetRetryActiveIfCurrent(state);
            state.endBackendConnection(lifecycle);
            return;
        }
        CompletableFuture<ConnectionRequestBuilder.Result> connection =
                lifecycle.startConnectionIfCurrent(player, state, targetServer);
        if (connection == null) {
            state.endBackendConnection(lifecycle);
            return;
        }
        connection.whenComplete((result, failure) -> {
            try {
                handleRetryResult(player, state, serverName, result, failure);
            } finally {
                state.endBackendConnection(lifecycle);
            }
        });
    }

    private void resetRetryActiveIfCurrent(PlayerTransferState state) {
        if (!lifecycle.isStale(state)) {
            state.timeoutRetryActive().set(false);
        }
    }

    private void handleRetryResult(
            Player player,
            PlayerTransferState state,
            String serverName,
            ConnectionRequestBuilder.Result result,
            Throwable failure) {
        if (lifecycle.isStale(state)) {
            return;
        }
        state.timeoutRetryActive().set(false);

        if (failure != null) {
            logger.warn("Retry after timeout failed for {} -> {}: {}",
                    player.getUsername(), serverName, failure.getMessage());
            notifier.sendGameErrorIfCurrent(player, state);
            return;
        }

        if (result != null && result.isSuccessful()) {
            if (!lifecycle.resetTasksIfCurrent(state, false)) {
                return;
            }
            state.retryAttempts().set(0);
            if (logger.isDebugEnabled()) {
                logger.debug("Retry after timeout succeeded for {} -> {}",
                        player.getUsername(), serverName);
            }
        } else {
            String reason = KickReasonRenderer.renderPlain(result);
            logger.warn("Retry after timeout not successful for {} -> {}: {}",
                    player.getUsername(), serverName, reason);
            notifier.sendGameErrorIfCurrent(player, state);
        }
    }

    private boolean isPlayerActiveOnAuthServer(Player player) {
        return player.isActive() && lifecycle.isPlayerOnAuthServer(player);
    }
}
