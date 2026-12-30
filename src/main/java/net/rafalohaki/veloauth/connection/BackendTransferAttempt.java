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

import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;

/** Executes one backend connection attempt for a current player generation and reports its outcome. */
final class BackendTransferAttempt {

    private static final int MAX_RETRY_ATTEMPTS = 3;

    private final ConnectionManager lifecycle;
    private final BackendSelector backendSelector;
    private final Settings settings;
    private final Logger logger;
    private final Messages messages;
    private final TransferNotifier notifier;
    private final AuthServerFallback fallback;
    private final BackendTimeoutRetry timeoutRetry;

    BackendTransferAttempt(
            ConnectionManager lifecycle,
            BackendSelector backendSelector,
            Settings settings,
            Logger logger,
            Messages messages,
            TransferNotifier notifier,
            TransferFailureHandlers failureHandlers) {
        this.lifecycle = lifecycle;
        this.backendSelector = backendSelector;
        this.settings = settings;
        this.logger = logger;
        this.messages = messages;
        this.notifier = notifier;
        this.fallback = failureHandlers.fallback();
        this.timeoutRetry = failureHandlers.timeoutRetry();
    }

    BackendTransferOutcome transfer(Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state) || !lifecycle.resetTasksIfCurrent(state, false)) {
            return BackendTransferOutcome.REJECTED;
        }
        try {
            return startBackendTransfer(player, state);
        } catch (RuntimeException failure) {
            return reject(player, state, failure);
        }
    }

    /** Runs a later transfer step inside the same failure boundary as {@link #transfer}. */
    BackendTransferOutcome guarded(
            Player player, PlayerTransferState state, Supplier<BackendTransferOutcome> step) {
        try {
            return step.get();
        } catch (RuntimeException failure) {
            return reject(player, state, failure);
        }
    }

    private BackendTransferOutcome reject(Player player, PlayerTransferState state, RuntimeException failure) {
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        logger.error("Error transferring player to backend: {}", player.getUsername(), failure);
        notifier.sendGameErrorIfCurrent(player, state);
        return BackendTransferOutcome.REJECTED;
    }

    private BackendTransferOutcome startBackendTransfer(
            Player player, PlayerTransferState state) {
        Optional<RegisteredServer> backendServer =
                backendSelector.resolveForcedHostTarget(player, state);
        if (backendServer.isEmpty()) {
            backendServer = backendSelector.findAvailableBackendServer(state);
        }
        if (backendServer.isEmpty()) {
            return BackendTransferOutcome.WAITING_FOR_BACKEND;
        }

        RegisteredServer targetServer = backendServer.get();
        String serverName = targetServer.getServerInfo().getName();
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }

        PlayerMessages.sendIfNotEmpty(player, playerMessage(
                player, settings, messages, "connection.connecting", NamedTextColor.YELLOW));
        if (logger.isDebugEnabled()) {
            logger.debug(messages.get(
                    "player.transfer.backend.attempt", player.getUsername(), serverName));
        }
        return executeBackendTransfer(player, state, targetServer, serverName);
    }

    /** Runs a transfer against an already selected backend; empty selections belong to the wait loop. */
    BackendTransferOutcome executeBackendTransfer(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (!player.isActive()) {
            if (logger.isDebugEnabled()) {
                logger.debug("Player {} is no longer active - skipping transfer to {}",
                        player.getUsername(), serverName);
            }
            return BackendTransferOutcome.REJECTED;
        }

        int attempts = state.retryAttempts().get();
        if (attempts >= MAX_RETRY_ATTEMPTS) {
            logger.warn("Player {} exceeded transfer retry limit ({}) - aborting",
                    player.getUsername(), MAX_RETRY_ATTEMPTS);
            state.retryAttempts().set(0);
            if (lifecycle.resetTasksIfCurrent(state, false)) {
                notifier.sendGameError(player);
            }
            return BackendTransferOutcome.REJECTED;
        }

        if (!state.beginBackendConnection(lifecycle)) {
            logger.debug("Backend transfer already active for {} - coalescing duplicate request",
                    player.getUsername());
            return BackendTransferOutcome.COALESCED;
        }
        try {
            return performTransfer(player, state, targetServer, serverName, attempts);
        } finally {
            state.endBackendConnection(lifecycle);
        }
    }

    private BackendTransferOutcome performTransfer(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts) {
        try {
            if (lifecycle.isStale(state)) {
                return BackendTransferOutcome.REJECTED;
            }
            if (!player.isActive()) {
                logger.debug("Player {} disconnected before transfer started", player.getUsername());
                return BackendTransferOutcome.REJECTED;
            }

            CompletableFuture<ConnectionRequestBuilder.Result> connection =
                    lifecycle.startConnectionIfCurrent(player, state, targetServer);
            if (connection == null) {
                return BackendTransferOutcome.REJECTED;
            }
            ConnectionRequestBuilder.Result result = connection.join();
            return handleTransferResult(player, state, targetServer, serverName, attempts, result);
        } catch (CompletionException failure) {
            if (lifecycle.isStale(state)) {
                return BackendTransferOutcome.REJECTED;
            }
            return handleCompletionException(
                    player, state, targetServer, serverName, attempts, failure);
        } catch (RuntimeException failure) {
            if (lifecycle.isStale(state)) {
                return BackendTransferOutcome.REJECTED;
            }
            logTransferError(player, serverName, failure);
            notifier.sendGameErrorIfCurrent(player, state);
            return BackendTransferOutcome.REJECTED;
        }
    }

    private void logTransferError(Player player, String serverName, RuntimeException failure) {
        if (logger.isErrorEnabled()) {
            logger.error("Error transferring player {} to server {}: {}",
                    player.getUsername(), serverName, failure.getMessage(), failure);
        }
    }

    private BackendTransferOutcome handleTransferResult(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts,
            ConnectionRequestBuilder.Result result) {
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (!player.isActive()) {
            lifecycle.finishIfCurrent(state, false);
            logger.debug("Player {} disconnected while connecting to {} - skipping result handling",
                    player.getUsername(), serverName);
            return BackendTransferOutcome.REJECTED;
        }
        if (result.isSuccessful()) {
            // Keep the connection-owned state so a later /login after a session expiry can
            // reach a backend; the next cycle starts from a clean retry budget.
            if (!lifecycle.resetTasksIfCurrent(state, true)) {
                return BackendTransferOutcome.REJECTED;
            }
            state.retryAttempts().set(0);
            if (logger.isDebugEnabled()) {
                logger.debug(messages.get(
                        "player.transfer.backend.success", player.getUsername(), serverName));
            }
            return BackendTransferOutcome.CONNECTED;
        }
        return handleFailedTransfer(player, state, targetServer, serverName, attempts, result);
    }

    private BackendTransferOutcome handleFailedTransfer(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts,
            ConnectionRequestBuilder.Result result) {
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (logger.isWarnEnabled()) {
            logger.warn("Failed to transfer player {} to server {} (Status: {}): {}",
                    player.getUsername(), serverName, result.getStatus(),
                    KickReasonRenderer.renderPlain(result));
        }
        if (fallback.attempt(player, state, targetServer, serverName, attempts)) {
            return BackendTransferOutcome.FALLBACK_TO_AUTH;
        }
        String reason = KickReasonRenderer.renderPlain(result);
        notifier.sendGameErrorIfCurrent(player, state, reason);
        return BackendTransferOutcome.REJECTED;
    }

    private BackendTransferOutcome handleCompletionException(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts,
            CompletionException failure) {
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (failure.getCause() instanceof TimeoutException
                && timeoutRetry.handleTimeoutRetry(player, state, targetServer, serverName, attempts)) {
            return BackendTransferOutcome.RETRYING_TIMEOUT;
        }
        logger.error("Error transferring player {} to server {}", player.getUsername(), serverName, failure);
        notifier.sendGameErrorIfCurrent(player, state);
        return BackendTransferOutcome.REJECTED;
    }
}
