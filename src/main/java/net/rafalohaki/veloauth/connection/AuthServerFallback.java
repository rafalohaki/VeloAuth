package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;

/**
 * Routes a player back through the auth server after a failed backend transfer, then retries
 * the backend.
 */
final class AuthServerFallback {

    private static final int MAX_RETRY_ATTEMPTS = 3;

    private final ConnectionManager lifecycle;
    private final Settings settings;
    private final Logger logger;
    private final TransferNotifier notifier;

    AuthServerFallback(
            ConnectionManager lifecycle, Settings settings, Logger logger, TransferNotifier notifier) {
        this.lifecycle = lifecycle;
        this.settings = settings;
        this.logger = logger;
        this.notifier = notifier;
    }

    boolean attempt(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts) {
        if (lifecycle.isStale(state)) {
            return false;
        }
        RegisteredServer authServer = lifecycle.validateAndGetAuthServer(player, state);
        if (authServer == null || lifecycle.isPlayerOnAuthServer(player)) {
            return false;
        }

        if (!lifecycle.resetTasksIfCurrent(state, false) || lifecycle.isStale(state)) {
            return false;
        }
        state.retryAttempts().incrementAndGet();
        if (lifecycle.isStale(state)) {
            return false;
        }
        if (logger.isInfoEnabled()) {
            logger.info("Attempting fallback for player {} (attempt {}/{}): send to auth server then retry backend {}",
                    player.getUsername(), attempts + 1, MAX_RETRY_ATTEMPTS, serverName);
        }

        schedule(player, state, authServer, targetServer, serverName);
        return true;
    }

    private void schedule(
            Player player,
            PlayerTransferState state,
            RegisteredServer authServer,
            RegisteredServer targetServer,
            String serverName) {
        CompletableFuture<ConnectionRequestBuilder.Result> connection =
                lifecycle.startConnectionIfCurrent(player, state, authServer);
        if (connection == null) {
            return;
        }
        connection.whenComplete((limboResult, failure) ->
                handleResult(player, state, targetServer, serverName, limboResult, failure));
    }

    private void handleResult(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            ConnectionRequestBuilder.Result limboResult,
            Throwable failure) {
        if (lifecycle.isStale(state)) {
            return;
        }
        if (failure != null || limboResult == null || !limboResult.isSuccessful()) {
            if (!lifecycle.isStale(state)) {
                logger.warn("Fallback to auth server for {} failed: {}",
                        player.getUsername(), failureReason(limboResult, failure));
            }
            notifier.sendGameErrorIfCurrent(player, state);
            return;
        }
        scheduleRetryAfterLimbo(player, state, targetServer, serverName);
    }

    private String failureReason(
            ConnectionRequestBuilder.Result limboResult, Throwable failure) {
        if (failure != null) {
            return failure.getMessage();
        }
        if (limboResult == null) {
            return "null result";
        }
        return KickReasonRenderer.renderPlain(limboResult);
    }

    private void scheduleRetryAfterLimbo(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        lifecycle.scheduleOwnedTask(state, state.pendingTransfer(),
                settings.getAutoTransferDelayMillis(), TimeUnit.MILLISECONDS, () -> {
            if (lifecycle.isStale(state) || !player.isActive()
                    || !lifecycle.isPlayerOnAuthServer(player)) {
                return;
            }
            VirtualThreadExecutorProvider.submitTask(() -> {
                if (!lifecycle.isStale(state)) {
                    executeRetryAfterLimbo(player, state, targetServer, serverName);
                }
            });
        });
    }

    private void executeRetryAfterLimbo(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (lifecycle.isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            return;
        }
        if (!state.beginBackendConnection(lifecycle)) {
            logger.debug("Backend transfer already active for {} - skipping limbo retry",
                    player.getUsername());
            return;
        }
        try {
            executeClaimedRetry(player, state, targetServer, serverName);
        } catch (CompletionException failure) {
            if (!lifecycle.isStale(state)) {
                logger.error("Error while retrying backend transfer for {}: {}",
                        player.getUsername(), failure.getMessage(), failure);
                notifier.sendGameErrorIfCurrent(player, state);
            }
        } finally {
            state.endBackendConnection(lifecycle);
        }
    }

    private void executeClaimedRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (lifecycle.isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            return;
        }
        CompletableFuture<ConnectionRequestBuilder.Result> connection =
                lifecycle.startConnectionIfCurrent(player, state, targetServer);
        if (connection == null) {
            return;
        }
        ConnectionRequestBuilder.Result retry = connection.join();
        if (!retry.isSuccessful() && !lifecycle.isStale(state)) {
            logger.warn("Retry to connect {} to {} after auth server failed: {}",
                    player.getUsername(), serverName, KickReasonRenderer.renderPlain(retry));
            notifier.sendGameErrorIfCurrent(player, state);
        }
    }

    private boolean isPlayerActiveOnAuthServer(Player player) {
        return player.isActive() && lifecycle.isPlayerOnAuthServer(player);
    }
}
