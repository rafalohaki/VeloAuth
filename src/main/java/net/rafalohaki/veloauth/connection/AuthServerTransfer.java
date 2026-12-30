package net.rafalohaki.veloauth.connection;

import net.rafalohaki.veloauth.util.PlayerMessages;

import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerPing;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import org.slf4j.Logger;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Pings the auth server and performs the connection transfer once it answers. */
final class AuthServerTransfer {

    private static final int MAX_AUTH_SERVER_WAIT_ATTEMPTS = 3;
    private static final long AUTH_READY_RETRY_DELAY_MILLIS = 50;

    private final ConnectionManager lifecycle;
    private final Settings settings;
    private final Messages messages;
    private final Logger logger;

    AuthServerTransfer(
            ConnectionManager lifecycle, Settings settings, Messages messages, Logger logger) {
        this.lifecycle = lifecycle;
        this.settings = settings;
        this.messages = messages;
        this.logger = logger;
    }

    CompletableFuture<Boolean> transfer(Player player, PlayerTransferState state) {
        if (!lifecycle.resetTasksIfCurrent(state, false)) {
            return CompletableFuture.completedFuture(false);
        }
        try {
            RegisteredServer targetServer = lifecycle.validateAndGetAuthServer(player, state);
            if (targetServer == null) {
                return CompletableFuture.completedFuture(false);
            }

            if (logger.isDebugEnabled()) {
                logger.debug(messages.get("player.transfer.attempt", player.getUsername()));
            }

            return executeTransfer(player, state, targetServer);
        } catch (RuntimeException failure) {
            if (lifecycle.isStale(state)) {
                return CompletableFuture.completedFuture(false);
            }
            logCriticalTransferError(player, failure);
            if (!lifecycle.isStale(state)) {
                player.disconnect(playerMessage(
                        player, settings, messages,
                        "connection.error.auth_connect", NamedTextColor.RED));
            }
            return CompletableFuture.completedFuture(false);
        }
    }

    private void logCriticalTransferError(Player player, RuntimeException failure) {
        if (logger.isErrorEnabled()) {
            logger.error("Critical error transferring player to auth server: {}",
                    player.getUsername(), failure);
        }
    }

    private CompletableFuture<Boolean> executeTransfer(
            Player player, PlayerTransferState state, RegisteredServer targetServer) {
        return waitUntilReady(state, targetServer, 0)
                .thenCompose(ready -> {
                    if (lifecycle.isStale(state)) {
                        return CompletableFuture.completedFuture(false);
                    }
                    if (!ready && logger.isWarnEnabled()) {
                        logger.warn("Auth server not responding to ping after retries - attempting connection anyway...");
                    }

                    CompletableFuture<ConnectionRequestBuilder.Result> connection =
                            lifecycle.startConnectionIfCurrent(player, state, targetServer);
                    if (connection == null) {
                        return CompletableFuture.completedFuture(false);
                    }
                    return connection.handle((result, throwable) ->
                            handleTransferResult(player, state, result, throwable));
                });
    }

    private CompletableFuture<Boolean> waitUntilReady(
            PlayerTransferState state, RegisteredServer targetServer, int attempt) {
        if (lifecycle.isStale(state) || attempt >= MAX_AUTH_SERVER_WAIT_ATTEMPTS) {
            return CompletableFuture.completedFuture(false);
        }

        CompletableFuture<ServerPing> ping = lifecycle.startPingIfAllowed(state, targetServer);
        if (ping == null) {
            return CompletableFuture.completedFuture(false);
        }
        return ping.handle((result, ignored) -> !lifecycle.isStale(state) && result != null)
                .thenCompose(ready -> continueWaiting(state, targetServer, attempt, ready));
    }

    private CompletableFuture<Boolean> continueWaiting(
            PlayerTransferState state, RegisteredServer targetServer, int attempt, Boolean ready) {
        if (lifecycle.isStale(state)) {
            return CompletableFuture.completedFuture(false);
        }
        if (Boolean.TRUE.equals(ready)) {
            return CompletableFuture.completedFuture(true);
        }
        if (attempt >= MAX_AUTH_SERVER_WAIT_ATTEMPTS - 1) {
            return CompletableFuture.completedFuture(false);
        }
        return scheduleReadyRetry(state, targetServer, attempt + 1);
    }

    private CompletableFuture<Boolean> scheduleReadyRetry(
            PlayerTransferState state, RegisteredServer targetServer, int nextAttempt) {
        CompletableFuture<Boolean> retryFuture = new CompletableFuture<>();
        state.authReadyRetryCompletion().set(retryFuture);
        boolean scheduled = lifecycle.scheduleOwnedTask(
                state, state.authReadyRetry(), AUTH_READY_RETRY_DELAY_MILLIS, TimeUnit.MILLISECONDS,
                () -> waitUntilReady(state, targetServer, nextAttempt)
                        .whenComplete((ready, throwable) -> {
                            state.authReadyRetryCompletion().compareAndSet(retryFuture, null);
                            if (throwable != null) {
                                retryFuture.completeExceptionally(throwable);
                            } else {
                                retryFuture.complete(ready);
                            }
                        }));
        if (!scheduled) {
            state.authReadyRetryCompletion().compareAndSet(retryFuture, null);
            retryFuture.complete(false);
        }
        return retryFuture;
    }

    private boolean handleTransferResult(
            Player player,
            PlayerTransferState state,
            ConnectionRequestBuilder.Result result,
            Throwable throwable) {
        if (lifecycle.isStale(state)) {
            return false;
        }
        if (throwable != null) {
            if (logger.isErrorEnabled()) {
                logger.error("Error transferring player {} to auth server: {}",
                        player.getUsername(), throwable.getMessage(), throwable);
            }
            sendTransferError(player, state, "connection.error.auth_server");
            return false;
        }

        if (result != null && result.isSuccessful()) {
            if (logger.isDebugEnabled()) {
                logger.debug(messages.get("player.transfer.success", player.getUsername()));
            }
            return true;
        }

        if (logger.isWarnEnabled()) {
            logger.warn("❌ Transfer {} to auth server FAILED: {}",
                    player.getUsername(),
                    KickReasonRenderer.renderPlain(result));
        }

        sendTransferError(player, state, "connection.error.auth_connect");
        return false;
    }

    private void sendTransferError(
            Player player, PlayerTransferState state, String messageKey) {
        if (!lifecycle.isStale(state)) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(
                    player, settings, messages, messageKey, NamedTextColor.RED));
        }
    }
}
