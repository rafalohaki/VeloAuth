package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.scheduler.ScheduledTask;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerText;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/** Coordinates one generation-owned backend transfer state machine. */
final class BackendTransferCoordinator {

    private static final String CONNECTION_ERROR_GAME_SERVER = "connection.error.game_server";
    private static final String MSG_ERROR_UNKNOWN = "error.unknown";
    private static final int MAX_RETRY_ATTEMPTS = 3;
    private static final int BACKEND_WAIT_REMINDER_INTERVAL = 6;
    private static final int MAX_BACKEND_WAIT_RETRIES = 60;
    private static final long BACKEND_WAIT_INTERVAL_SECONDS = 5;

    private final ConnectionManager lifecycle;
    private final BackendSelector backendSelector;
    private final AuthCache authCache;
    private final Settings settings;
    private final Logger logger;
    private final Messages messages;

    BackendTransferCoordinator(
            ConnectionManager lifecycle,
            BackendSelector backendSelector,
            AuthCache authCache,
            Settings settings,
            Logger logger,
            Messages messages) {
        this.lifecycle = lifecycle;
        this.backendSelector = backendSelector;
        this.authCache = authCache;
        this.settings = settings;
        this.logger = logger;
        this.messages = messages;
    }

    BackendTransferOutcome transfer(Player player) {
        PlayerTransferState state = currentState(player);
        return state == null ? BackendTransferOutcome.REJECTED : transfer(player, state);
    }

    private BackendTransferOutcome transfer(Player player, PlayerTransferState state) {
        if (!beginTransfer(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        try {
            return startBackendTransfer(player, state);
        } catch (RuntimeException failure) {
            return handleBackendTransferFailure(player, state, failure);
        }
    }

    private boolean beginTransfer(PlayerTransferState state) {
        return !isStale(state) && resetTasksIfCurrent(state, false);
    }

    private BackendTransferOutcome startBackendTransfer(
            Player player, PlayerTransferState state) {
        Optional<RegisteredServer> backendServer = resolveBackendServer(player, state);
        if (backendServer.isEmpty()) {
            return waitForBackend(player, state);
        }

        RegisteredServer targetServer = backendServer.get();
        String serverName = targetServer.getServerInfo().getName();
        if (isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }

        announceBackendAttempt(player, serverName);
        return executeBackendTransfer(player, state, targetServer, serverName);
    }

    private Optional<RegisteredServer> resolveBackendServer(
            Player player, PlayerTransferState state) {
        Optional<RegisteredServer> backendServer =
                backendSelector.resolveForcedHostTarget(player, state);
        return backendServer.isEmpty()
                ? backendSelector.findAvailableBackendServer(state)
                : backendServer;
    }

    private BackendTransferOutcome waitForBackend(
            Player player, PlayerTransferState state) {
        if (isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        logger.warn("No available backend servers for {} - starting background retry",
                player.getUsername());
        scheduleBackendWaitRetry(player, state, 0);
        return BackendTransferOutcome.WAITING_FOR_BACKEND;
    }

    private void announceBackendAttempt(Player player, String serverName) {
        player.sendMessage(playerMessage(
                player, settings, messages, "connection.connecting", NamedTextColor.YELLOW));
        if (logger.isDebugEnabled()) {
            logger.debug(messages.get(
                    "player.transfer.backend.attempt", player.getUsername(), serverName));
        }
    }

    private BackendTransferOutcome handleBackendTransferFailure(
            Player player, PlayerTransferState state, RuntimeException failure) {
        if (isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        logger.error("Error transferring player to backend: {}", player.getUsername(), failure);
        sendErrorMessageIfCurrent(player, state);
        return BackendTransferOutcome.REJECTED;
    }

    private BackendTransferOutcome executeBackendTransfer(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (isStale(state) || !validatePlayerActive(player, serverName)) {
            return BackendTransferOutcome.REJECTED;
        }

        int attempts = state.retryAttempts().get();
        if (!validateRetryLimit(player, state, attempts)) {
            return BackendTransferOutcome.REJECTED;
        }

        if (!claimBackendConnection(state)) {
            logger.debug("Backend transfer already active for {} - coalescing duplicate request",
                    player.getUsername());
            return BackendTransferOutcome.COALESCED;
        }
        try {
            return performTransfer(player, state, targetServer, serverName, attempts);
        } finally {
            releaseBackendConnection(state);
        }
    }

    private boolean claimBackendConnection(PlayerTransferState state) {
        if (isStale(state)
                || !state.backendConnectionActive().compareAndSet(false, true)) {
            return false;
        }
        if (isStale(state)) {
            state.backendConnectionActive().set(false);
            return false;
        }
        return true;
    }

    private void releaseBackendConnection(PlayerTransferState state) {
        if (!isStale(state)) {
            state.backendConnectionActive().set(false);
        }
    }

    private boolean validatePlayerActive(Player player, String serverName) {
        if (!player.isActive()) {
            if (logger.isDebugEnabled()) {
                logger.debug("Player {} is no longer active - skipping transfer to {}",
                        player.getUsername(), serverName);
            }
            return false;
        }
        return true;
    }

    private boolean validateRetryLimit(Player player, PlayerTransferState state, int attempts) {
        if (attempts >= MAX_RETRY_ATTEMPTS) {
            logger.warn("Player {} exceeded transfer retry limit ({}) - aborting",
                    player.getUsername(), MAX_RETRY_ATTEMPTS);
            state.retryAttempts().set(0);
            if (resetTasksIfCurrent(state, false)) {
                sendErrorMessage(player);
            }
            return false;
        }
        return true;
    }

    private BackendTransferOutcome performTransfer(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts) {
        try {
            if (isStale(state)) {
                return BackendTransferOutcome.REJECTED;
            }
            if (!player.isActive()) {
                logger.debug("Player {} disconnected before transfer started", player.getUsername());
                return BackendTransferOutcome.REJECTED;
            }

            CompletableFuture<ConnectionRequestBuilder.Result> connection =
                    startConnectionIfCurrent(player, state, targetServer);
            if (connection == null) {
                return BackendTransferOutcome.REJECTED;
            }
            ConnectionRequestBuilder.Result result = connection.join();
            return handleTransferResult(player, state, targetServer, serverName, attempts, result);
        } catch (CompletionException failure) {
            if (isStale(state)) {
                return BackendTransferOutcome.REJECTED;
            }
            return handleCompletionException(
                    player, state, targetServer, serverName, attempts, failure);
        } catch (RuntimeException failure) {
            if (isStale(state)) {
                return BackendTransferOutcome.REJECTED;
            }
            logTransferError(player, serverName, failure);
            sendErrorMessageIfCurrent(player, state);
            return BackendTransferOutcome.REJECTED;
        }
    }

    private BackendTransferOutcome handleTransferResult(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts,
            ConnectionRequestBuilder.Result result) {
        if (isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (!player.isActive()) {
            finishIfCurrent(state, false);
            logger.debug("Player {} disconnected while connecting to {} - skipping result handling",
                    player.getUsername(), serverName);
            return BackendTransferOutcome.REJECTED;
        }
        if (result.isSuccessful()) {
            return handleSuccessfulTransfer(player, state, serverName);
        }
        return handleFailedTransfer(player, state, targetServer, serverName, attempts, result);
    }

    private BackendTransferOutcome handleSuccessfulTransfer(
            Player player, PlayerTransferState state, String serverName) {
        // The state belongs to the live connection, not to one transfer attempt: a later
        // /login after a session expiry must be able to reach a backend without reconnecting.
        if (!resetTasksIfCurrent(state, true)) {
            return BackendTransferOutcome.REJECTED;
        }
        // The next transfer cycle starts from a clean retry budget.
        state.retryAttempts().set(0);
        if (logger.isDebugEnabled()) {
            logger.debug(messages.get(
                    "player.transfer.backend.success", player.getUsername(), serverName));
        }
        return BackendTransferOutcome.CONNECTED;
    }

    private BackendTransferOutcome handleFailedTransfer(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts,
            ConnectionRequestBuilder.Result result) {
        if (isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (logger.isWarnEnabled()) {
            logger.warn("Failed to transfer player {} to server {} (Status: {}): {}",
                    player.getUsername(), serverName, result.getStatus(),
                    KickReasonRenderer.renderPlain(result));
        }

        if (attemptAuthServerFallback(player, state, targetServer, serverName, attempts)) {
            return BackendTransferOutcome.FALLBACK_TO_AUTH;
        }

        String reason = KickReasonRenderer.renderPlain(result);
        sendErrorMessageIfCurrent(player, state, reason);
        return BackendTransferOutcome.REJECTED;
    }

    private boolean attemptAuthServerFallback(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts) {
        if (isStale(state)) {
            return false;
        }
        RegisteredServer authServer = validateAndGetAuthServer(player, state);
        if (authServer == null || isPlayerOnAuthServer(player)) {
            return false;
        }

        if (!resetTasksIfCurrent(state, false) || isStale(state)) {
            return false;
        }
        state.retryAttempts().incrementAndGet();
        if (isStale(state)) {
            return false;
        }
        if (logger.isInfoEnabled()) {
            logger.info("Attempting fallback for player {} (attempt {}/{}): send to auth server then retry backend {}",
                    player.getUsername(), attempts + 1, MAX_RETRY_ATTEMPTS, serverName);
        }

        scheduleAuthServerFallback(player, state, authServer, targetServer, serverName);
        return true;
    }

    private void scheduleAuthServerFallback(
            Player player,
            PlayerTransferState state,
            RegisteredServer authServer,
            RegisteredServer targetServer,
            String serverName) {
        CompletableFuture<ConnectionRequestBuilder.Result> connection =
                startConnectionIfCurrent(player, state, authServer);
        if (connection == null) {
            return;
        }
        connection.whenComplete((limboResult, failure) ->
                handleAuthServerFallbackResult(
                        player, state, targetServer, serverName, limboResult, failure));
    }

    private void handleAuthServerFallbackResult(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            ConnectionRequestBuilder.Result limboResult,
            Throwable failure) {
        if (isStale(state)) {
            return;
        }
        if (failure != null || limboResult == null || !limboResult.isSuccessful()) {
            logFallbackFailure(player, state, limboResult, failure);
            sendErrorMessageIfCurrent(player, state);
            return;
        }
        scheduleBackendRetryAfterLimbo(player, state, targetServer, serverName);
    }

    private void logFallbackFailure(
            Player player,
            PlayerTransferState state,
            ConnectionRequestBuilder.Result limboResult,
            Throwable failure) {
        if (isStale(state)) {
            return;
        }
        String reason;
        if (failure != null) {
            reason = failure.getMessage();
        } else if (limboResult == null) {
            reason = "null result";
        } else {
            reason = KickReasonRenderer.renderPlain(limboResult);
        }
        logger.warn("Fallback to auth server for {} failed: {}", player.getUsername(), reason);
    }

    private void scheduleBackendRetryAfterLimbo(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        scheduleOwnedTask(state, state.pendingTransfer(),
                settings.getAutoTransferDelayMillis(), TimeUnit.MILLISECONDS, () -> {
            if (isStale(state) || !player.isActive() || !isPlayerOnAuthServer(player)) {
                return;
            }
            VirtualThreadExecutorProvider.submitTask(() -> {
                if (!isStale(state)) {
                    executeBackendRetryAfterLimbo(player, state, targetServer, serverName);
                }
            });
        });
    }

    private void scheduleBackendWaitRetry(Player player, PlayerTransferState state, int attempt) {
        if (isStale(state)) {
            return;
        }

        if (attempt == 0) {
            sendIfNotEmptyIfCurrent(
                    player, state, "connection.waiting_for_server", NamedTextColor.YELLOW);
        }

        if (attempt >= MAX_BACKEND_WAIT_RETRIES) {
            if (isStale(state)) {
                return;
            }
            ScheduledTaskRegistry.cancel(state.backendWait());
            logger.warn("Backend wait timeout for {} after {} attempts", player.getUsername(), attempt);
            sendIfNotEmptyIfCurrent(
                    player, state, "connection.error.no_servers", NamedTextColor.RED);
            return;
        }

        scheduleOwnedTask(state, state.backendWait(),
                BACKEND_WAIT_INTERVAL_SECONDS, TimeUnit.SECONDS, () -> {
            if (isStale(state) || !player.isActive() || !isPlayerOnAuthServer(player)) {
                return;
            }

            backendSelector.findAvailableBackendServerForRetryAsync(player, state)
                    // whenComplete hands a null result not only on failure but also when the
                    // stage completed normally with null, so the Optional is normalized here
                    // and the handler never has to null-check an Optional.
                    .whenComplete((server, failure) ->
                            handleBackendWaitSelection(player, state, attempt,
                                    Objects.requireNonNullElse(server, Optional.empty()), failure));
        });
    }

    private void handleBackendWaitSelection(
            Player player,
            PlayerTransferState state,
            int attempt,
            Optional<RegisteredServer> server,
            Throwable failure) {
        if (isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            return;
        }
        logBackendSelectionFailure(player, failure);
        if (failure == null && server.isPresent()) {
            transferToWaitedBackend(player, state, server.get());
            return;
        }
        sendWaitReminderIfDue(player, state, attempt);
        scheduleBackendWaitRetry(player, state, attempt + 1);
    }

    private void logBackendSelectionFailure(Player player, Throwable failure) {
        if (failure != null) {
            logger.warn("Backend selection failed while {} was waiting; retrying",
                    player.getUsername(), failure);
        }
    }

    private void transferToWaitedBackend(
            Player player, PlayerTransferState state, RegisteredServer target) {
        String targetName = target.getServerInfo().getName();
        logger.info("Backend server available for {} after waiting - transferring to {}",
                player.getUsername(), targetName);
        sendIfNotEmptyIfCurrent(player, state, "connection.connecting", NamedTextColor.GREEN);
        VirtualThreadExecutorProvider.submitTask(() -> {
            // The player may have been delivered by a newer transfer while this callback
            // was queued; only a player still on the auth server may be sent to a backend.
            if (!isStale(state) && isPlayerActiveOnAuthServer(player)) {
                executeBackendTransfer(player, state, target, targetName);
            }
        });
    }

    private void sendWaitReminderIfDue(
            Player player, PlayerTransferState state, int attempt) {
        if (attempt % BACKEND_WAIT_REMINDER_INTERVAL == BACKEND_WAIT_REMINDER_INTERVAL - 1) {
            sendIfNotEmptyIfCurrent(
                    player, state, "connection.waiting_for_server", NamedTextColor.YELLOW);
        }
    }

    private void sendIfNotEmptyIfCurrent(
            Player player, PlayerTransferState state, String messageKey, NamedTextColor color) {
        if (isStale(state)) {
            return;
        }
        Component message = playerMessage(player, settings, messages, messageKey, color);
        if (message == null || Component.empty().equals(message) || isStale(state)) {
            return;
        }
        player.sendMessage(message);
    }

    private void executeBackendRetryAfterLimbo(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            return;
        }
        if (!claimBackendConnection(state)) {
            logger.debug("Backend transfer already active for {} - skipping limbo retry",
                    player.getUsername());
            return;
        }
        try {
            executeClaimedLimboRetry(player, state, targetServer, serverName);
        } catch (CompletionException failure) {
            handleLimboRetryFailure(player, state, failure);
        } finally {
            releaseBackendConnection(state);
        }
    }

    private void executeClaimedLimboRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            return;
        }
        CompletableFuture<ConnectionRequestBuilder.Result> connection =
                startConnectionIfCurrent(player, state, targetServer);
        if (connection == null) {
            return;
        }
        ConnectionRequestBuilder.Result retry = connection.join();
        if (!retry.isSuccessful()) {
            handleFailedLimboRetry(player, state, serverName, retry);
        }
    }

    private void handleFailedLimboRetry(
            Player player,
            PlayerTransferState state,
            String serverName,
            ConnectionRequestBuilder.Result retry) {
        if (isStale(state)) {
            return;
        }
        logger.warn("Retry to connect {} to {} after auth server failed: {}",
                player.getUsername(), serverName, KickReasonRenderer.renderPlain(retry));
        sendErrorMessageIfCurrent(player, state);
    }

    private void handleLimboRetryFailure(
            Player player, PlayerTransferState state, CompletionException failure) {
        if (isStale(state)) {
            return;
        }
        logger.error("Error while retrying backend transfer for {}: {}",
                player.getUsername(), failure.getMessage(), failure);
        sendErrorMessageIfCurrent(player, state);
    }

    private BackendTransferOutcome handleCompletionException(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts,
            CompletionException failure) {
        if (isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        if (failure.getCause() instanceof TimeoutException
                && handleTimeoutRetry(player, state, targetServer, serverName, attempts)) {
            return BackendTransferOutcome.RETRYING_TIMEOUT;
        }
        logger.error("Error transferring player {} to server {}", player.getUsername(), serverName, failure);
        sendErrorMessageIfCurrent(player, state);
        return BackendTransferOutcome.REJECTED;
    }

    private void logTransferError(Player player, String serverName, RuntimeException failure) {
        if (logger.isErrorEnabled()) {
            logger.error("Error transferring player {} to server {}: {}",
                    player.getUsername(), serverName, failure.getMessage(), failure);
        }
    }

    private void sendErrorMessage(Player player) {
        sendErrorMessage(player, playerText(
                player, settings, messages, MSG_ERROR_UNKNOWN));
    }

    private void sendErrorMessage(Player player, String reason) {
        player.sendMessage(playerMessage(
                player, settings, messages,
                CONNECTION_ERROR_GAME_SERVER, NamedTextColor.RED, reason));
    }

    private void sendErrorMessageIfCurrent(Player player, PlayerTransferState state) {
        if (!isStale(state)) {
            sendErrorMessage(player);
        }
    }

    private void sendErrorMessageIfCurrent(
            Player player, PlayerTransferState state, String reason) {
        if (!isStale(state)) {
            sendErrorMessage(player, reason);
        }
    }

    private boolean handleTimeoutRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName,
            int attempts) {
        if (!validateTimeoutRetryConditions(player, state, attempts)) {
            return false;
        }

        state.retryAttempts().incrementAndGet();
        if (isStale(state)) {
            return false;
        }
        player.sendMessage(playerMessage(
                player, settings, messages, "connection.retry", NamedTextColor.YELLOW));

        scheduleTimeoutRetry(player, state, targetServer, serverName);
        return true;
    }

    private boolean validateTimeoutRetryConditions(
            Player player, PlayerTransferState state, int attempts) {
        if (isStale(state) || !player.isActive() || attempts >= MAX_RETRY_ATTEMPTS) {
            return false;
        }
        if (!state.timeoutRetryActive().compareAndSet(false, true)) {
            return false;
        }
        return !isStale(state);
    }

    private void scheduleTimeoutRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        scheduleOwnedTask(state, state.timeoutRetry(), 400, TimeUnit.MILLISECONDS,
                () -> executeTimeoutRetry(player, state, targetServer, serverName));
    }

    private void executeTimeoutRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        try {
            if (isStale(state)) {
                return;
            }
            if (!isPlayerActiveOnAuthServer(player)) {
                state.timeoutRetryActive().set(false);
                return;
            }
            if (!claimBackendConnection(state)) {
                resetTimeoutRetryIfCurrent(state);
                logger.debug("Backend transfer already active for {} - skipping timeout retry",
                        player.getUsername());
                return;
            }
            executeClaimedTimeoutRetry(player, state, targetServer, serverName);
        } catch (RuntimeException failure) {
            releaseBackendConnection(state);
            handleTimeoutRetryFailure(player, state, failure);
        }
    }

    private void executeClaimedTimeoutRetry(
            Player player,
            PlayerTransferState state,
            RegisteredServer targetServer,
            String serverName) {
        if (isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            resetTimeoutRetryIfCurrent(state);
            releaseBackendConnection(state);
            return;
        }
        CompletableFuture<ConnectionRequestBuilder.Result> connection =
                startConnectionIfCurrent(player, state, targetServer);
        if (connection == null) {
            releaseBackendConnection(state);
            return;
        }
        connection.whenComplete((result, failure) -> {
            try {
                handleTimeoutRetryResult(player, state, serverName, result, failure);
            } finally {
                releaseBackendConnection(state);
            }
        });
    }

    private void resetTimeoutRetryIfCurrent(PlayerTransferState state) {
        if (!isStale(state)) {
            state.timeoutRetryActive().set(false);
        }
    }

    private void handleTimeoutRetryFailure(
            Player player, PlayerTransferState state, RuntimeException failure) {
        if (isStale(state)) {
            return;
        }
        state.timeoutRetryActive().set(false);
        logger.error("Error scheduling retry after timeout for {}: {}",
                player.getUsername(), failure.getMessage());
    }

    private void handleTimeoutRetryResult(
            Player player,
            PlayerTransferState state,
            String serverName,
            ConnectionRequestBuilder.Result result,
            Throwable failure) {
        if (isStale(state)) {
            return;
        }
        state.timeoutRetryActive().set(false);

        if (failure != null) {
            logger.warn("Retry after timeout failed for {} -> {}: {}",
                    player.getUsername(), serverName, failure.getMessage());
            sendErrorMessageIfCurrent(player, state);
            return;
        }

        if (result != null && result.isSuccessful()) {
            if (!resetTasksIfCurrent(state, false)) {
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
            sendErrorMessageIfCurrent(player, state);
        }
    }

    void autoTransferFromAuthServerToBackend(Player player) {
        PlayerTransferState state = currentState(player);
        if (state == null || isStale(state)) {
            return;
        }
        UUID playerUuid = player.getUniqueId();
        String playerIp = getPlayerIp(player);
        CachedAuthUser cachedUser = authCache.getAuthorizedPlayer(playerUuid);

        if (!isVerifiedForAutoTransfer(player, state, cachedUser, playerUuid, playerIp)) {
            return;
        }

        debugAutoTransfer(player, "Auto-transfer: gracz {} jest zweryfikowany - planowanie transferu na backend");

        scheduleOwnedTask(state, state.pendingTransfer(),
                settings.getAutoTransferDelayMillis(), TimeUnit.MILLISECONDS,
                () -> runDelayedAutoTransfer(player, state));
    }

    private boolean isVerifiedForAutoTransfer(
            Player player,
            PlayerTransferState state,
            CachedAuthUser cachedUser,
            UUID playerUuid,
            String playerIp) {
        if (cachedUser == null || !cachedUser.matchesIp(playerIp) || isStale(state)) {
            debugAutoTransfer(
                    player, "Auto-transfer: gracz {} nie jest zweryfikowany w cache");
            return false;
        }
        // Defense in depth: the delayed transfer runs after the listener's gate, so the
        // session may have expired in between. An authorization entry without an active
        // session must never reach a backend on its own.
        if (!authCache.hasActiveSession(playerUuid, player.getUsername(), playerIp)) {
            debugAutoTransfer(
                    player, "Auto-transfer: gracz {} nie ma aktywnej sesji - wymagane ponowne logowanie");
            return false;
        }
        return true;
    }

    private void debugAutoTransfer(Player player, String message) {
        if (logger.isDebugEnabled()) {
            logger.debug(message, player.getUsername());
        }
    }

    private void runDelayedAutoTransfer(Player player, PlayerTransferState state) {
        if (isStale(state)) {
            return;
        }
        if (!player.isActive()) {
            logger.debug("Auto-transfer: player {} is no longer active", player.getUsername());
            return;
        }
        if (!isPlayerOnAuthServer(player)) {
            logger.debug("Auto-transfer: player {} is no longer on auth server", player.getUsername());
            return;
        }
        VirtualThreadExecutorProvider.submitTask(() -> executeAutoTransfer(player, state));
    }

    private void executeAutoTransfer(Player player, PlayerTransferState state) {
        if (isStale(state) || !player.isActive() || !isPlayerOnAuthServer(player)) {
            return;
        }
        BackendTransferOutcome outcome = transfer(player, state);
        if (isStale(state) && !outcome.accepted()) {
            return;
        }
        if (outcome.accepted()) {
            logger.debug("Auto-transfer: gracz {} przeniesiony na backend", player.getUsername());
        } else {
            logger.warn("Auto-transfer: failed to transfer player {} to backend",
                    player.getUsername());
        }
    }

    private String getPlayerIp(Player player) {
        var address = player.getRemoteAddress();
        if (address instanceof InetSocketAddress inetAddress) {
            return inetAddress.getAddress().getHostAddress();
        }
        return "unknown";
    }

    private PlayerTransferState currentState(Player player) {
        return lifecycle.currentState(player);
    }

    private boolean isStale(PlayerTransferState state) {
        return lifecycle.isStale(state);
    }

    private boolean resetTasksIfCurrent(
            PlayerTransferState state, boolean clearForcedHostTarget) {
        return lifecycle.resetTasksIfCurrent(state, clearForcedHostTarget);
    }

    private boolean finishIfCurrent(
            PlayerTransferState state, boolean clearForcedHostTarget) {
        return lifecycle.finishIfCurrent(state, clearForcedHostTarget);
    }

    private CompletableFuture<ConnectionRequestBuilder.Result> startConnectionIfCurrent(
            Player player, PlayerTransferState state, RegisteredServer targetServer) {
        return lifecycle.startConnectionIfCurrent(player, state, targetServer);
    }

    private RegisteredServer validateAndGetAuthServer(Player player, PlayerTransferState state) {
        return lifecycle.validateAndGetAuthServer(player, state);
    }

    private boolean isPlayerOnAuthServer(Player player) {
        return lifecycle.isPlayerOnAuthServer(player);
    }

    private boolean isPlayerActiveOnAuthServer(Player player) {
        return player.isActive() && isPlayerOnAuthServer(player);
    }

    private boolean scheduleOwnedTask(
            PlayerTransferState state,
            AtomicReference<ScheduledTask> taskSlot,
            long delay,
            TimeUnit unit,
            Runnable action) {
        return lifecycle.scheduleOwnedTask(state, taskSlot, delay, unit, action);
    }
}
