package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/** Keeps a player on the auth server until a backend becomes reachable, then transfers. */
final class BackendWaitLoop {

    private static final int BACKEND_WAIT_REMINDER_INTERVAL = 6;
    private static final int MAX_BACKEND_WAIT_RETRIES = 60;
    private static final long BACKEND_WAIT_INTERVAL_SECONDS = 5;

    private final ConnectionManager lifecycle;
    private final BackendSelector backendSelector;
    private final BackendTransferAttempt attempt;
    private final Logger logger;
    private final TransferNotifier notifier;

    BackendWaitLoop(
            ConnectionManager lifecycle,
            BackendSelector backendSelector,
            BackendTransferAttempt attempt,
            Logger logger,
            TransferNotifier notifier) {
        this.lifecycle = lifecycle;
        this.backendSelector = backendSelector;
        this.attempt = attempt;
        this.logger = logger;
        this.notifier = notifier;
    }

    BackendTransferOutcome start(Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state)) {
            return BackendTransferOutcome.REJECTED;
        }
        logger.warn("No available backend servers for {} - starting background retry",
                player.getUsername());
        scheduleRetry(player, state, 0);
        return BackendTransferOutcome.WAITING_FOR_BACKEND;
    }

    void scheduleRetry(Player player, PlayerTransferState state, int attemptNumber) {
        if (lifecycle.isStale(state)) {
            return;
        }

        if (attemptNumber == 0) {
            notifier.sendIfNotEmpty(
                    player, state, "connection.waiting_for_server", NamedTextColor.YELLOW);
        }

        if (attemptNumber >= MAX_BACKEND_WAIT_RETRIES) {
            if (lifecycle.isStale(state)) {
                return;
            }
            ScheduledTaskRegistry.cancel(state.backendWait());
            logger.warn("Backend wait timeout for {} after {} attempts",
                    player.getUsername(), attemptNumber);
            notifier.sendIfNotEmpty(
                    player, state, "connection.error.no_servers", NamedTextColor.RED);
            return;
        }

        lifecycle.scheduleOwnedTask(state, state.backendWait(),
                BACKEND_WAIT_INTERVAL_SECONDS, TimeUnit.SECONDS, () -> {
            if (lifecycle.isStale(state) || !player.isActive()
                    || !lifecycle.isPlayerOnAuthServer(player)) {
                return;
            }

            backendSelector.findAvailableBackendServerForRetryAsync(player, state)
                    // whenComplete also hands a null result when the stage completed with null,
                    // so the Optional is normalized here and never needs a null check.
                    .whenComplete((server, failure) ->
                            handleSelection(player, state, attemptNumber,
                                    Objects.requireNonNullElse(server, Optional.empty()), failure));
        });
    }

    private void handleSelection(
            Player player,
            PlayerTransferState state,
            int attemptNumber,
            Optional<RegisteredServer> server,
            Throwable failure) {
        if (lifecycle.isStale(state) || !isPlayerActiveOnAuthServer(player)) {
            return;
        }
        if (failure != null) {
            logger.warn("Backend selection failed while {} was waiting; retrying",
                    player.getUsername(), failure);
        }
        if (failure == null && server.isPresent()) {
            transferToWaitedBackend(player, state, server.get());
            return;
        }
        if (attemptNumber % BACKEND_WAIT_REMINDER_INTERVAL == BACKEND_WAIT_REMINDER_INTERVAL - 1) {
            notifier.sendIfNotEmpty(
                    player, state, "connection.waiting_for_server", NamedTextColor.YELLOW);
        }
        scheduleRetry(player, state, attemptNumber + 1);
    }

    private void transferToWaitedBackend(
            Player player, PlayerTransferState state, RegisteredServer target) {
        String targetName = target.getServerInfo().getName();
        logger.info("Backend server available for {} after waiting - transferring to {}",
                player.getUsername(), targetName);
        notifier.sendIfNotEmpty(player, state, "connection.connecting", NamedTextColor.GREEN);
        VirtualThreadExecutorProvider.submitTask(() -> {
            // The player may have been delivered by a newer transfer while this callback
            // was queued; only a player still on the auth server may be sent to a backend.
            if (!lifecycle.isStale(state) && isPlayerActiveOnAuthServer(player)) {
                attempt.executeBackendTransfer(player, state, target, targetName);
            }
        });
    }

    private boolean isPlayerActiveOnAuthServer(Player player) {
        return player.isActive() && lifecycle.isPlayerOnAuthServer(player);
    }
}
