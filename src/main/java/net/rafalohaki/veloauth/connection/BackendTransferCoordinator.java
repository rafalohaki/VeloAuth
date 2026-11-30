package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Coordinates one generation-owned backend transfer state machine. */
final class BackendTransferCoordinator {

    private final ConnectionManager lifecycle;
    private final AuthCache authCache;
    private final Settings settings;
    private final Logger logger;
    private final BackendTransferAttempt attempt;
    private final BackendWaitLoop waitLoop;

    BackendTransferCoordinator(
            ConnectionManager lifecycle,
            BackendSelector backendSelector,
            AuthCache authCache,
            Settings settings,
            Logger logger,
            Messages messages) {
        this.lifecycle = lifecycle;
        this.authCache = authCache;
        this.settings = settings;
        this.logger = logger;
        TransferNotifier notifier = new TransferNotifier(lifecycle, settings, messages);
        AuthServerFallback fallback = new AuthServerFallback(lifecycle, settings, logger, notifier);
        BackendTimeoutRetry timeoutRetry =
                new BackendTimeoutRetry(lifecycle, settings, messages, logger, notifier);
        this.attempt = new BackendTransferAttempt(
                lifecycle, backendSelector, settings, logger, messages, notifier,
                new TransferFailureHandlers(fallback, timeoutRetry));
        this.waitLoop = new BackendWaitLoop(
                lifecycle, backendSelector, attempt, logger, notifier);
    }

    BackendTransferOutcome transfer(Player player) {
        PlayerTransferState state = lifecycle.currentState(player);
        return state == null ? BackendTransferOutcome.REJECTED : transferOwned(player, state);
    }

    BackendTransferOutcome transferOwned(Player player, PlayerTransferState state) {
        BackendTransferOutcome outcome = attempt.transfer(player, state);
        return outcome == BackendTransferOutcome.WAITING_FOR_BACKEND
                ? attempt.guarded(player, state, () -> waitLoop.start(player, state))
                : outcome;
    }

    void autoTransferFromAuthServerToBackend(Player player) {
        PlayerTransferState state = lifecycle.currentState(player);
        if (state == null || lifecycle.isStale(state)) {
            return;
        }
        UUID playerUuid = player.getUniqueId();
        String playerIp = getPlayerIp(player);
        CachedAuthUser cachedUser = authCache.getAuthorizedPlayer(playerUuid);

        if (!isVerifiedForAutoTransfer(player, state, cachedUser, playerUuid, playerIp)) {
            return;
        }

        debugAutoTransfer(player,
                "Auto-transfer: gracz {} jest zweryfikowany - planowanie transferu na backend");

        lifecycle.scheduleOwnedTask(state, state.pendingTransfer(),
                settings.getAutoTransferDelayMillis(), TimeUnit.MILLISECONDS,
                () -> runDelayedAutoTransfer(player, state));
    }

    void scheduleBackendWaitRetry(Player player, PlayerTransferState state, int attemptNumber) {
        waitLoop.scheduleRetry(player, state, attemptNumber);
    }

    private boolean isVerifiedForAutoTransfer(
            Player player,
            PlayerTransferState state,
            CachedAuthUser cachedUser,
            UUID playerUuid,
            String playerIp) {
        if (cachedUser == null || !cachedUser.matchesIp(playerIp) || lifecycle.isStale(state)) {
            debugAutoTransfer(player, "Auto-transfer: gracz {} nie jest zweryfikowany w cache");
            return false;
        }
        // Defense in depth: the delayed transfer runs after the listener's gate, so the
        // session may have expired in between. An authorization entry without an active
        // session must never reach a backend on its own.
        if (!authCache.hasActiveSession(playerUuid, player.getUsername(), playerIp)) {
            debugAutoTransfer(player,
                    "Auto-transfer: gracz {} nie ma aktywnej sesji - wymagane ponowne logowanie");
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
        if (lifecycle.isStale(state)) {
            return;
        }
        if (!player.isActive()) {
            logger.debug("Auto-transfer: player {} is no longer active", player.getUsername());
            return;
        }
        if (!lifecycle.isPlayerOnAuthServer(player)) {
            logger.debug("Auto-transfer: player {} is no longer on auth server", player.getUsername());
            return;
        }
        VirtualThreadExecutorProvider.submitTask(() -> executeAutoTransfer(player, state));
    }

    private void executeAutoTransfer(Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state) || !player.isActive()
                || !lifecycle.isPlayerOnAuthServer(player)) {
            return;
        }
        BackendTransferOutcome outcome = transferOwned(player, state);
        if (lifecycle.isStale(state) && !outcome.accepted()) {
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
}
