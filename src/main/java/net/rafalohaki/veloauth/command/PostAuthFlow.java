package net.rafalohaki.veloauth.command;

import com.velocitypowered.api.proxy.Player;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import net.rafalohaki.veloauth.util.UuidUtils;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.UUID;

/**
 * Shared post-authentication flow used by both LoginCommand and RegisterCommand.
 * Handles: premium check → cache update → session start → security reset → transfer.
 * <p>
 * Extracted to eliminate duplication between login and registration success paths.
 */
final class PostAuthFlow {

    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");

    private PostAuthFlow() {}

    /**
     * Executes the post-authentication flow after successful login or registration.
     *
     * @param ctx           shared command context
     * @param authContext   validated authentication context
     * @param player        the registered player entity to cache
     * @param operationName human-readable name for logging (e.g. "login", "registration")
     * @return true if the flow completed successfully, false on database error
     */
    static boolean execute(CommandContext ctx, AuthenticationContext authContext,
                           RegisteredPlayer player, String operationName) {
        var connectionOperation = authContext.connectionOperation();
        if (!ctx.isConnectionCurrent(connectionOperation)) {
            return false;
        }
        DatabaseManager.DbResult<Boolean> premiumResult =
                ctx.checkPremiumStatus(authContext.username(), authContext.player(),
                        "Premium status check during " + operationName, connectionOperation);
        if (premiumResult.isDatabaseError() || !ctx.isConnectionCurrent(connectionOperation)) {
            return false;
        }

        boolean isPremium = Boolean.TRUE.equals(premiumResult.getValue());
        // Offline auth paths (/login and /register) prove only password ownership for the
        // offline backend UUID. They must never persist or cache a resolver-sourced Mojang UUID
        // as authoritative premium identity. Reuse only an already-stored AUTH.PREMIUMUUID,
        // which can be authoritative because it was written by Mojang-verified reconciliation.
        CachedAuthUser cachedUser = CachedAuthUser.fromRegisteredPlayer(
                player, isPremium, storedPremiumUuid(player, isPremium));

        if (!authorizePlayer(ctx, authContext, cachedUser, connectionOperation)) {
            return false;
        }
        if (ctx.logger().isDebugEnabled()) {
            ctx.logger().debug(AUTH_MARKER, "Player {} {} successfully from IP {}",
                    authContext.username(), operationName,
                    PlayerAddressUtils.getPlayerIp(authContext.player()));
        }
        return transferToBackend(ctx, authContext, player, operationName);
    }

    /** Authorizes the connection and cancels its auth-server timeout while it is still current. */
    private static boolean authorizePlayer(CommandContext ctx, AuthenticationContext authContext,
                                           CachedAuthUser cachedUser,
                                           ConnectionLifecycleRegistry.Operation operation) {
        Player connectingPlayer = authContext.player();
        return ctx.runIfConnectionCurrent(operation, () -> {
            ctx.authCache().authorize(connectingPlayer.getUniqueId(), cachedUser,
                    authContext.username(), PlayerAddressUtils.getPlayerIp(connectingPlayer));
            ctx.resetSecurityCounters(authContext.playerAddress(), authContext.username());
            // Cancel the auth-server timeout: player has successfully authenticated.
            ctx.plugin().getAuthTimeoutScheduler().cancel(connectingPlayer.getUniqueId());
        });
    }

    /**
     * Transfers the player to a backend. A hard transfer failure rolls the authorization back so
     * the next /login attempt does not skip auth on a stale cache entry; success clears any
     * lingering CONFLICT_MODE so the next connection runs full UUID verification.
     */
    private static boolean transferToBackend(
            CommandContext ctx, AuthenticationContext authContext,
            RegisteredPlayer player, String operationName) {
        var operation = authContext.connectionOperation();
        Player connectingPlayer = authContext.player();
        if (!ctx.isConnectionCurrent(operation)) {
            return false;
        }
        if (!ctx.plugin().getConnectionManager().transferToBackend(connectingPlayer)) {
            // The background retry path returns true, so a failure here means a real error
            // (connection cancelled, retry limit, etc.).
            ctx.runIfConnectionCurrent(operation, () -> {
                ctx.authCache().removeAuthorizedPlayer(connectingPlayer.getUniqueId());
                ctx.authCache().endSession(connectingPlayer.getUniqueId());
                rescheduleAuthTimeoutIfOnAuthServer(ctx, connectingPlayer);
            });
            if (ctx.logger().isWarnEnabled()) {
                ctx.logger().warn(AUTH_MARKER,
                        "{} succeeded for {} but backend transfer failed - rolled back cache/session",
                        operationName, authContext.username());
            }
            return false;
        }
        if (!ctx.isConnectionCurrent(operation)) {
            return false;
        }
        // Without this, a single conflict mark would relax UUID verification forever
        // (the pre-1.3.3 hole). Persistence happens asynchronously with one retry;
        // ConflictModeService restores the in-memory state if both saves fail.
        ctx.conflictModeService().clearIfPresent(player, operationName)
                .exceptionally(throwable -> {
                    ctx.logger().error(AUTH_MARKER,
                            "Unexpected conflict-state cleanup failure for {} after {}",
                            authContext.username(), operationName, throwable);
                    return false;
                });
        return true;
    }

    private static void rescheduleAuthTimeoutIfOnAuthServer(
            CommandContext ctx, Player connectingPlayer) {
        var scheduler = ctx.plugin().getAuthTimeoutScheduler();
        if (scheduler != null && connectingPlayer.isActive()
                && ctx.plugin().getConnectionManager().isPlayerOnAuthServer(connectingPlayer)) {
            scheduler.schedule(connectingPlayer);
        }
    }

    private static UUID storedPremiumUuid(RegisteredPlayer player, boolean isPremium) {
        if (!isPremium) {
            return null;
        }
        return UuidUtils.parseUuidSafely(player.getPremiumUuid());
    }
}
