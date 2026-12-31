package net.rafalohaki.veloauth.command;

import net.rafalohaki.veloauth.util.PlayerMessages;

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.audit.AuditEventType;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import net.rafalohaki.veloauth.util.SecurityUtils;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.concurrent.CompletionException;

/**
 * Handles the /changepassword command.
 * Verifies old password, validates new one, and updates the database.
 */
class ChangePasswordCommand extends AbstractPasswordCommand {

    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");

    ChangePasswordCommand(CommandContext ctx) {
        super(ctx, "auth.changepassword.usage", 1, false);
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        // Restricts /changepassword to authorized players — unauthenticated callers cannot
        // change passwords, which closes a brute-force vector.
        return CommandHelper.isPlayerAuthorized(invocation, ctx);
    }

    @Override
    boolean authorizeInvocation(Invocation invocation) {
        if (CommandHelper.isPlayerAuthorized(invocation, ctx)) {
            return true;
        }
        if (invocation.source() instanceof Player player) {
            PlayerMessages.sendIfNotEmpty(player, ctx.playerComponent(player, "auth.must_login", NamedTextColor.RED));
        }
        return false;
    }

    @Override
    void beginPasswordFlow(
            Player player, String oldPassword, String newPassword,
            Settings.PasswordSettings passwordSettings,
            ConnectionLifecycleRegistry.Operation operation) {
        ctx.runAsyncCommand(player, operation,
                () -> processPasswordChange(
                        player, oldPassword, newPassword, operation, passwordSettings),
                CommandHelper.ERROR_DATABASE_QUERY);
    }

    private void processPasswordChange(
            Player player, String oldPassword, String newPassword,
            ConnectionLifecycleRegistry.Operation operation,
            Settings.PasswordSettings passwordSettings) {
        if (!ctx.beginConnectionCommand(player, operation)) {
            return;
        }

        try {
            java.net.InetAddress playerAddress =
                    net.rafalohaki.veloauth.util.PlayerAddressUtils.getPlayerAddress(player);
            if (ctx.rejectRateLimited(player, playerAddress, operation)) {
                return;
            }
            AuthenticationContext authCtx = preparePasswordChange(player, operation);
            if (authCtx == null) {
                return;
            }

            if (!verifyOldPassword(authCtx, oldPassword)) {
                return;
            }

            // Captured first: the password update itself drops the cached authorization.
            CachedAuthUser authorization =
                    ctx.authCache().findAuthorizedPlayer(operation.playerId()).orElse(null);
            if (!updatePassword(authCtx, newPassword, passwordSettings)) {
                return;
            }

            finalizePasswordChange(authCtx, authorization);
        } finally {
            ctx.releaseCommandLock(operation.playerId(), operation);
        }
    }

    private AuthenticationContext preparePasswordChange(
            Player player, ConnectionLifecycleRegistry.Operation operation) {
        AuthenticationContext authCtx = ctx.validateAndAuthenticatePlayer(
                player, "password change", operation);
        if (authCtx == null) {
            return null;
        }
        if (authCtx.registeredPlayer() == null) {
            ctx.runIfConnectionCurrent(operation,
                    () -> PlayerMessages.sendIfNotEmpty(authCtx.player(), ctx.playerComponent(
                            authCtx.player(), "auth.login.not_registered",
                            NamedTextColor.RED)));
            return null;
        }
        return authCtx;
    }

    private boolean verifyOldPassword(AuthenticationContext authCtx, String oldPassword) {
        String hash = authCtx.registeredPlayer().getHash();
        if (hash == null || hash.isBlank()) {
            // Premium accounts have no password hash — same guard as LoginCommand,
            // otherwise BCrypt.verify throws IllegalArgumentException on null hash.
            ctx.runIfConnectionCurrent(authCtx.connectionOperation(),
                    () -> PlayerMessages.sendIfNotEmpty(authCtx.player(), ctx.playerComponent(
                            authCtx.player(), "auth.login.not_registered",
                            NamedTextColor.RED)));
            return false;
        }
        BCrypt.Result result = BCrypt.verifyer().verify(oldPassword.toCharArray(), hash);
        if (!result.verified) {
            // Account the guess before checking connection currency so disconnecting mid-BCrypt
            // cannot grant unlimited unthrottled password guesses (matches LoginCommand).
            SecurityUtils.registerFailedLogin(
                    authCtx.playerAddress(), authCtx.username(), ctx.authCache());
            if (authCtx.playerAddress() != null) {
                ctx.ipRateLimiter().incrementAttempts(authCtx.playerAddress());
            }
            ctx.runIfConnectionCurrent(authCtx.connectionOperation(),
                    () -> PlayerMessages.sendIfNotEmpty(authCtx.player(), ctx.playerComponent(
                            authCtx.player(), "auth.changepassword.incorrect_old_password",
                            NamedTextColor.RED)));
            return false;
        }
        return ctx.isConnectionCurrent(authCtx.connectionOperation());
    }

    private boolean updatePassword(
            AuthenticationContext authCtx,
            String newPassword,
            Settings.PasswordSettings passwordSettings) {
        String newHashedPassword = BCrypt.with(BCrypt.Version.VERSION_2Y)
                .hashToString(passwordSettings.bcryptCost(), newPassword.toCharArray());
        if (!ctx.isConnectionCurrent(authCtx.connectionOperation())) {
            return false;
        }
        authCtx.registeredPlayer().setHash(newHashedPassword);
        try {
            var saveResult = ctx.databaseManager().updatePasswordHash(authCtx.registeredPlayer()).join();
            if (ctx.handleDatabaseError(saveResult, authCtx.username(), authCtx.player(),
                    "Password change save failed for", authCtx.connectionOperation())) {
                return false;
            }
            boolean saved = Boolean.TRUE.equals(saveResult.getValue());
            if (!saved) {
                ctx.runIfConnectionCurrent(authCtx.connectionOperation(),
                        () -> ctx.sendDatabaseErrorMessage(authCtx.player()));
                return false;
            }
            return true;
        } catch (CompletionException e) {
            ctx.logger().error(CommandHelper.DB_MARKER, "Failed to save password change for player {}", authCtx.username(), e);
            ctx.runIfConnectionCurrent(authCtx.connectionOperation(),
                    () -> ctx.sendDatabaseErrorMessage(authCtx.player()));
            return false;
        }
    }

    private void finalizePasswordChange(
            AuthenticationContext authCtx, @javax.annotation.Nullable CachedAuthUser authorization) {
        java.util.UUID playerId = authCtx.connectionOperation().playerId();
        String playerIp = authCtx.playerAddress() == null
                ? "unknown"
                : authCtx.playerAddress().getHostAddress();

        // The password commit is account-scoped and durable. Revoke UUID state before any
        // optional lookup or connection-bound effect, even when the originating connection was
        // retired while the database commit was in flight.
        ctx.authCache().endSession(playerId);
        ctx.authCache().removeAuthorizedPlayer(playerId);
        restoreOriginAuthorization(authCtx, authorization, playerIp);
        savePasswordChangeAudit(authCtx.username(), playerIp);

        // A committed password change revokes duplicate sessions even if its origin disconnected.
        Player origin = authCtx.player();
        disconnectDuplicateSessions(origin, authCtx.username(), playerIp);

        ctx.runIfConnectionCurrent(authCtx.connectionOperation(),
                () -> PlayerMessages.sendIfNotEmpty(authCtx.player(), ctx.playerComponent(
                        authCtx.player(), "auth.changepassword.success",
                        NamedTextColor.GREEN)));
        if (ctx.logger().isInfoEnabled()) {
            ctx.logger().info(AUTH_MARKER, "Player {} changed password from IP {}",
                    authCtx.username(), playerIp);
        }

        // Premium cache refresh is best-effort. It deliberately follows every mandatory
        // post-commit security effect so a slow or failed lookup cannot delay account revocation.
        var premiumResult = ctx.checkPremiumStatus(
                authCtx.username(), origin, "Premium check during password change",
                authCtx.connectionOperation());
        if (!premiumResult.isDatabaseError() && Boolean.TRUE.equals(premiumResult.getValue())) {
            ctx.authCache().removePremiumPlayer(authCtx.username());
        }
    }

    /**
     * The player who proved the old password stays logged in. Without this the backend connection
     * loses chat and commands, and {@code /login} works only on the auth server.
     */
    private void restoreOriginAuthorization(
            AuthenticationContext authCtx, @javax.annotation.Nullable CachedAuthUser authorization,
            String playerIp) {
        if (authorization == null) {
            return;
        }
        ctx.runIfConnectionCurrent(authCtx.connectionOperation(), () -> ctx.authCache().authorize(
                authCtx.connectionOperation().playerId(), authorization,
                authCtx.username(), playerIp));
    }

    private void savePasswordChangeAudit(String username, String playerIp) {
        AuditLogService audit = ctx.plugin().getAuditLogService();
        if (audit == null) {
            return;
        }
        try {
            audit.save(AuditEventType.PASSWORD_CHANGE, username, playerIp);
        } catch (RuntimeException auditFailure) {
            ctx.logger().error(AUTH_MARKER,
                    "Failed to submit password-change audit for {}", username, auditFailure);
        }
    }

    @SuppressWarnings("PMD.CompareObjectsWithEquals")
    private void disconnectDuplicateSessions(Player origin, String username, String playerIp) {
        for (Player connected : ctx.plugin().getServer().getAllPlayers()) {
            if (connected == origin) {
                continue;
            }
            disconnectDuplicate(connected, username, playerIp);
        }
    }

    private void disconnectDuplicate(Player connected, String username, String playerIp) {
        try {
            if (!connected.getUsername().equalsIgnoreCase(username)) {
                return;
            }
            connected.disconnect(ctx.playerComponent(
                    connected, "general.kick.message", NamedTextColor.YELLOW));
            if (ctx.logger().isWarnEnabled()) {
                ctx.logger().warn(
                        "Disconnected duplicate player {} — password changed from IP {}",
                        username, playerIp);
            }
        } catch (RuntimeException disconnectFailure) {
            ctx.logger().error(AUTH_MARKER,
                    "Failed to disconnect duplicate session for {} after password change",
                    username, disconnectFailure);
        }
    }
}
