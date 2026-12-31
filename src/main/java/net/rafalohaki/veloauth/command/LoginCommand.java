package net.rafalohaki.veloauth.command;

import net.rafalohaki.veloauth.util.PlayerMessages;

import at.favre.lib.crypto.bcrypt.BCrypt;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.audit.AuditEventType;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.auth.totp.PendingTotpState;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import net.rafalohaki.veloauth.util.SecurityUtils;

import java.net.InetAddress;

/**
 * Handles the /login command.
 * Validates credentials against the database and delegates
 * post-auth flow to {@link PostAuthFlow}.
 * <p>
 * This command is hidden from players who are already authenticated
 * and not on the auth server (via {@link #hasPermission}).
 */
class LoginCommand implements SimpleCommand {

    private static final String ERROR_DATABASE_QUERY = "error.database.query";

    private final CommandContext ctx;

    LoginCommand(CommandContext ctx) {
        this.ctx = ctx;
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        return CommandHelper.isPlayerOnAuthServerAndNeedsAuthentication(invocation, ctx);
    }

    @Override
    @SuppressWarnings("FutureReturnValueIgnored")
    public void execute(Invocation invocation) {
        Player player = CommandHelper.validatePlayerSource(invocation.source(), ctx.messages());
        if (player == null) {
            return;
        }
        String[] args = invocation.arguments();
        if (args.length != 1) {
            PlayerMessages.sendIfNotEmpty(player, ctx.playerComponent(
                    player, "auth.login.usage", NamedTextColor.YELLOW));
            return;
        }
        String password = args[0];
        ConnectionLifecycleRegistry.Operation operation = ctx.captureConnectionOperation(player);
        if (operation == null) {
            return;
        }
        ctx.runAsyncCommand(player, operation,
                () -> processLogin(player, password, operation), ERROR_DATABASE_QUERY);
    }

    private void processLogin(
            Player player, String password,
            ConnectionLifecycleRegistry.Operation operation) {
        if (!ctx.beginConnectionCommand(player, operation)) {
            return;
        }
        try {
            InetAddress playerAddress = PlayerAddressUtils.getPlayerAddress(player);
            if (ctx.rejectRateLimited(player, playerAddress, operation)) {
                return;
            }

            AuthenticationContext authContext = ctx.validateAndAuthenticatePlayer(
                    player, "login", operation);
            if (authContext == null) {
                return;
            }

            if (alreadyLoggedIn(player, authContext)) {
                return;
            }

            String hash = authenticatedHashOrNull(player, authContext);
            if (hash == null) {
                return;
            }

            handlePasswordCheck(playerAddress, password, hash, authContext);
        } finally {
            ctx.releaseCommandLock(operation.playerId(), operation);
        }
    }

    /**
     * Short-circuits only when BOTH authorization and an active session are valid.
     * If authorized but the session has expired (TTL timeout or IP/nickname eviction),
     * the login flow falls through to the password check — the player has reached the auth
     * server and must re-authenticate. This closes the pre-1.3.3 deadlock where /login
     * replied "already logged in" while ServerPreConnectEvent blocked the backend transfer.
     */
    private boolean alreadyLoggedIn(Player player, AuthenticationContext authContext) {
        String playerIp = PlayerAddressUtils.getPlayerIp(player);
        if (!ctx.authCache().isPlayerAuthorized(player.getUniqueId(), playerIp)
                || !ctx.authCache().hasActiveSession(player.getUniqueId(), authContext.username(), playerIp)) {
            return false;
        }
        ctx.runIfConnectionCurrent(authContext.connectionOperation(),
                () -> PlayerMessages.sendIfNotEmpty(player, ctx.playerComponent(
                        player, "auth.login.already_logged_in", NamedTextColor.YELLOW)));
        return true;
    }

    private String authenticatedHashOrNull(Player player, AuthenticationContext authContext) {
        if (authContext.registeredPlayer() == null) {
            sendNotRegistered(player, authContext);
            return null;
        }
        String hash = authContext.registeredPlayer().getHash();
        if (hash == null || hash.isBlank()) {
            sendNotRegistered(player, authContext);
            return null;
        }
        return hash;
    }

    private void sendNotRegistered(Player player, AuthenticationContext authContext) {
        ctx.runIfConnectionCurrent(authContext.connectionOperation(),
                () -> PlayerMessages.sendIfNotEmpty(player, ctx.playerComponent(
                        player, "auth.login.not_registered", NamedTextColor.RED)));
    }

    private void handlePasswordCheck(
            InetAddress playerAddress, String password, String hash,
            AuthenticationContext authContext) {
        BCrypt.Result result = BCrypt.verifyer().verify(password.toCharArray(), hash);

        if (!result.verified) {
            // Account the guess before the currency check: a client can close the socket
            // while BCrypt runs, and skipping the counters here would grant it unlimited
            // unthrottled guesses. Only the user-visible effects stay connection-bound.
            boolean blocked = SecurityUtils.registerFailedLogin(
                    authContext.playerAddress(), authContext.username(), ctx.authCache());
            if (playerAddress != null) {
                ctx.ipRateLimiter().incrementAttempts(playerAddress);
            }
            if (!ctx.isConnectionCurrent(authContext.connectionOperation())) {
                return;
            }
            handleFailedLogin(authContext, blocked);
            return;
        }

        if (!ctx.isConnectionCurrent(authContext.connectionOperation())) {
            return;
        }

        handleSuccessfulLogin(authContext);
    }

    private void handleSuccessfulLogin(AuthenticationContext authContext) {
        try {
            // 2FA gate — if the account has a TOTP token AND the feature is currently enabled,
            // park the player in a pending state instead of transferring to backend. The /2fa verify
            // command completes the transfer once the player produces a valid code. Password-only
            // knowledge must not rewrite LOGINIP/LOGINDATE on a TOTP account.
            if (shouldRequireTotp(authContext.registeredPlayer())) {
                parkForTotpVerify(authContext);
                return;
            }

            if (!ctx.persistLoginData(authContext)) {
                return;
            }

            if (PostAuthFlow.execute(ctx, authContext, authContext.registeredPlayer(), "logged in")) {
                ctx.runIfConnectionCurrent(authContext.connectionOperation(), () -> {
                    PlayerMessages.sendIfNotEmpty(authContext.player(), ctx.playerComponent(
                            authContext.player(), "auth.login.success", NamedTextColor.GREEN));
                    emitAudit(AuditEventType.LOGIN_OK, authContext, null);
                });
            }

        } catch (java.util.concurrent.CompletionException e) {
            if (ctx.logger().isErrorEnabled()) {
                ctx.logger().error("Error processing successful login: {}", authContext.username(), e);
            }
            ctx.runIfConnectionCurrent(authContext.connectionOperation(),
                    () -> ctx.sendDatabaseErrorMessage(authContext.player()));
        }
    }

    /**
     * True iff the player has a TOTP secret and the active startup snapshot enables two-factor.
     * Reloaded two-factor edits remain pending until a full proxy restart, so one running process
     * cannot change enforcement semantics underneath an authentication flow.
     */
    private boolean shouldRequireTotp(RegisteredPlayer dbPlayer) {
        if (!ctx.settings().getTwoFactorSettings().isEnabled()) {
            return false;
        }
        String token = dbPlayer.getTotpToken();
        return token != null && !token.isBlank();
    }

    private void parkForTotpVerify(AuthenticationContext authContext) {
        Player player = authContext.player();
        ctx.runIfConnectionCurrent(authContext.connectionOperation(), () -> {
            String ip = PlayerAddressUtils.getPlayerIp(player);
            ctx.pendingTotpStore().put(PendingTotpState.forLogin(
                    player.getUniqueId(), authContext.registeredPlayer(), ip));
            PlayerMessages.sendIfNotEmpty(player, ctx.playerComponent(
                    player, "2fa.login.pending_prompt", NamedTextColor.GOLD));

            if (ctx.logger().isDebugEnabled()) {
                ctx.logger().debug("Player {} parked for 2FA verification (IP {})",
                        authContext.username(), ip);
            }
        });
    }

    private void handleFailedLogin(AuthenticationContext authContext, boolean blocked) {
        if (blocked) {
            reportFailedLogin(authContext, true, "security.brute_force.blocked",
                    "brute-force-blocked", "Player {} blocked for brute force from IP {}");
        } else {
            reportFailedLogin(authContext, false, "auth.login.incorrect_password",
                    "wrong-password", "Failed login attempt for player {} from IP {}");
        }
    }

    private void reportFailedLogin(
            AuthenticationContext authContext, boolean blocked, String messageKey,
            String auditReason, String logMessage) {
        ctx.runIfConnectionCurrent(authContext.connectionOperation(), () -> {
            Player player = authContext.player();
            PlayerMessages.sendIfNotEmpty(player, ctx.playerComponent(player, messageKey, NamedTextColor.RED));
            String playerIp = PlayerAddressUtils.getPlayerIp(player);
            if (blocked) {
                if (ctx.logger().isWarnEnabled()) {
                    ctx.logger().warn(logMessage, authContext.username(), playerIp);
                }
            } else if (ctx.logger().isDebugEnabled()) {
                ctx.logger().debug(logMessage, authContext.username(), playerIp);
            }
            emitAudit(AuditEventType.LOGIN_FAIL, authContext, auditReason);
        });
    }

    private void emitAudit(AuditEventType type, AuthenticationContext authContext, String details) {
        AuditLogService audit = ctx.plugin().getAuditLogService();
        if (audit == null) {
            return;
        }
        audit.save(type, authContext.username(),
                PlayerAddressUtils.getPlayerIp(authContext.player()), details);
    }
}
