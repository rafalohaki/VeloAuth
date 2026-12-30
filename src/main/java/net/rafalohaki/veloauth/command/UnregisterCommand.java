package net.rafalohaki.veloauth.command;

import net.rafalohaki.veloauth.util.PlayerMessages;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.audit.AuditEventType;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.DatabaseErrorHandler;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import net.rafalohaki.veloauth.util.UuidUtils;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.UUID;

/**
 * Handles the admin /unregister command.
 * Deletes a player account from the database and cleans up all caches.
 */
class UnregisterCommand implements SimpleCommand {

    private static final String ERROR_DATABASE_QUERY = "error.database.query";
    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");

    private final CommandContext ctx;

    UnregisterCommand(CommandContext ctx) {
        this.ctx = ctx;
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        return CommandHelper.isAuthorizedAdmin(invocation, ctx);
    }

    @Override
    @SuppressWarnings("FutureReturnValueIgnored")
    public void execute(Invocation invocation) {
        CommandHelper.runAsAuthorizedAdmin(invocation, ctx, (source, args) -> {
            if (args.length != 1) {
                CommandHelper.sendError(source, ctx.messages(), "admin.unregister.usage");
                return;
            }
            String nickname = args[0];
            CommandHelper.runAsyncCommand(() -> processAdminUnregistration(source, nickname),
                    ctx.messages(), source, ERROR_DATABASE_QUERY);
        });
    }

    private void processAdminUnregistration(CommandSource source, String nickname) {
        try {
            var dbResult = ctx.databaseManager().findPlayerByNickname(nickname).join();

            if (handleDatabaseError(dbResult, source, nickname, "Admin unregistration failed for")) {
                return;
            }

            RegisteredPlayer registeredPlayer = dbResult.getValue();
            if (registeredPlayer == null) {
                PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                        "admin.player_not_found", NamedTextColor.RED, nickname));
                return;
            }

            UUID playerUuid = parsePlayerUuid(registeredPlayer, nickname);

            var deleteResult = ctx.databaseManager().deletePlayer(nickname).join();

            if (handleDatabaseError(deleteResult, source, nickname,
                    "Admin unregistration delete failed for")) {
                return;
            }

            if (Boolean.TRUE.equals(deleteResult.getValue())) {
                completeAdminUnregistration(source, nickname, playerUuid);
            } else {
                CommandHelper.sendError(source, ctx.messages(), ERROR_DATABASE_QUERY);
                ctx.logger().error(DB_MARKER,
                        "Failed to delete player account: {} (admin action)", nickname);
            }
        } catch (Exception e) {
            ctx.logger().error(DB_MARKER, "Error during admin account deletion: {}", nickname, e);
            CommandHelper.sendError(source, ctx.messages(), ERROR_DATABASE_QUERY);
        }
    }

    private void completeAdminUnregistration(CommandSource source, String nickname, @javax.annotation.Nullable UUID playerUuid) {
        if (playerUuid != null) {
            clearPlayerAuthState(playerUuid);
        }
        ctx.authCache().removePremiumPlayer(nickname);

        disconnectOnlinePlayer(nickname, playerUuid);
        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                "admin.account_deleted", NamedTextColor.GREEN, nickname));
        String adminName = source instanceof Player player ? player.getUsername() : "CONSOLE";
        ctx.logger().info(AUTH_MARKER, "Admin {} deleted player account: {}", adminName, nickname);
        saveDeletionAudit(source, nickname, adminName);
    }

    private void clearPlayerAuthState(UUID playerUuid) {
        ctx.authCache().removeAuthorizedPlayer(playerUuid);
        ctx.authCache().endSession(playerUuid);
        var pendingStore = ctx.pendingTotpStore();
        if (pendingStore != null) {
            pendingStore.invalidate(playerUuid);
        }
    }

    private void disconnectOnlinePlayer(String nickname, @javax.annotation.Nullable UUID deletedUuid) {
        ctx.plugin().getServer().getPlayer(nickname).ifPresent(player -> {
            UUID onlineUuid = player.getUniqueId();
            if (onlineUuid != null && !onlineUuid.equals(deletedUuid)) {
                clearPlayerAuthState(onlineUuid);
            }
            player.disconnect(ctx.playerComponent(
                    player, "general.kick.message", NamedTextColor.YELLOW));
            ctx.logger().info("Disconnected player {} — account deleted by admin", nickname);
        });
    }

    private void saveDeletionAudit(CommandSource source, String nickname, String adminName) {
        AuditLogService audit = ctx.plugin().getAuditLogService();
        if (audit == null) {
            return;
        }
        String adminIp = source instanceof Player player
                ? PlayerAddressUtils.getPlayerIp(player)
                : null;
        audit.save(AuditEventType.UNREGISTER, nickname, adminIp, "admin=" + adminName);
    }

    private boolean handleDatabaseError(DatabaseManager.DbResult<?> result, CommandSource source, String nickname, String operation) {
        return DatabaseErrorHandler.handleError(result, source, nickname, operation, ctx.logger(), ctx.messages());
    }

    /** The account is deleted by nickname, so a damaged UUID must not make it impossible to remove. */
    @javax.annotation.Nullable
    private UUID parsePlayerUuid(RegisteredPlayer registeredPlayer, String nickname) {
        UUID playerUuid = UuidUtils.parseUuidSafely(registeredPlayer.getUuid());
        if (playerUuid == null) {
            ctx.logger().warn("Deleting account {} with an invalid stored UUID: {}",
                    nickname, registeredPlayer.getUuid());
        }
        return playerUuid;
    }
}
