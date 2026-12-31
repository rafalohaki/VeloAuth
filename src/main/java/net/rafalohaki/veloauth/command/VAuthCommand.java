package net.rafalohaki.veloauth.command;

import net.rafalohaki.veloauth.util.PlayerMessages;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.audit.AuditEventType;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import net.rafalohaki.veloauth.util.UuidUtils;

import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CompletionException;
import net.rafalohaki.veloauth.database.DatabaseManager;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

/**
 * Komenda /vauth - komendy administratora.
 * Extracted from CommandHandler for single-responsibility.
 */
class VAuthCommand implements SimpleCommand {

    private static final String ERROR_DATABASE_QUERY = "error.database.query";
    private static final String ERROR_REPORT_FAILED = "admin.report.failed";
    private static final String CONFLICT_PREFIX = "   §7";
    private static final String RELOAD_WARNING_KEY = "admin.reload.pending_restart";
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");
    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");

    private final CommandContext ctx;

    VAuthCommand(CommandContext ctx) {
        this.ctx = ctx;
    }

    @Override
    public boolean hasPermission(Invocation invocation) {
        return CommandHelper.isAuthorizedAdmin(invocation, ctx);
    }

    @Override
    public void execute(Invocation invocation) {
        CommandHelper.runAsAuthorizedAdmin(invocation, ctx, this::dispatchSubcommand);
    }

    private void dispatchSubcommand(CommandSource source, String[] args) {
        if (args.length == 0) {
            sendAdminHelp(source);
            return;
        }

        String subcommand = args[0].toLowerCase(Locale.ROOT);

        switch (subcommand) {
            case "reload" -> ctx.runAsyncCommand(
                    source, () -> handleReloadCommand(source), "admin.reload.failed");
            case "cache-reset" -> handleCacheResetCommand(source, args);
            case "stats" -> ctx.runAsyncCommand(
                    source, () -> processStatsCommand(source), ERROR_DATABASE_QUERY);
            case "conflicts" -> ctx.runAsyncCommand(
                    source, () -> processConflictsCommand(source), ERROR_DATABASE_QUERY);
            case "2fa-remove" -> handleTwoFactorRemoveCommand(source, args);
            case "report" -> handleReportCommand(source);
            default -> {
                PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                        "admin.unknown_command", NamedTextColor.RED, subcommand));
                sendAdminHelp(source);
            }
        }
    }

    private void handleTwoFactorRemoveCommand(CommandSource source, String[] args) {
        if (args.length != 2) {
            CommandHelper.sendError(source, ctx.messages(), "admin.2fa.remove.usage");
            return;
        }
        String nickname = args[1];
        ctx.runAsyncCommand(source, () -> processTwoFactorRemove(source, nickname), ERROR_DATABASE_QUERY);
    }

    @SuppressWarnings("FutureReturnValueIgnored")
    private void processTwoFactorRemove(CommandSource source, String nickname) {
        if (!ctx.ensureDatabaseConnected(source, "Admin 2fa-remove")) {
            return;
        }

        RegisteredPlayer registered = findRemovableTwoFactorPlayer(source, nickname);
        if (registered == null) {
            return;
        }

        registered.setTotpToken(null);
        if (!saveTwoFactorRemoval(source, nickname, registered)) {
            return;
        }

        disconnectAfterTwoFactorRemoval(nickname);
        emitAdminAudit(source, nickname, registered);

        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                "admin.2fa.remove.success", NamedTextColor.GREEN, nickname));
    }

    private RegisteredPlayer findRemovableTwoFactorPlayer(CommandSource source, String nickname) {
        NicknameLookup lookup = lookupByNickname(source, nickname,
                "Admin 2fa-remove lookup failed for {}", "Admin 2fa-remove lookup");
        if (lookup.failed()) {
            return null;
        }

        RegisteredPlayer registered = lookup.player();
        if (registered == null) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    "admin.2fa.remove.not_found", NamedTextColor.RED, nickname));
            return null;
        }
        if (registered.getTotpToken() == null || registered.getTotpToken().isBlank()) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    "admin.2fa.remove.not_enabled", NamedTextColor.YELLOW, nickname));
            return null;
        }
        return registered;
    }

    private NicknameLookup lookupByNickname(
            CommandSource source, String nickname, String logMessage, String operation) {
        DatabaseManager.DbResult<RegisteredPlayer> lookupResult;
        try {
            lookupResult = ctx.databaseManager().findPlayerByNickname(nickname).join();
        } catch (CompletionException e) {
            ctx.logger().error(DB_MARKER, logMessage, nickname, e);
            ctx.sendDatabaseErrorMessage(source);
            return new NicknameLookup(null, true);
        }
        if (ctx.handleDatabaseError(lookupResult, source, nickname, operation)) {
            return new NicknameLookup(null, true);
        }
        return new NicknameLookup(lookupResult.getValue(), false);
    }

    private boolean saveTwoFactorRemoval(
            CommandSource source, String nickname, RegisteredPlayer registered) {
        var saveResult = ctx.databaseManager().updateTotpToken(registered, true).join();
        if (ctx.handleDatabaseError(saveResult, source, nickname, "Admin 2fa-remove save")) {
            return false;
        }
        if (!Boolean.TRUE.equals(saveResult.getValue())) {
            ctx.sendDatabaseErrorMessage(source);
            return false;
        }
        return true;
    }

    // Disconnect the online player so they re-/login without 2FA (token is gone now).
    // Mirrors /unregister behavior: don't leave the player in a stale session.
    // Also wipe any in-flight pending TOTP verification: if the admin is removing 2FA
    // because of a suspected compromise, leaving a stale `pending LOGIN` state (with
    // the now-old token cached on it) would let an attacker mid-flow complete their
    // verification against the soon-to-be-deleted token. Belt and suspenders.
    private void disconnectAfterTwoFactorRemoval(String nickname) {
        ctx.plugin().getServer().getPlayer(nickname).ifPresent(p -> {
            ctx.pendingTotpStore().invalidate(p.getUniqueId());
            p.disconnect(ctx.playerComponent(
                    p, "general.kick.message", NamedTextColor.YELLOW));
            if (ctx.logger().isInfoEnabled()) {
                ctx.logger().info(AUTH_MARKER, "Disconnected {} after admin 2FA wipe", nickname);
            }
        });
    }

    private void emitAdminAudit(CommandSource source, String nickname, RegisteredPlayer registered) {
        AuditLogService audit = ctx.auditLogService();
        if (audit == null) {
            return;
        }
        String adminName = source instanceof Player p ? p.getUsername() : "CONSOLE";
        String adminIp = source instanceof Player p ? PlayerAddressUtils.getPlayerIp(p) : null;
        String details = "admin=" + adminName + " uuid=" + registered.getUuid();
        audit.save(AuditEventType.TWO_FACTOR_DISABLED, nickname, adminIp, details);
    }

    private void handleReloadCommand(CommandSource source) {
        boolean success = ctx.plugin().reloadConfig();
        if (success) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.reload.success", NamedTextColor.GREEN));
            sendLocalizedReloadWarning(source, ctx.settings().getPendingRestartChanges());
        } else {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.reload.failed", NamedTextColor.RED));
        }
    }

    private void handleCacheResetCommand(CommandSource source, String[] args) {
        if (args.length == 2) {
            String nickname = args[1];
            ctx.runAsyncCommand(source, () -> processSinglePlayerCacheReset(source, nickname), ERROR_DATABASE_QUERY);
        } else {
            ctx.authCache().clearKeepingConnected(
                    uuid -> ctx.plugin().getServer().getPlayer(uuid).isPresent());
            ctx.databaseManager().clearCache();
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.cache_reset.success", NamedTextColor.GREEN));
        }
    }

    private void handleReportCommand(CommandSource source) {
        Settings.OperationSettings operationSettings = ctx.settings().captureOperationSettings();
        if (!operationSettings.report().enabled()) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.report.disabled", NamedTextColor.RED));
            return;
        }
        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.report.generating", NamedTextColor.YELLOW));
        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.report.warning", NamedTextColor.YELLOW));
        ctx.runAsyncCommand(
                source, () -> processReport(source, operationSettings), ERROR_REPORT_FAILED);
    }

    private void processReport(CommandSource source, Settings.OperationSettings operationSettings) {
        net.rafalohaki.veloauth.report.ReportService reportService = ctx.reportService();
        if (reportService == null) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    ERROR_REPORT_FAILED, NamedTextColor.RED, "report service not initialized"));
            return;
        }
        net.rafalohaki.veloauth.report.ReportService.ReportResult result =
                reportService.generateAndUpload(operationSettings);
        if (result.success()) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    "admin.report.success", NamedTextColor.GREEN, result.url()));
        } else {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    ERROR_REPORT_FAILED, NamedTextColor.RED, result.error()));
        }
    }

    private void sendAdminHelp(CommandSource source) {
        sendMessages(source, NamedTextColor.YELLOW,
                "admin.help.header", "admin.help.reload", "admin.help.cache",
                "admin.help.stats", "admin.help.conflicts", "admin.help.2fa_remove",
                "admin.help.report");
    }

    private void sendMessages(CommandSource source, NamedTextColor color, String... keys) {
        for (String key : keys) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(key, color));
        }
    }

    @Override
    public List<String> suggest(Invocation invocation) {
        String[] args = invocation.arguments();

        if (args.length == 1) {
            return List.of("reload", "cache-reset", "stats", "conflicts", "2fa-remove", "report");
        }

        return List.of();
    }

    private void processConflictsCommand(CommandSource source) {
        if (!ctx.ensureDatabaseConnected(source, "Admin conflicts command")) {
            return;
        }

        List<RegisteredPlayer> conflicts;
        try {
            conflicts = ctx.databaseManager().findPlayersInConflictMode().join();
        } catch (CompletionException e) {
            ctx.logger().error(DB_MARKER, "Failed to fetch conflict players", e);
            ctx.sendDatabaseErrorMessage(source);
            return;
        }
        if (conflicts == null || !ctx.ensureDatabaseConnected(source, "Admin conflicts command")) {
            return;
        }

        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.conflicts.header", NamedTextColor.YELLOW));

        if (conflicts.isEmpty()) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.conflicts.none", NamedTextColor.GREEN));
            return;
        }

        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                "admin.conflicts.found", NamedTextColor.YELLOW, conflicts.size()));

        for (int i = 0; i < conflicts.size(); i++) {
            PlayerMessages.sendIfNotEmpty(source, ValidationUtils.createWarningComponent(
                    buildConflictInfo(conflicts.get(i), i + 1)));
        }

        sendConflictTips(source);
    }

    private String buildConflictInfo(RegisteredPlayer conflict, int position) {
        // Initial capacity sized for a typical conflict block: ~5 fields × ~40 chars + headers.
        StringBuilder conflictInfo = new StringBuilder(256);
        conflictInfo.append("§e").append(position).append(". §f").append(conflict.getNickname()).append("\n");
        conflictInfo.append(CONFLICT_PREFIX).append(ctx.messages().get("admin.conflicts.uuid", conflict.getUuid())).append("\n");
        conflictInfo.append(CONFLICT_PREFIX).append(ctx.messages().get("admin.conflicts.ip", conflict.getIp())).append("\n");

        long conflictTime = conflict.getConflictTimestamp();
        if (conflictTime > 0) {
            long hoursAgo = (System.currentTimeMillis() - conflictTime) / (1000 * 60 * 60);
            conflictInfo.append(CONFLICT_PREFIX).append(ctx.messages().get("admin.conflicts.hours_ago", hoursAgo)).append("\n");
        }

        if (conflict.getOriginalNickname() != null &&
                !conflict.getOriginalNickname().equals(conflict.getNickname())) {
            conflictInfo.append(CONFLICT_PREFIX)
                    .append(ctx.messages().get("admin.conflicts.original_nick", conflict.getOriginalNickname()))
                    .append("\n");
        }

        boolean isPremium = ctx.databaseManager().isPlayerPremiumRuntime(conflict);
        String statusKey = isPremium ? "admin.conflicts.status_premium" : "admin.conflicts.status_offline";
        conflictInfo.append(CONFLICT_PREFIX).append(ctx.messages().get(statusKey)).append("\n");
        return conflictInfo.toString();
    }

    private void sendConflictTips(CommandSource source) {
        source.sendMessage(ValidationUtils.createWarningComponent(""));
        sendMessages(source, NamedTextColor.YELLOW,
                "admin.conflicts.tips_header", "admin.conflicts.tip_premium",
                "admin.conflicts.tip_offline", "admin.conflicts.tip_admin");
    }

    private void processSinglePlayerCacheReset(CommandSource source, String nickname) {
        PlayerLookupResult playerLookup = resolvePlayerUuid(source, nickname);
        if (playerLookup.handledError()) {
            return;
        }

        UUID playerUuid = playerLookup.playerUuid();
        if (playerUuid == null) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    "admin.cache_reset.player_not_found", NamedTextColor.RED, nickname));
            return;
        }

        if (ctx.authCache().findAuthorizedPlayer(playerUuid).isEmpty()) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                    "admin.cache_reset.player_not_found", NamedTextColor.RED, nickname));
            return;
        }

        ctx.authCache().removeAuthorizedPlayer(playerUuid);
        ctx.authCache().endSession(playerUuid);
        var pendingStore = ctx.pendingTotpStore();
        if (pendingStore != null) {
            pendingStore.invalidate(playerUuid);
        }
        disconnectAfterCacheReset(playerUuid);
        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                "admin.cache_reset.player", NamedTextColor.GREEN, nickname));
    }

    /**
     * Without a login the player has no chat or commands, and {@code /login} works only on the
     * auth server, so they have to reconnect. Premium players are verified by Mojang instead.
     */
    private void disconnectAfterCacheReset(UUID playerUuid) {
        ctx.plugin().getServer().getPlayer(playerUuid)
                .filter(player -> !player.isOnlineMode())
                .ifPresent(player -> player.disconnect(ctx.playerComponent(
                        player, "general.kick.message", NamedTextColor.YELLOW)));
    }

    private void processStatsCommand(CommandSource source) {
        if (!ctx.ensureDatabaseConnected(source, "Admin stats command")) {
            return;
        }

        var totalF = ctx.databaseManager().getTotalRegisteredAccounts();
        var premiumF = ctx.databaseManager().getTotalPremiumAccounts();
        var nonPremiumF = ctx.databaseManager().getTotalNonPremiumAccounts();

        try {
            java.util.concurrent.CompletableFuture.allOf(totalF, premiumF, nonPremiumF).join();
        } catch (CompletionException e) {
            ctx.logger().error(DB_MARKER, "Failed to fetch player statistics", e);
            ctx.sendDatabaseErrorMessage(source);
            return;
        }
        if (!ctx.ensureDatabaseConnected(source, "Admin stats command")) {
            return;
        }

        int total = totalF.join();
        int premium = premiumF.join();
        int nonPremium = nonPremiumF.join();

        var cacheStats = ctx.authCache().getStats();
        int dbCacheSize = ctx.databaseManager().getCacheSize();
        String dbStatus = ctx.messages().get(ctx.databaseManager().isConnected()
                ? "database.connected" : "database.disconnected");

        StringBuilder statsMessage = new StringBuilder();
        statsMessage.append(ctx.messages().get("admin.stats.header")).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.premium_accounts", premium)).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.nonpremium_accounts", nonPremium)).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.total_accounts", total)).append("\n");
        double pct = total > 0 ? (premium * 100.0 / total) : 0.0;
        statsMessage.append(ctx.messages().get("admin.stats.premium_percentage", pct)).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.authorized_players", cacheStats.authorizedPlayersCount())).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.premium_cache", cacheStats.premiumCacheCount())).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.database_cache", dbCacheSize)).append("\n");
        statsMessage.append(ctx.messages().get("admin.stats.database_status", (Object) dbStatus));

        PlayerMessages.sendIfNotEmpty(source, ValidationUtils.createWarningComponent(statsMessage.toString()));
    }

    private PlayerLookupResult resolvePlayerUuid(CommandSource source, String nickname) {
        return ctx.plugin().getServer().getPlayer(nickname)
                .map(player -> new PlayerLookupResult(player.getUniqueId(), false))
                .orElseGet(() -> resolveRegisteredPlayerUuid(source, nickname));
    }

    private PlayerLookupResult resolveRegisteredPlayerUuid(CommandSource source, String nickname) {
        NicknameLookup lookup = lookupByNickname(source, nickname,
                "Failed to look up player {} for cache reset", "Admin cache reset lookup");
        if (lookup.failed()) {
            return new PlayerLookupResult(null, true);
        }

        RegisteredPlayer registeredPlayer = lookup.player();
        if (registeredPlayer == null) {
            return new PlayerLookupResult(null, false);
        }

        UUID playerUuid = UuidUtils.parseUuidSafely(registeredPlayer.getUuid());
        if (playerUuid == null) {
            PlayerMessages.sendIfNotEmpty(source, ctx.messages().component("admin.uuid_invalid", NamedTextColor.RED));
            return new PlayerLookupResult(null, true);
        }
        return new PlayerLookupResult(playerUuid, false);
    }

    private void sendLocalizedReloadWarning(CommandSource source, java.util.Set<String> pendingChanges) {
        if (pendingChanges.isEmpty()) {
            return;
        }
        PlayerMessages.sendIfNotEmpty(source, ctx.messages().component(
                RELOAD_WARNING_KEY,
                NamedTextColor.YELLOW,
                String.join(", ", pendingChanges)));
    }

    private record PlayerLookupResult(UUID playerUuid, boolean handledError) {}

    /** Outcome of a nickname lookup: {@code failed} means the error was already reported. */
    private record NicknameLookup(RegisteredPlayer player, boolean failed) {}
}
