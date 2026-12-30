package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.slf4j.Logger;

import static java.util.Objects.requireNonNull;
import net.rafalohaki.veloauth.util.PlayerMessages;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;

/** Post-login authorization and conflict-notice handling. */
public class PostLoginHandler {

    private final AuthCache authCache;
    private final DatabaseManager databaseManager;
    private final Settings settings;
    private final Messages messages;
    private final Logger logger;

    PostLoginHandler(AuthCache authCache,
                           DatabaseManager databaseManager,
                           Settings settings,
                           Messages messages,
                           Logger logger) {
        this.authCache = requireNonNull(authCache, "authCache");
        this.databaseManager = requireNonNull(databaseManager, "databaseManager");
        this.settings = requireNonNull(settings, "settings");
        this.messages = requireNonNull(messages, "messages");
        this.logger = requireNonNull(logger, "logger");
    }

    /**
     * Handles premium player post-login (authorization and session start).
     *
     * @param player   The premium player
     * @param playerIp Player's IP address
     */
    public void handlePremiumPlayer(Player player, String playerIp) {
        if (logger.isInfoEnabled()) {
            logger.info("Premium player {} verified", player.getUsername());
        }

        PremiumAuthorizer.authorize(player, playerIp, authCache);
        if (logger.isDebugEnabled()) {
            logger.debug("Premium player {} authorized - ServerPreConnectEvent will apply configured routing",
                    player.getUsername());
        }
    }

    public void handleOfflinePlayer(Player player, String playerIp) {
        java.util.UUID uuid = player.getUniqueId();
        String nickname = player.getUsername();
        if (!authCache.isPlayerAuthorized(uuid, playerIp)) {
            if (logger.isDebugEnabled()) {
                logger.debug("Player {} is not authorized - ServerPreConnectEvent will route to auth server",
                        player.getUsername());
            }
            // ServerPreConnectEvent will redirect to auth server automatically
            return;
        }
        if (!authCache.hasActiveSession(uuid, nickname, playerIp) && logger.isDebugEnabled()) {
            logger.debug("Session expired for authorized player {} - password authentication required",
                    nickname);
        }
    }

    public void showConflictResolutionMessage(Player player) {
        Component header = playerMessage(player, settings, messages,
                "player.conflict.offline_owner.header", NamedTextColor.YELLOW);
        Component body = playerMessage(player, settings, messages,
                "player.conflict.offline_owner.body", NamedTextColor.GRAY);
        boolean hasHeader = !PlayerMessages.isVisuallyEmpty(header);
        boolean hasBody = !PlayerMessages.isVisuallyEmpty(body);
        if (!hasHeader && !hasBody) {
            return;
        }
        Component message = hasHeader ? header : body;
        if (hasHeader && hasBody) {
            message = Component.text().append(header).append(Component.newline()).append(body).build();
        }

        player.sendMessage(message);
        logger.info("[CONFLICT MESSAGE] Sent conflict notice to password account player: {}",
                player.getUsername());
    }

    public void showPremiumNamesakeNotice(Player player) {
        PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages,
                "player.conflict.premium_notice", NamedTextColor.YELLOW));
        logger.info("[CONFLICT MESSAGE] Sent nickname notice to Mojang-verified player: {}",
                player.getUsername());
    }

    public boolean shouldShowConflictMessage(Player player) {
        try {
            var dbResult = databaseManager.findPlayerWithRuntimeDetection(player.getUsername()).join();
            if (dbResult == null || dbResult.isDatabaseError()) {
                logger.debug("Cannot check conflict message for {} - DB error", player.getUsername());
                return false;
            }

            RegisteredPlayer registeredPlayer = dbResult.getValue();
            return registeredPlayer != null && registeredPlayer.getConflictMode();
        } catch (java.util.concurrent.CompletionException e) {
            logger.error("Database error checking conflict message for {}", player.getUsername(), e);
            return false;
        }
    }
}
