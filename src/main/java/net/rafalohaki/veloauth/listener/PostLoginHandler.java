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
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;

/**
 * Handles post-login routing and conflict resolution logic.
 * Extracted from AuthListener to reduce complexity and improve testability.
 */
public class PostLoginHandler {

    private final AuthCache authCache;
    private final DatabaseManager databaseManager;
    private final Settings settings;
    private final Messages messages;
    private final Logger logger;

    /**
     * Creates a new PostLoginHandler.
     *
     * @param authCache         Cache for authorization and sessions
     * @param databaseManager   Manager for database operations
     * @param settings          Plugin settings for client-language detection
     * @param messages          i18n message system
     * @param logger            Logger instance
     */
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

        // Premium player is now authorized in cache. ServerPreConnectEvent either preserves
        // the original backend target for the explicit passthrough opt-in or uses the default
        // auth-server hop followed by the existing auto-transfer flow.
        if (logger.isDebugEnabled()) {
            logger.debug("Premium player {} authorized - ServerPreConnectEvent will apply configured routing",
                    player.getUsername());
        }
    }

    /**
     * Handles offline player post-login (authorization check or auth server transfer).
     *
     * <p>An authorization cache entry never renews an expired session. Session TTL is a
     * security boundary: once it expires the player must authenticate again. LoginCommand
     * checks both authorization and active-session state, so this no longer causes the old
     * "already logged in" deadlock.
     *
     * @param player   The offline player
     * @param playerIp Player's IP address
     */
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

    /**
     * Tells the owner of a password account that a premium Minecraft account uses the same
     * nickname. Nothing changes for the owner; the notice only explains who else may appear under
     * the nickname and where an administrator can review the conflict.
     *
     * @param player The player who logged into the conflicted account
     */
    public void showConflictResolutionMessage(Player player) {
        Component message = Component.text()
                .append(playerMessage(player, settings, messages,
                        "player.conflict.offline_owner.header", NamedTextColor.YELLOW))
                .append(Component.newline())
                .append(playerMessage(player, settings, messages,
                        "player.conflict.offline_owner.body", NamedTextColor.GRAY))
                .build();

        player.sendMessage(message);
        logger.info("[CONFLICT MESSAGE] Sent conflict notice to password account player: {}",
                player.getUsername());
    }

    /**
     * Tells a Mojang-verified player that the nickname also has a password account on this
     * server, which is why they play with their own Mojang data.
     *
     * @param player The Mojang-verified player
     */
    public void showPremiumNamesakeNotice(Player player) {
        player.sendMessage(playerMessage(player, settings, messages,
                "player.conflict.premium_notice", NamedTextColor.YELLOW));
        logger.info("[CONFLICT MESSAGE] Sent nickname notice to Mojang-verified player: {}",
                player.getUsername());
    }

    /**
     * Checks if the player's account is marked as in nickname conflict. Both sides log in the
     * same way here, the account owner with a password and the premium owner who has none, so
     * each of them is told why the nickname is disputed.
     *
     * @param player The player to check
     * @return true if the account is marked as in nickname conflict
     */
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
