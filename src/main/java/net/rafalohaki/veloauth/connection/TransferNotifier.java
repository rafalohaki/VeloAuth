package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.util.PlayerMessages;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerText;

/** Sends transfer messages to players only while their generation is still current. */
final class TransferNotifier {

    private static final String CONNECTION_ERROR_GAME_SERVER = "connection.error.game_server";
    private static final String MSG_ERROR_UNKNOWN = "error.unknown";

    private final ConnectionManager lifecycle;
    private final Settings settings;
    private final Messages messages;

    TransferNotifier(ConnectionManager lifecycle, Settings settings, Messages messages) {
        this.lifecycle = lifecycle;
        this.settings = settings;
        this.messages = messages;
    }

    void sendIfNotEmpty(
            Player player, PlayerTransferState state, String messageKey, NamedTextColor color) {
        if (lifecycle.isStale(state)) {
            return;
        }
        Component message = playerMessage(player, settings, messages, messageKey, color);
        if (PlayerMessages.isVisuallyEmpty(message) || lifecycle.isStale(state)) {
            return;
        }
        player.sendMessage(message);
    }

    void sendGameError(Player player) {
        PlayerMessages.sendIfNotEmpty(player, playerMessage(
                player, settings, messages,
                CONNECTION_ERROR_GAME_SERVER, NamedTextColor.RED,
                playerText(player, settings, messages, MSG_ERROR_UNKNOWN)));
    }

    void sendGameErrorIfCurrent(Player player, PlayerTransferState state) {
        if (!lifecycle.isStale(state)) {
            sendGameError(player);
        }
    }

    void sendGameErrorIfCurrent(Player player, PlayerTransferState state, String reason) {
        if (!lifecycle.isStale(state)) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(
                    player, settings, messages,
                    CONNECTION_ERROR_GAME_SERVER, NamedTextColor.RED, reason));
        }
    }
}
