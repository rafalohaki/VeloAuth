package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.proxy.Player;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.util.FloodgateDetector;

/** Routing bypass policy: auth-server skips for premium/Floodgate players. */
final class RoutingPolicy {

    private RoutingPolicy() {
    }

    static boolean isFloodgatePlayer(Player player, Settings.FloodgateSettings floodgateSettings) {
        return floodgateSettings.isEnabled()
                && FloodgateDetector.isBedrockPlayer(player.getUniqueId());
    }

    static boolean shouldBypassAuthServer(Player player, Settings.FloodgateSettings floodgateSettings) {
        return floodgateSettings.isBypassAuthServer()
                && isFloodgatePlayer(player, floodgateSettings);
    }

    static boolean isFloodgatePreLogin(String username, Settings.FloodgateSettings floodgateSettings) {
        return floodgateSettings.isEnabled()
                && FloodgateDetector.isBedrockUsername(username);
    }

    static boolean shouldBypassAuthServerForPremium(
            Player player, Settings.PremiumSettings premiumSettings) {
        return premiumSettings.isBypassAuthServer() && player.isOnlineMode();
    }
}
