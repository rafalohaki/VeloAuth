package net.rafalohaki.veloauth.listener;

import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.UUID;

/** Parses the PREMIUMUUID of an authoritative AUTH row; malformed values mean "no stored identity". */
final class PremiumUuidBinding {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");

    private PremiumUuidBinding() {
    }

    static UUID parse(RegisteredPlayer player, Logger logger) {
        String value = player.getPremiumUuid();
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException _) {
            logger.error(SECURITY_MARKER,
                    "Malformed PREMIUMUUID in authoritative AUTH row for {}", player.getNickname());
            return null;
        }
    }
}
