package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.ConnectionRequestBuilder;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;

/**
 * Renders Adventure kick reasons as readable text. {@code Component.toString()} dumps internal
 * state and would obscure log messages; the immutable serializers keep this thread-safe.
 */
final class KickReasonRenderer {

    private static final String UNKNOWN_REASON = "unknown";

    private KickReasonRenderer() {}

    /** Renders a kick reason as plain text, or {@code unknown} when it is missing. */
    static String renderPlain(Component component) {
        if (component == null) {
            return UNKNOWN_REASON;
        }
        return PlainTextComponentSerializer.plainText().serialize(component);
    }

    /** Renders a kick reason with legacy {@code §}-style color codes. */
    static String renderLegacy(Component component) {
        if (component == null) {
            return UNKNOWN_REASON;
        }
        return LegacyComponentSerializer.legacySection().serialize(component);
    }

    /** Renders the reason of a connection result, or {@code unknown} when it is missing. */
    static String renderPlain(ConnectionRequestBuilder.Result result) {
        if (result == null) {
            return UNKNOWN_REASON;
        }
        return result.getReasonComponent().map(KickReasonRenderer::renderPlain).orElse(UNKNOWN_REASON);
    }
}
