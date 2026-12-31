package net.rafalohaki.veloauth.util;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;

/**
 * Player-facing message resolution honoring client-language detection (issues #50/#52):
 * the player's Minecraft locale when enabled and translated, otherwise the configured
 * default language (with per-key English fallback inside {@link Messages}).
 */
public final class PlayerMessages {

    private static final PlainTextComponentSerializer PLAIN_TEXT = PlainTextComponentSerializer.plainText();

    private PlayerMessages() {
    }

    public static Component playerMessage(@javax.annotation.Nullable Player player,
                                          Settings settings, Messages messages,
                                          String key, NamedTextColor color, Object... args) {
        if (settings.isDetectClientLanguage()) {
            return messages.componentForLocale(PlayerLocaleUtils.clientLocale(player), key, color, args);
        }
        return messages.component(key, color, args);
    }

    /**
     * Resolves a player-localized message to plain text. Used when one localized message is
     * embedded as a placeholder argument inside another player-localized message.
     */
    public static String playerText(@javax.annotation.Nullable Player player,
                                    Settings settings, Messages messages,
                                    String key, Object... args) {
        if (settings.isDetectClientLanguage()) {
            return messages.getForLocale(PlayerLocaleUtils.clientLocale(player), key, args);
        }
        return messages.get(key, args);
    }

    /**
     * Returns {@code true} when a component is {@code null}, empty, or renders no visible text
     * (e.g. a message key set to an empty value or formatting-only codes such as {@code &a}).
     */
    public static boolean isVisuallyEmpty(@javax.annotation.Nullable Component component) {
        return component == null
                || Component.empty().equals(component)
                || PLAIN_TEXT.serialize(component).isEmpty();
    }

    /**
     * Sends {@code message} to {@code target} unless the rendered component is visually empty.
     * Supports disabling individual entries in {@code messages_*.properties} via {@code key=}
     * without emitting blank lines in chat (#114).
     *
     * @return {@code true} if the message was sent, {@code false} if suppressed
     */
    public static boolean sendIfNotEmpty(@javax.annotation.Nullable CommandSource target,
                                         @javax.annotation.Nullable Component message) {
        if (target == null || isVisuallyEmpty(message)) {
            return false;
        }
        target.sendMessage(message);
        return true;
    }
}
