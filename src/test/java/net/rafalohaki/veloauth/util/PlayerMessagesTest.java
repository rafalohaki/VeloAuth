package net.rafalohaki.veloauth.util;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerText;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Contract for the player-facing message helpers: detection enabled follows the client locale,
 * detection disabled ignores it, unavailable locale falls back to the configured language, and
 * empty messages are suppressed without emitting blank chat lines (#114).
 */
class PlayerMessagesTest {

    private static final PlainTextComponentSerializer PLAIN = PlainTextComponentSerializer.plainText();
    private static final String POLISH_ACCOUNT_EXISTS =
            "Twoje konto już istnieje! Użyj /login <hasło>";

    @Test
    void playerMessage_detectionEnabled_usesClientLocale() {
        Messages messages = new Messages();
        messages.setLanguage("en");
        Settings settings = mock(Settings.class);
        when(settings.isDetectClientLanguage()).thenReturn(true);
        Player player = mock(Player.class);
        when(player.getEffectiveLocale()).thenReturn(Locale.forLanguageTag("pl-PL"));

        String rendered = PLAIN.serialize(playerMessage(
                player, settings, messages, "auth.account_exists", NamedTextColor.GREEN));

        assertEquals(POLISH_ACCOUNT_EXISTS, rendered);
    }

    @Test
    void playerMessage_detectionDisabled_usesConfiguredLanguage() {
        Messages messages = new Messages();
        messages.setLanguage("pl");
        Settings settings = mock(Settings.class);
        when(settings.isDetectClientLanguage()).thenReturn(false);
        Player player = mock(Player.class);
        when(player.getEffectiveLocale()).thenReturn(Locale.ENGLISH);

        String rendered = PLAIN.serialize(playerMessage(
                player, settings, messages, "auth.account_exists", NamedTextColor.GREEN));

        assertEquals(POLISH_ACCOUNT_EXISTS, rendered);
    }

    @Test
    void playerMessage_missingClientLocale_usesConfiguredLanguage() {
        Messages messages = new Messages();
        messages.setLanguage("pl");
        Settings settings = mock(Settings.class);
        when(settings.isDetectClientLanguage()).thenReturn(true);
        Player player = mock(Player.class);
        when(player.getEffectiveLocale()).thenReturn(null);

        String rendered = PLAIN.serialize(playerMessage(
                player, settings, messages, "auth.account_exists", NamedTextColor.GREEN));

        assertEquals(POLISH_ACCOUNT_EXISTS, rendered);
    }

    @Test
    void playerText_usesSameLocaleResolutionAsPlayerMessage() {
        Messages messages = new Messages();
        messages.setLanguage("en");
        Settings settings = mock(Settings.class);
        when(settings.isDetectClientLanguage()).thenReturn(true);
        Player player = mock(Player.class);
        when(player.getEffectiveLocale()).thenReturn(Locale.forLanguageTag("pl-PL"));

        assertEquals(POLISH_ACCOUNT_EXISTS, playerText(
                player, settings, messages, "auth.account_exists"));
    }

    @Test
    void isVisuallyEmpty_HandlesNullEmptyFormattingOnlyAndText() {
        assertTrue(PlayerMessages.isVisuallyEmpty(null));
        assertTrue(PlayerMessages.isVisuallyEmpty(Component.empty()));
        assertTrue(PlayerMessages.isVisuallyEmpty(Component.text("", NamedTextColor.RED)));
        assertFalse(PlayerMessages.isVisuallyEmpty(Component.text(" ")));
        assertFalse(PlayerMessages.isVisuallyEmpty(Component.text("Connecting...", NamedTextColor.YELLOW)));
    }

    @Test
    void sendIfNotEmpty_SuppressesEmptyAndFormattingOnlyMessages() {
        CommandSource target = mock(CommandSource.class);

        assertFalse(PlayerMessages.sendIfNotEmpty(null, Component.text("hello")));
        assertFalse(PlayerMessages.sendIfNotEmpty(target, null));
        assertFalse(PlayerMessages.sendIfNotEmpty(target, Component.empty()));
        assertFalse(PlayerMessages.sendIfNotEmpty(target, Component.text("", NamedTextColor.GREEN)));
        verify(target, never()).sendMessage(any(Component.class));

        Component visible = Component.text("hello", NamedTextColor.GREEN);
        assertTrue(PlayerMessages.sendIfNotEmpty(target, visible));
        verify(target).sendMessage(visible);
    }

    @Test
    void emptyExternalProperty_SuppressesMessageWithoutFallbackAndSurvivesReload(@TempDir Path tempDir)
            throws Exception {
        Path langDir = tempDir.resolve("lang");
        Files.createDirectories(langDir);
        Path enFile = langDir.resolve("messages_en.properties");
        Files.writeString(enFile, "connection.connecting=\n", StandardCharsets.UTF_8);

        Messages messages = new Messages(tempDir, "en");
        CommandSource target = mock(CommandSource.class);

        assertEquals("", messages.get("connection.connecting"));
        assertFalse(PlayerMessages.sendIfNotEmpty(
                target, messages.component("connection.connecting", NamedTextColor.YELLOW)));
        verify(target, never()).sendMessage(any(Component.class));

        // Formatting-only values should also be suppressed.
        Files.writeString(enFile, Files.readString(enFile, StandardCharsets.UTF_8)
                .replace("connection.connecting=", "connection.connecting=&a"), StandardCharsets.UTF_8);
        messages.reload();

        assertFalse(PlayerMessages.sendIfNotEmpty(
                target, messages.component("connection.connecting", NamedTextColor.YELLOW)));
        verify(target, never()).sendMessage(any(Component.class));
    }
}
