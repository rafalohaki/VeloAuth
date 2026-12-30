package net.rafalohaki.veloauth.config;

import net.rafalohaki.veloauth.i18n.Messages;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies a seamless upgrade from VeloAuth 1.4.0 to 1.6.x:
 * operator config values survive unchanged, legacy {@code picolimbo:} configs map into
 * {@code embedded-auth-server}, and customized language files keep operator edits while
 * gaining new message keys.
 */
class UpgradeFrom14ConfigTest {

    @TempDir
    Path dataDirectory;

    @Test
    void configWrittenBy140LoadsAndKeepsOperatorValues() throws IOException {
        Path configFile = dataDirectory.resolve("config.yml");
        try (InputStream fixture = getClass().getResourceAsStream("/upgrade/config-1.4.0.yml")) {
            Files.copy(Objects.requireNonNull(fixture, "upgrade/config-1.4.0.yml"), configFile);
        }

        Settings settings = new Settings(dataDirectory);
        assertTrue(settings.load(), "a 1.4.0 config must load cleanly without manual migration");

        // Operator-customized 1.4.0 values preserved
        assertEquals("de", settings.getLanguage());
        assertEquals("H2", settings.getDatabaseStorageType());
        assertEquals(90, settings.getSessionTimeoutMinutes());
        assertEquals("auth-lobby", settings.getAuthServerName());
        assertEquals(180, settings.getAuthServerTimeoutSeconds());
        assertEquals(4500, settings.getPingTimeoutMillis());
        assertEquals(6, settings.getIpLimitRegistrations());
        assertEquals(10, settings.getMinPasswordLength());
        assertEquals("Server14Net", settings.getTwoFactorSettings().getIssuer());
        assertTrue(settings.getTwoFactorSettings().isQrLinkEnabled());

        // Settings added after 1.4.0 receive safe defaults
        assertEquals(Settings.AuthServerMode.EXTERNAL, settings.getAuthServerMode());
        assertTrue(settings.isGlobalFallbackEnabled());
        assertFalse(settings.isStrictForcedHostsEnabled());
        assertTrue(settings.isDetectClientLanguage());
        assertEquals(1500, settings.getAutoTransferDelayMillis());
        assertFalse(settings.getPremiumSettings().isBypassAuthServer());
        assertFalse(settings.getEmbeddedAuthServerSettings().reviewedRuntimeUpdatesEnabled());
        assertTrue(settings.getUpdateSettings().isCheckEnabled());
        assertEquals(24, settings.getUpdateSettings().getCheckIntervalHours());
    }

    @Test
    void legacyPicoLimboSectionMapsIntoAuthServerSettings() throws IOException {
        Path configFile = dataDirectory.resolve("config.yml");
        String legacyConfig = """
                language: pl
                database:
                  storage-type: H2
                  database: veloauth
                picolimbo:
                  server-name: legacy-limbo
                  timeout-seconds: 210
                """;
        Files.writeString(configFile, legacyConfig, StandardCharsets.UTF_8);

        Settings settings = new Settings(dataDirectory);
        assertTrue(settings.load(), "legacy picolimbo: config must load cleanly");
        assertEquals(Settings.AuthServerMode.EXTERNAL, settings.getAuthServerMode());
        assertEquals("legacy-limbo", settings.getAuthServerName());
        assertEquals(210, settings.getAuthServerTimeoutSeconds());
    }

    @Test
    void languageFileUpgradeFrom14PreservesCustomEditsAndAddsMissingKeys() throws IOException {
        Path langDir = Files.createDirectories(dataDirectory.resolve("lang"));
        Path polishLang = langDir.resolve("messages_pl.properties");
        Files.writeString(polishLang,
                "# Custom operator messages from VeloAuth 1.4\n"
                        + "auth.login.success=CUSTOM_14_WELCOME\n",
                StandardCharsets.UTF_8);

        Messages messages = new Messages(dataDirectory, "pl");
        assertEquals("CUSTOM_14_WELCOME", messages.get("auth.login.success"),
                "Existing operator translation must be preserved on upgrade");

        String upgradedContent = Files.readString(polishLang, StandardCharsets.UTF_8);
        assertTrue(upgradedContent.contains("auth.login.success=CUSTOM_14_WELCOME"),
                "Upgraded file on disk must retain custom translation");
        assertTrue(upgradedContent.contains("security.name_snipe.denied="),
                "Missing 1.6.x message keys must be appended automatically");
    }
}
