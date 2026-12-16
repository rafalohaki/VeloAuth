package net.rafalohaki.veloauth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A config written by VeloAuth 1.3.3 must load unchanged: every operator value survives and the
 * settings added since then start at their defaults.
 */
class UpgradeFrom13ConfigTest {

    @TempDir
    Path dataDirectory;

    @Test
    void configWrittenBy133LoadsAndKeepsOperatorValues() throws IOException {
        Path configFile = dataDirectory.resolve("config.yml");
        try (InputStream fixture = getClass().getResourceAsStream("/upgrade/config-1.3.3.yml")) {
            Files.copy(Objects.requireNonNull(fixture, "upgrade/config-1.3.3.yml"), configFile);
        }
        Settings settings = new Settings(dataDirectory);

        assertTrue(settings.load(), "a 1.3.3 config must load without migration steps");

        // Values the operator wrote with 1.3.3
        assertEquals("pl", settings.getLanguage());
        assertEquals("SQLITE", settings.getDatabaseStorageType());
        assertEquals(45, settings.getSessionTimeoutMinutes());
        assertEquals("auth", settings.getAuthServerName());
        assertEquals(240, settings.getAuthServerTimeoutSeconds());
        assertEquals(5, settings.getIpLimitRegistrations());
        assertEquals(10, settings.getMinPasswordLength());
        assertFalse(settings.getPremiumResolverSettings().isMojangEnabled());
        assertTrue(settings.getPremiumResolverSettings().isAshconEnabled());
        assertEquals(45, settings.getPremiumResolverSettings().getHitTtlMinutes());
        assertEquals("ExampleNet", settings.getTwoFactorSettings().getIssuer());
        assertTrue(settings.getTwoFactorSettings().isQrLinkEnabled(),
                "the 1.3.3 file states a value that differs from the current default");

        // Settings added after 1.3.3 start at their defaults
        assertEquals(Settings.AuthServerMode.EXTERNAL, settings.getAuthServerMode());
        assertTrue(settings.isGlobalFallbackEnabled());
        assertFalse(settings.isStrictForcedHostsEnabled());
        assertTrue(settings.isDetectClientLanguage());
        assertEquals(1500, settings.getAutoTransferDelayMillis());
        assertFalse(settings.getPremiumSettings().isBypassAuthServer());
        assertEquals(30, settings.getPremiumResolverSettings().getMaxLookupsPerIpPerMinute());
        assertEquals(32, settings.getPremiumResolverSettings().getMaxConcurrentLookups());
        assertFalse(settings.getEmbeddedAuthServerSettings().reviewedRuntimeUpdatesEnabled());
        assertTrue(settings.getUpdateSettings().isCheckEnabled(),
                "the 1.3.3 file has no updates section, so the release checker defaults on");
        assertEquals(24, settings.getUpdateSettings().getCheckIntervalHours(),
                "the 1.3.3 file has no updates section, so the interval defaults to 24 hours");
    }
}
