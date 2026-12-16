package net.rafalohaki.veloauth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class YamlStructureGuardTest {

    @TempDir
    Path tempDir;

    @ParameterizedTest(name = "{0}")
    @CsvSource({
        "quoted key with empty value, '\"database\":'",
        "explicit null with trailing comment, 'database: null # note'",
        "tilde null, 'database: ~'",
        "quoted key with empty value again, '\"mode\":'"
    })
    void nullLikeValueIsRejected(String description, String content) throws IOException {
        Path config = configFile(content);

        assertThrows(IllegalArgumentException.class,
                () -> YamlStructureGuard.validate(config), description);
    }

    @Test
    void quotedKeyWithValueIsAccepted() throws IOException {
        Path config = configFile("\"database\": memory");

        assertDoesNotThrow(() -> YamlStructureGuard.validate(config));
    }

    @Test
    void bareUpdatesCheckEnabledIsRejected() throws IOException {
        Path config = configFile("""
                updates:
                  check-enabled:
                """);

        assertThrows(IllegalArgumentException.class,
                () -> YamlStructureGuard.validate(config));
    }

    @Test
    void explicitNullUpdatesCheckEnabledIsRejectedWithFullPath() throws IOException {
        Path config = configFile("""
                updates:
                  check-enabled: null
                """);

        IllegalArgumentException failure = assertThrows(IllegalArgumentException.class,
                () -> YamlStructureGuard.validate(config));

        assertEquals("Config key 'updates.check-enabled' must not be an explicit YAML null",
                failure.getMessage());
    }

    @Test
    void quotedUpdatesSectionStillGuardsCheckEnabled() throws IOException {
        Path config = configFile("\"updates\":\n  check-enabled: ~\n");

        assertThrows(IllegalArgumentException.class,
                () -> YamlStructureGuard.validate(config));
    }

    @Test
    void premiumCheckEnabledNullIsNotGuarded() throws IOException {
        Path config = configFile("""
                premium:
                  check-enabled:
                """);

        assertDoesNotThrow(() -> YamlStructureGuard.validate(config));
    }

    @Test
    void nullPrefixedScalarIsAccepted() throws IOException {
        Path config = configFile("database: nullx");

        assertDoesNotThrow(() -> YamlStructureGuard.validate(config));
    }

    private Path configFile(String content) throws IOException {
        Path config = tempDir.resolve("config.yml");
        Files.writeString(config, content);
        return config;
    }
}
