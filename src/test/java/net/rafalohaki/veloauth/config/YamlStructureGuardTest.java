package net.rafalohaki.veloauth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class YamlStructureGuardTest {

    @TempDir
    Path tempDir;

    @Test
    void quotedKeyWithEmptyValueIsRejected() throws IOException {
        Path config = configFile("\"database\":");

        assertThrows(IllegalArgumentException.class, () -> YamlStructureGuard.validate(config));
    }

    @Test
    void quotedKeyWithValueIsAccepted() throws IOException {
        Path config = configFile("\"database\": memory");

        assertDoesNotThrow(() -> YamlStructureGuard.validate(config));
    }

    private Path configFile(String content) throws IOException {
        Path config = tempDir.resolve("config.yml");
        Files.writeString(config, content);
        return config;
    }
}
