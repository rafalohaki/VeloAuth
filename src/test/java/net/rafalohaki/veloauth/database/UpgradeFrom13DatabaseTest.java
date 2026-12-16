package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Opens an H2 file written by VeloAuth 1.3.3 through the current schema migration. Every account
 * written by the old version must survive the upgrade unchanged.
 */
class UpgradeFrom13DatabaseTest {

    private static final String HASH = "$2a$10$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36PQm6yYI0mF0ZQ3Skr7H0i";
    private static final String ALICE_UUID = "069a79f4-44e9-4726-a5be-fca90e38aaf5";
    private static final String BOB_PREMIUM_UUID = "bf36a2bd-1b0c-4e3e-8b1f-2c6a2f8f0a11";

    @TempDir
    Path dataDirectory;

    @Test
    void databaseWrittenBy133OpensWithEveryAccountIntact() throws Exception {
        Path databaseFile = dataDirectory.resolve("accounts.mv.db");
        try (InputStream fixture = getClass().getResourceAsStream("/upgrade/veloauth-1.3.3.mv.db")) {
            Files.copy(Objects.requireNonNull(fixture, "upgrade/veloauth-1.3.3.mv.db"), databaseFile);
        }
        DatabaseManager manager = new DatabaseManager(
                DatabaseConfig.forLocalDatabase("H2", "accounts", dataDirectory), new Messages());
        try {
            assertTrue(manager.initialize().join(),
                    "a 1.3.3 database must initialize through the schema migration");

            RegisteredPlayer alice = manager.findPlayerByNickname("Alice").join().getValue();
            assertNotNull(alice, "the password account");
            assertEquals(HASH, alice.getHash());
            assertEquals(ALICE_UUID, alice.getUuid());
            assertEquals("192.0.2.1", alice.getLoginIp());
            assertEquals(1_700_000_000_000L, alice.getRegDate());

            RegisteredPlayer bob = manager.findPlayerByNickname("Bob").join().getValue();
            assertNotNull(bob, "the premium-linked account");
            assertEquals(HASH, bob.getHash());
            assertEquals(BOB_PREMIUM_UUID, bob.getPremiumUuid());
            assertTrue(manager.isPremium("Bob").join().getValue());

            assertNull(manager.findPlayerByNickname("Nobody").join().getValue());
        } finally {
            manager.shutdown();
        }
    }
}
