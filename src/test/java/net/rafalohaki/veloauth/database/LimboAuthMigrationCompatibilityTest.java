package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.database.LimboAuthTestTable.Account;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.testsupport.PrivateMembers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies full LimboAuth schema compatibility across H2 and SQLite when rows carry
 * LimboAuth defaults ({@code HASH NOT NULL}, {@code PREMIUMUUID=''}, {@code TOTPTOKEN=''}).
 */
class LimboAuthMigrationCompatibilityTest {

    private static final String BCRYPT_HASH = "$2a$10$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36PQm6yYI0mF0ZQ3Skr7H0i";
    private static final String CRACKED_UUID = "069a79f4-44e9-4726-a5be-fca90e38aaf5";

    @TempDir
    Path tempDir;

    @ParameterizedTest
    @ValueSource(strings = {"H2", "SQLITE"})
    void initialize_migratesLimboAuthSchemaWithNotNullHashAndBlankPremiumUuid(String storageType) throws Exception {
        String dbName = "limbo_compat_" + storageType.toLowerCase();
        DatabaseConfig config = DatabaseConfig.forLocalDatabase(storageType, dbName, tempDir);

        String legacyPremUuid = UUID.nameUUIDFromBytes(
                "OfflinePlayer:LegacyPrem".getBytes(StandardCharsets.UTF_8)).toString();
        String legacyPremSameUuid = UUID.nameUUIDFromBytes(
                "OfflinePlayer:LegacySame".getBytes(StandardCharsets.UTF_8)).toString();
        String modernPremV4Uuid = UUID.randomUUID().toString();

        seedLimboAuthDatabase(config, legacyPremUuid, legacyPremSameUuid, modernPremV4Uuid);

        DatabaseManager manager = new DatabaseManager(config, new Messages());
        try {
            assertTrue(manager.initialize().join(),
                    storageType + ": LimboAuth database must initialize and relax AUTH.HASH NOT NULL");

            assertAccountCounts(manager, 4, 3);
            assertCrackedAccountStaysCracked(manager);
            assertOfflineUuidsArePreserved(manager);
            RegisteredPlayer modernPrem = findPlayer(manager, "ModernPrem");
            assertEquals(modernPremV4Uuid, modernPrem.getPremiumUuid());
            assertFalse(modernPrem.isPreserveUuid(), "A Mojang v4 UUID must never be preserved");
            assertAccountsWithoutPasswordCanBeSaved(manager);
        } finally {
            manager.shutdown();
        }

        // Idempotency: restarting a second time preserves all 5 rows cleanly
        DatabaseManager restarted = new DatabaseManager(config, new Messages());
        try {
            assertTrue(restarted.initialize().join(), storageType + ": second init must succeed");
            assertAccountCounts(restarted, 5, 4);
        } finally {
            restarted.shutdown();
        }
    }

    /** Cracked accounts with PREMIUMUUID='' must not be counted as premium. */
    private static void assertAccountCounts(DatabaseManager manager, int total, int premium) {
        assertEquals(total, manager.getTotalRegisteredAccounts().join(), "total");
        assertEquals(premium, manager.getTotalPremiumAccounts().join(), "premium");
        assertEquals(total - premium, manager.getTotalNonPremiumAccounts().join(), "non-premium");
    }

    private static void assertCrackedAccountStaysCracked(DatabaseManager manager) {
        RegisteredPlayer cracked = findPlayer(manager, "CrackedUser");
        assertEquals(BCRYPT_HASH, cracked.getHash());
        assertNull(cracked.getPremiumUuid());
        assertNull(cracked.getTotpToken());
        assertFalse(cracked.isPreserveUuid());
        assertFalse(manager.isPlayerPremiumRuntime(cracked));
    }

    /** LimboAuth /premium rows with an offline (v3) UUID, without and with the same PREMIUMUUID. */
    private static void assertOfflineUuidsArePreserved(DatabaseManager manager) {
        RegisteredPlayer legacyPrem = findPlayer(manager, "LegacyPrem");
        assertNull(legacyPrem.getHash());
        assertNull(legacyPrem.getPremiumUuid());
        assertNull(legacyPrem.getTotpToken());
        assertTrue(legacyPrem.isPreserveUuid(), "A /premium row with PREMIUMUUID='' must receive PRESERVE_UUID=true");
        assertTrue(manager.isPlayerPremiumRuntime(legacyPrem));

        RegisteredPlayer legacySame = findPlayer(manager, "LegacySame");
        assertEquals("JBSWY3DPEHPK3PXP", legacySame.getTotpToken());
        assertTrue(legacySame.isPreserveUuid());
    }

    /** Both the update and the insert need AUTH.HASH without NOT NULL. */
    private static void assertAccountsWithoutPasswordCanBeSaved(DatabaseManager manager) {
        RegisteredPlayer migrated = findPlayer(manager, "LegacyPrem");
        migrated.setLoginIp("192.0.2.55");
        assertTrue(manager.savePlayer(migrated).join().isSuccess(), "Updating a player with HASH=null must succeed");

        String freshUuid = UUID.randomUUID().toString();
        RegisteredPlayer fresh = new RegisteredPlayer("FreshPrem", null, "192.0.2.77", freshUuid);
        fresh.setPremiumUuid(freshUuid);
        assertTrue(manager.savePlayer(fresh).join().isSuccess(), "Inserting a player with HASH=null must succeed");
    }

    private static RegisteredPlayer findPlayer(DatabaseManager manager, String nickname) {
        RegisteredPlayer player = manager.findPlayerByNickname(nickname).join().getValue();
        assertNotNull(player, nickname);
        return player;
    }

    @Test
    void registeredPlayerAndRuntimeDetection_handleBlankStringsDefensively() throws Exception {
        RegisteredPlayer player = new RegisteredPlayer();
        player.setTotpToken("   ");
        assertNull(player.getTotpToken(), "Blank TOTP tokens must normalize to null");

        // Simulate ORMLite direct field reflection populating empty strings from a raw LimboAuth row
        PrivateMembers.write(RegisteredPlayer.class, player, "hash", BCRYPT_HASH);
        PrivateMembers.write(RegisteredPlayer.class, player, "premiumUuid", "   ");

        DatabaseConfig config = DatabaseConfig.forLocalDatabase("H2", "runtime_blank_test", tempDir);
        DatabaseManager manager = new DatabaseManager(config, new Messages());
        try {
            assertFalse(manager.isPlayerPremiumRuntime(player),
                    "Blank premiumUuid with a password hash must not be misclassified as premium");
            PrivateMembers.write(RegisteredPlayer.class, player, "hash", "   ");
            assertTrue(manager.isPlayerPremiumRuntime(player),
                    "Blank hash must be treated equivalently to null hash");
        } finally {
            manager.shutdown();
        }
    }

    private static void seedLimboAuthDatabase(
            DatabaseConfig config, String legacyPremUuid, String legacyPremSameUuid, String modernPremV4Uuid)
            throws SQLException {
        try (Connection conn = DriverManager.getConnection(config.getJdbcUrl())) {
            LimboAuthTestTable.create(conn);
            LimboAuthTestTable.insert(conn, new Account(
                    "CrackedUser", BCRYPT_HASH, "192.0.2.1", "", CRACKED_UUID, ""));
            LimboAuthTestTable.insert(conn, new Account(
                    "LegacyPrem", "", "192.0.2.2", "", legacyPremUuid, ""));
            LimboAuthTestTable.insert(conn, new Account(
                    "LegacySame", "", "192.0.2.3", "JBSWY3DPEHPK3PXP", legacyPremSameUuid, legacyPremSameUuid));
            LimboAuthTestTable.insert(conn, new Account(
                    "ModernPrem", "", "192.0.2.4", "", modernPremV4Uuid, modernPremV4Uuid));
        }
    }

    @Test
    void authHashConstraintMigration_postgresqlLowercaseTableAndColumn_relaxesHashNullability()
            throws Exception {
        String url = "jdbc:h2:mem:pg_lower_hash_" + UUID.randomUUID().toString().replace("-", "")
                + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1";
        try (Connection conn = org.h2.Driver.load().connect(url, new java.util.Properties());
             Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE \"auth\" (\"lowercasenickname\" VARCHAR(255) PRIMARY KEY, "
                    + "\"hash\" VARCHAR(255) NOT NULL)");

            boolean altered = AuthHashConstraintMigration.relaxHashNotNullIfNeeded(
                    conn, DatabaseType.POSTGRESQL,
                    org.slf4j.LoggerFactory.getLogger(LimboAuthMigrationCompatibilityTest.class),
                    org.slf4j.MarkerFactory.getMarker("DATABASE"));

            assertTrue(altered, "Lowercase PostgreSQL auth.hash NOT NULL constraint should be relaxed");
            stmt.execute("INSERT INTO \"auth\" (\"lowercasenickname\", \"hash\") VALUES ('premuser', NULL)");
        }
    }

    @Test
    void authHashConstraintMigration_sqliteRebuildKeepsCustomIndexesAndTriggers() throws Exception {
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + tempDir.resolve("custom.db"));
             Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE AUTH (LOWERCASENICKNAME VARCHAR(255) PRIMARY KEY, "
                    + "HASH VARCHAR(255) NOT NULL, IP VARCHAR(255))");
            stmt.execute("CREATE INDEX owner_ip_idx ON AUTH (IP)");
            stmt.execute("CREATE TRIGGER owner_trigger AFTER INSERT ON AUTH BEGIN "
                    + "UPDATE AUTH SET IP = 'set' WHERE LOWERCASENICKNAME = NEW.LOWERCASENICKNAME; END");

            assertTrue(AuthHashConstraintMigration.relaxHashNotNullIfNeeded(
                    conn, DatabaseType.SQLITE,
                    org.slf4j.LoggerFactory.getLogger(LimboAuthMigrationCompatibilityTest.class),
                    org.slf4j.MarkerFactory.getMarker("DATABASE")));

            stmt.execute("INSERT INTO AUTH VALUES ('premium', NULL, NULL)");
            try (var rs = stmt.executeQuery("SELECT IP, (SELECT COUNT(*) FROM sqlite_master "
                    + "WHERE name = 'owner_ip_idx') FROM AUTH")) {
                assertTrue(rs.next());
                assertEquals("set", rs.getString(1));
                assertEquals(1, rs.getInt(2));
            }
        }
    }
}
