package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Field;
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

            // Statistics must NOT miscount cracked accounts with PREMIUMUUID='' as premium
            assertEquals(4, manager.getTotalRegisteredAccounts().join(), storageType + " total");
            assertEquals(3, manager.getTotalPremiumAccounts().join(), storageType + " premium");
            assertEquals(1, manager.getTotalNonPremiumAccounts().join(), storageType + " non-premium");

            // Cracked account: blank PREMIUMUUID and TOTPTOKEN normalized to null, not premium
            RegisteredPlayer cracked = manager.findPlayerByNickname("CrackedUser").join().getValue();
            assertNotNull(cracked);
            assertEquals(BCRYPT_HASH, cracked.getHash());
            assertNull(cracked.getPremiumUuid());
            assertNull(cracked.getTotpToken());
            assertFalse(cracked.isPreserveUuid());
            assertFalse(manager.isPlayerPremiumRuntime(cracked));

            // LimboAuth /premium account with PREMIUMUUID='' and offline v3 UUID -> PRESERVE_UUID=true
            RegisteredPlayer legacyPrem = manager.findPlayerByNickname("LegacyPrem").join().getValue();
            assertNotNull(legacyPrem);
            assertNull(legacyPrem.getHash());
            assertNull(legacyPrem.getPremiumUuid());
            assertNull(legacyPrem.getTotpToken());
            assertTrue(legacyPrem.isPreserveUuid(),
                    storageType + ": LimboAuth /premium row with PREMIUMUUID='' must receive PRESERVE_UUID=true");
            assertTrue(manager.isPlayerPremiumRuntime(legacyPrem));

            // LimboAuth /premium account with PREMIUMUUID=UUID (v3) -> PRESERVE_UUID=true
            RegisteredPlayer legacySame = manager.findPlayerByNickname("LegacySame").join().getValue();
            assertNotNull(legacySame);
            assertEquals("JBSWY3DPEHPK3PXP", legacySame.getTotpToken());
            assertTrue(legacySame.isPreserveUuid());

            // Premium account with Mojang v4 UUID -> PRESERVE_UUID must stay false
            RegisteredPlayer modernPrem = manager.findPlayerByNickname("ModernPrem").join().getValue();
            assertNotNull(modernPrem);
            assertEquals(modernPremV4Uuid, modernPrem.getPremiumUuid());
            assertFalse(modernPrem.isPreserveUuid());

            // Writing NULL HASH for both updating an existing row and inserting a new premium row
            // must succeed now that AUTH.HASH NOT NULL has been relaxed.
            legacyPrem.setLoginIp("192.0.2.55");
            assertTrue(manager.savePlayer(legacyPrem).join().isSuccess(),
                    storageType + ": updating migrated premium player with HASH=null must succeed");

            UUID freshUuid = UUID.randomUUID();
            RegisteredPlayer freshPrem = new RegisteredPlayer("FreshPrem", null, "192.0.2.77", freshUuid.toString());
            freshPrem.setPremiumUuid(freshUuid.toString());
            assertTrue(manager.savePlayer(freshPrem).join().isSuccess(),
                    storageType + ": inserting new premium player with HASH=null must succeed");
        } finally {
            manager.shutdown();
        }

        // Idempotency: restarting a second time preserves all 5 rows cleanly
        DatabaseManager restarted = new DatabaseManager(config, new Messages());
        try {
            assertTrue(restarted.initialize().join(), storageType + ": second init must succeed");
            assertEquals(5, restarted.getTotalRegisteredAccounts().join());
            assertEquals(4, restarted.getTotalPremiumAccounts().join());
            assertEquals(1, restarted.getTotalNonPremiumAccounts().join());
        } finally {
            restarted.shutdown();
        }
    }

    @Test
    void registeredPlayerAndRuntimeDetection_handleBlankStringsDefensively() throws Exception {
        RegisteredPlayer player = new RegisteredPlayer();
        player.setTotpToken("   ");
        assertNull(player.getTotpToken(), "Blank TOTP tokens must normalize to null");

        // Simulate ORMLite direct field reflection populating empty strings from a raw LimboAuth row
        setPrivateField(player, "hash", BCRYPT_HASH);
        setPrivateField(player, "premiumUuid", "   ");

        DatabaseConfig config = DatabaseConfig.forLocalDatabase("H2", "runtime_blank_test", tempDir);
        DatabaseManager manager = new DatabaseManager(config, new Messages());
        try {
            assertFalse(manager.isPlayerPremiumRuntime(player),
                    "Blank premiumUuid with a password hash must not be misclassified as premium");
            setPrivateField(player, "hash", "   ");
            assertTrue(manager.isPlayerPremiumRuntime(player),
                    "Blank hash must be treated equivalently to null hash");
        } finally {
            manager.shutdown();
        }
    }

    private static void seedLimboAuthDatabase(
            DatabaseConfig config, String legacyPremUuid, String legacyPremSameUuid, String modernPremV4Uuid)
            throws SQLException {
        try (Connection conn = DriverManager.getConnection(config.getJdbcUrl());
             Statement stmt = conn.createStatement()) {
            stmt.execute("""
                    CREATE TABLE `AUTH` (
                        `NICKNAME` VARCHAR(255) NOT NULL,
                        `LOWERCASENICKNAME` VARCHAR(255) NOT NULL PRIMARY KEY,
                        `HASH` VARCHAR(255) NOT NULL,
                        `IP` VARCHAR(255),
                        `TOTPTOKEN` VARCHAR(255),
                        `REGDATE` BIGINT,
                        `UUID` VARCHAR(255),
                        `PREMIUMUUID` VARCHAR(255),
                        `LOGINIP` VARCHAR(255),
                        `LOGINDATE` BIGINT,
                        `ISSUEDTIME` BIGINT
                    )
                    """);
            stmt.execute("INSERT INTO `AUTH` VALUES ('CrackedUser', 'crackeduser', '" + BCRYPT_HASH
                    + "', '192.0.2.1', '', 1700000000000, '" + CRACKED_UUID
                    + "', '', '192.0.2.1', 1700000001000, 1700000000000)");
            stmt.execute("INSERT INTO `AUTH` VALUES ('LegacyPrem', 'legacyprem', '', '192.0.2.2', '', "
                    + "1700000000000, '" + legacyPremUuid + "', '', '192.0.2.2', 1700000001000, 1700000000000)");
            stmt.execute("INSERT INTO `AUTH` VALUES ('LegacySame', 'legacysame', '', '192.0.2.3', "
                    + "'JBSWY3DPEHPK3PXP', 1700000000000, '" + legacyPremSameUuid + "', '" + legacyPremSameUuid
                    + "', '192.0.2.3', 1700000001000, 1700000000000)");
            stmt.execute("INSERT INTO `AUTH` VALUES ('ModernPrem', 'modernprem', '', '192.0.2.4', '', "
                    + "1700000000000, '" + modernPremV4Uuid + "', '" + modernPremV4Uuid
                    + "', '192.0.2.4', 1700000001000, 1700000000000)");
        }
    }

    private static void setPrivateField(Object target, String fieldName, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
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
