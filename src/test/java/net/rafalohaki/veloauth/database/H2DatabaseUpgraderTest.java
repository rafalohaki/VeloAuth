package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.OptionalInt;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class H2DatabaseUpgraderTest {

    private static final String BCRYPT_HASH = "$2a$10$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36PQm6yYI0mF0ZQ3Skr7H0i";
    private static final String CRACKED_UUID = "069a79f4-44e9-4726-a5be-fca90e38aaf5";

    @TempDir
    Path tempDir;

    @Test
    void readMvStoreFormat_parsesSingleAndDualBlockHeadersWithVersionPrecedence() throws Exception {
        Path format1 = writeSyntheticMvStoreHeader(
                tempDir.resolve("f1.mv.db"),
                "H:2,block:1,blockSize:1000,chunk:1,clean:1,format:1,version:1",
                null);
        assertEquals(OptionalInt.of(1), H2DatabaseUpgrader.readMvStoreFormat(format1));

        Path format2 = writeSyntheticMvStoreHeader(
                tempDir.resolve("f2.mv.db"),
                "H:2,block:1,blockSize:1000,chunk:1,clean:1,format:2,version:2",
                "H:2,block:2,blockSize:1000,chunk:2,clean:1,format:2,version:5");
        assertEquals(OptionalInt.of(2), H2DatabaseUpgrader.readMvStoreFormat(format2));

        // Block 1 has higher version (format 3) than block 0 (format 2) -> block 1 wins
        Path newerBlock1 = writeSyntheticMvStoreHeader(
                tempDir.resolve("newer1.mv.db"),
                "H:2,block:1,format:2,version:3",
                "H:2,block:2,format:3,version:4");
        assertEquals(OptionalInt.of(3), H2DatabaseUpgrader.readMvStoreFormat(newerBlock1));

        // Block 0 has higher version (format 2) than block 1 (format 1) -> block 0 wins
        Path newerBlock0 = writeSyntheticMvStoreHeader(
                tempDir.resolve("newer0.mv.db"),
                "H:2,block:1,format:2,version:9",
                "H:2,block:2,format:1,version:4");
        assertEquals(OptionalInt.of(2), H2DatabaseUpgrader.readMvStoreFormat(newerBlock0));

        Path nonMvStore = tempDir.resolve("random.mv.db");
        Files.writeString(nonMvStore, "not an H2 MVStore file", StandardCharsets.UTF_8);
        assertEquals(OptionalInt.empty(), H2DatabaseUpgrader.readMvStoreFormat(nonMvStore));
    }

    @Test
    void upgradeIfNeeded_refusesWhenLockFileExists() throws Exception {
        Path dbFile = writeSyntheticMvStoreHeader(
                tempDir.resolve("locked.mv.db"),
                "H:2,block:1,format:2,version:2",
                null);
        Files.writeString(tempDir.resolve("locked.lock.db"), "locked", StandardCharsets.UTF_8);

        SQLException ex = assertThrows(SQLException.class, () ->
                H2DatabaseUpgrader.upgradeIfNeeded(dbFile, _ -> {
                    throw new AssertionError("Driver loader must not run when lock file exists");
                }));

        assertTrue(ex.getMessage().contains("lock file"), ex.getMessage());
    }

    @Test
    void upgradeIfNeeded_format2InvokesLegacyDriverLoaderAndLeavesOriginalUntouchedOnFailure() throws Exception {
        Path dbFile = writeSyntheticMvStoreHeader(
                tempDir.resolve("limbo-v2.mv.db"),
                "H:2,block:1,format:2,version:2",
                null);
        byte[] originalBytes = Files.readAllBytes(dbFile);
        AtomicReference<H2LegacyDriverProvider.LegacyH2Format> requestedFormat = new AtomicReference<>();

        SQLException ex = assertThrows(SQLException.class, () ->
                H2DatabaseUpgrader.upgradeIfNeeded(dbFile, format -> {
                    requestedFormat.set(format);
                    throw new IOException("offline test failure");
                }));

        assertEquals(H2LegacyDriverProvider.LegacyH2Format.FORMAT_2, requestedFormat.get());
        assertTrue(ex.getMessage().contains("offline test failure"), ex.getMessage());
        assertArrayEquals(originalBytes, Files.readAllBytes(dbFile),
                "Original .mv.db must remain byte-for-byte untouched if upgrade fails");
        assertFalse(Files.exists(tempDir.resolve("limbo-v2.mv.db.legacy-format2.bak")));
    }

    @Test
    void upgradeIfNeeded_upgradesUppercasePublicAuthFormat3DatabasePreservingEveryAccount() throws Exception {
        Path dbBase = tempDir.resolve("limbo_upper");
        String legacyPremUuid = UUID.nameUUIDFromBytes(
                "OfflinePlayer:LegacyPrem".getBytes(StandardCharsets.UTF_8)).toString();
        String legacyPrem2Uuid = UUID.nameUUIDFromBytes(
                "OfflinePlayer:LegacyPrem2".getBytes(StandardCharsets.UTF_8)).toString();

        // Create a real H2 2.6.x database WITHOUT DATABASE_TO_LOWER=TRUE (uppercase PUBLIC.AUTH),
        // matching a LimboAuth database manually converted to format 3 without VeloAuth URL flags.
        createUppercaseLimboAuthH2(dbBase, legacyPremUuid, legacyPrem2Uuid);

        DatabaseConfig config = DatabaseConfig.forLocalDatabase("H2", "limbo_upper", tempDir);
        DatabaseManager manager = new DatabaseManager(config, new Messages());
        try {
            assertTrue(manager.initialize().join(),
                    "Uppercase PUBLIC.AUTH format 3 database must auto-convert and initialize");

            Path backup = tempDir.resolve("limbo_upper.mv.db.legacy-uppercase.bak");
            assertTrue(Files.isRegularFile(backup), "Original uppercase .mv.db must be preserved as .bak");

            assertEquals(3, manager.getTotalRegisteredAccounts().join());
            assertEquals(2, manager.getTotalPremiumAccounts().join());
            assertEquals(1, manager.getTotalNonPremiumAccounts().join());

            RegisteredPlayer cracked = manager.findPlayerByNickname("CrackedOne").join().getValue();
            assertNotNull(cracked);
            assertEquals(BCRYPT_HASH, cracked.getHash());
            assertNull(cracked.getPremiumUuid());
            assertNull(cracked.getTotpToken());
            assertFalse(cracked.isPreserveUuid());

            RegisteredPlayer legacyPrem = manager.findPlayerByNickname("LegacyPrem").join().getValue();
            assertNotNull(legacyPrem);
            assertNull(legacyPrem.getHash());
            assertNull(legacyPrem.getPremiumUuid());
            assertTrue(legacyPrem.isPreserveUuid(),
                    "LimboAuth /premium row with empty PREMIUMUUID must be backfilled with PRESERVE_UUID=true");

            RegisteredPlayer legacyPrem2 = manager.findPlayerByNickname("LegacyPrem2").join().getValue();
            assertNotNull(legacyPrem2);
            assertNull(legacyPrem2.getHash());
            assertEquals(legacyPrem2Uuid, legacyPrem2.getPremiumUuid());
            assertEquals("JBSWY3DPEHPK3PXP", legacyPrem2.getTotpToken());
            assertTrue(legacyPrem2.isPreserveUuid());

            // Writing a new premium row with HASH=null must succeed (HASH NOT NULL relaxed)
            UUID freshUuid = UUID.randomUUID();
            RegisteredPlayer freshPrem = new RegisteredPlayer("FreshPrem", null, "192.0.2.9", freshUuid.toString());
            freshPrem.setPremiumUuid(freshUuid.toString());
            assertTrue(manager.savePlayer(freshPrem).join().isSuccess());
        } finally {
            manager.shutdown();
        }

        // Second open must take the fast path without re-converting or creating another backup
        H2DatabaseUpgrader.UpgradeOutcome secondOutcome =
                H2DatabaseUpgrader.upgradeIfNeeded(tempDir, "limbo_upper");
        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.NO_UPGRADE_NEEDED, secondOutcome);
        assertFalse(Files.exists(tempDir.resolve("limbo_upper.mv.db.legacy-uppercase.bak.1")));
    }

    @Test
    void upgradeIfNeeded_refusesLegacyDatabaseWithUnrelatedTablesAndNoAuthTable() throws Exception {
        Path realUnrelatedBase = tempDir.resolve("unrelated_real");
        String realUrl = "jdbc:h2:file:" + realUnrelatedBase.toAbsolutePath().normalize();
        try (Connection conn = org.h2.Driver.load().connect(realUrl, new Properties());
             Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE OTHER_PLUGIN_DATA (ID INT PRIMARY KEY)");
            stmt.execute("INSERT INTO OTHER_PLUGIN_DATA VALUES (42)");
        }

        // Format 3 without PUBLIC.AUTH must not trigger upgrade
        Path realFile = tempDir.resolve("unrelated_real.mv.db");
        H2DatabaseUpgrader.UpgradeOutcome format3Outcome =
                H2DatabaseUpgrader.upgradeIfNeeded(realFile, _ -> {
                    throw new AssertionError("Format 3 without PUBLIC.AUTH must not invoke legacy loader");
                });
        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.NO_UPGRADE_NEEDED, format3Outcome);

        // Format 2 file whose source DB has only OTHER_PLUGIN_DATA and no AUTH table must be refused
        Path fakeLegacy = writeSyntheticMvStoreHeader(
                tempDir.resolve("unrelated_legacy.mv.db"),
                "H:2,block:1,format:2,version:2",
                null);
        java.sql.Driver redirectDriver = new RedirectingH2Driver(realUrl + ";IFEXISTS=TRUE");

        SQLException ex = assertThrows(SQLException.class, () ->
                H2DatabaseUpgrader.upgradeIfNeeded(fakeLegacy, _ ->
                        new H2LegacyDriverProvider.IsolatedDriver(
                                new URLClassLoader(new URL[0], ClassLoader.getPlatformClassLoader()),
                                redirectDriver)));

        assertTrue(ex.getMessage().contains("OTHER_PLUGIN_DATA"),
                "Expected refusal naming unrelated tables: " + ex.getMessage());
    }

    private static final class RedirectingH2Driver implements java.sql.Driver {
        private final String targetUrl;

        private RedirectingH2Driver(String targetUrl) {
            this.targetUrl = targetUrl;
        }

        @Override
        public Connection connect(String url, Properties info) throws SQLException {
            return org.h2.Driver.load().connect(targetUrl, info);
        }

        @Override
        public boolean acceptsURL(String url) {
            return true;
        }

        @Override
        public java.sql.DriverPropertyInfo[] getPropertyInfo(String url, Properties info) {
            return new java.sql.DriverPropertyInfo[0];
        }

        @Override
        public int getMajorVersion() {
            return 2;
        }

        @Override
        public int getMinorVersion() {
            return 1;
        }

        @Override
        public boolean jdbcCompliant() {
            return true;
        }

        @Override
        public java.util.logging.Logger getParentLogger() {
            return java.util.logging.Logger.getGlobal();
        }
    }

    private static void createUppercaseLimboAuthH2(Path dbBase, String legacyPremUuid, String legacyPrem2Uuid)
            throws SQLException {
        String url = "jdbc:h2:file:" + dbBase.toAbsolutePath().normalize();
        try (Connection conn = org.h2.Driver.load().connect(url, new Properties());
             Statement stmt = conn.createStatement()) {
            stmt.execute("""
                    CREATE TABLE AUTH (
                        NICKNAME VARCHAR(255) NOT NULL,
                        LOWERCASENICKNAME VARCHAR(255) NOT NULL PRIMARY KEY,
                        HASH VARCHAR(255) NOT NULL,
                        IP VARCHAR(255),
                        TOTPTOKEN VARCHAR(255),
                        REGDATE BIGINT,
                        UUID VARCHAR(255),
                        PREMIUMUUID VARCHAR(255),
                        LOGINIP VARCHAR(255),
                        LOGINDATE BIGINT,
                        ISSUEDTIME BIGINT
                    )
                    """);
            stmt.execute("INSERT INTO AUTH VALUES ('CrackedOne', 'crackedone', '" + BCRYPT_HASH
                    + "', '192.0.2.1', '', 1700000000000, '" + CRACKED_UUID
                    + "', '', '192.0.2.1', 1700000001000, 1700000000000)");
            stmt.execute("INSERT INTO AUTH VALUES ('LegacyPrem', 'legacyprem', '', '192.0.2.2', '', "
                    + "1700000000000, '" + legacyPremUuid + "', '', '192.0.2.2', 1700000001000, 1700000000000)");
            stmt.execute("INSERT INTO AUTH VALUES ('LegacyPrem2', 'legacyprem2', '', '192.0.2.3', "
                    + "'JBSWY3DPEHPK3PXP', 1700000000000, '" + legacyPrem2Uuid + "', '" + legacyPrem2Uuid
                    + "', '192.0.2.3', 1700000001000, 1700000000000)");
        }
    }

    private static Path writeSyntheticMvStoreHeader(Path file, String block0, String block1) throws IOException {
        byte[] bytes = new byte[8192];
        byte[] b0 = (block0 + "\n").getBytes(StandardCharsets.ISO_8859_1);
        System.arraycopy(b0, 0, bytes, 0, b0.length);
        if (block1 != null) {
            byte[] b1 = (block1 + "\n").getBytes(StandardCharsets.ISO_8859_1);
            System.arraycopy(b1, 0, bytes, 4096, b1.length);
        }
        Files.write(file, bytes);
        return file;
    }

    @Test
    void upgradeFromUppercaseSchema_handlesLongHashTimestampAndBlankLongStrings() throws Exception {
        Path dbBase = tempDir.resolve("custom-legacy-h2");
        String longHash = "$argon2id$v=19$m=65536,t=3,p=1$" + "a".repeat(300);
        String url = "jdbc:h2:file:" + dbBase.toAbsolutePath().normalize();
        try (Connection conn = org.h2.Driver.load().connect(url, new Properties());
             Statement stmt = conn.createStatement()) {
            stmt.execute("""
                    CREATE TABLE AUTH (
                        NICKNAME VARCHAR(255) NOT NULL,
                        LOWERCASENICKNAME VARCHAR(255) NOT NULL PRIMARY KEY,
                        HASH VARCHAR(512) NOT NULL,
                        IP VARCHAR(255),
                        TOTPTOKEN VARCHAR(512),
                        REGDATE TIMESTAMP,
                        UUID VARCHAR(255),
                        PREMIUMUUID VARCHAR(255),
                        LOGINIP VARCHAR(255),
                        LOGINDATE VARCHAR(32),
                        ISSUEDTIME BIGINT
                    )
                    """);
            stmt.execute("INSERT INTO AUTH VALUES ('CustomUser', 'customuser', '" + longHash
                    + "', '192.0.2.9', '', TIMESTAMP '2024-01-02 03:04:05', '" + CRACKED_UUID
                    + "', '', '192.0.2.9', '   ', 1700000000000)");
        }

        H2DatabaseUpgrader.UpgradeOutcome outcome = H2DatabaseUpgrader.upgradeIfNeeded(
                tempDir.resolve("custom-legacy-h2.mv.db"), ignored -> {
                    throw new AssertionError("Legacy driver should not be requested for format 3 uppercase schema");
                });

        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.UPGRADED_FROM_UPPERCASE_SCHEMA, outcome);

        DatabaseConfig config = DatabaseConfig.forLocalDatabase("H2", "custom-legacy-h2", tempDir);
        Messages messages = new Messages();
        messages.setLanguage("en");
        DatabaseManager manager = new DatabaseManager(config, messages);
        try {
            assertTrue(manager.initialize().join());
            RegisteredPlayer player = manager.findPlayerByNickname("CustomUser").join().getValue();
            assertNotNull(player);
            assertEquals(longHash, player.getHash());
            assertTrue(player.getRegDate() > 0L, "TIMESTAMP REGDATE must convert to epoch millis");
            assertEquals(0L, player.getLoginDate(), "Blank string LOGINDATE must convert cleanly to null/0");
        } finally {
            manager.shutdown();
        }
    }

    @Test
    void upgradeIfNeeded_emptyLowercaseTableFromOlderRelease_recoversAccountsAndKeepsOtherTables() throws Exception {
        createUppercaseLimboAuthH2(tempDir.resolve("mixed"), CRACKED_UUID, CRACKED_UUID);
        createLowercaseTables("mixed", false);

        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.UPGRADED_FROM_UPPERCASE_SCHEMA,
                H2DatabaseUpgrader.upgradeIfNeeded(tempDir, "mixed"));

        try (Connection conn = openLowercase("mixed")) {
            assertEquals(3L, count(conn, "AUTH"));
            assertEquals(1L, count(conn, "AUDIT_LOG"), "Other VeloAuth tables must survive the upgrade");
        }
        assertTrue(Files.isRegularFile(tempDir.resolve("mixed.mv.db.legacy-uppercase.bak")));
        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.NO_UPGRADE_NEEDED,
                H2DatabaseUpgrader.upgradeIfNeeded(tempDir, "mixed"));
        assertNoWorkFiles();
    }

    @Test
    void upgradeIfNeeded_accountsInBothTables_keepsActiveAccountsAndStillStarts() throws Exception {
        createUppercaseLimboAuthH2(tempDir.resolve("both"), CRACKED_UUID, CRACKED_UUID);
        createLowercaseTables("both", true);
        byte[] before = Files.readAllBytes(tempDir.resolve("both.mv.db"));

        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.NO_UPGRADE_NEEDED,
                H2DatabaseUpgrader.upgradeIfNeeded(tempDir, "both"));

        assertArrayEquals(before, Files.readAllBytes(tempDir.resolve("both.mv.db")));
        try (Connection conn = openLowercase("both")) {
            assertEquals(1L, count(conn, "AUTH"));
        }
        assertFalse(Files.exists(tempDir.resolve("both.mv.db.legacy-uppercase.bak")));
    }

    @Test
    void upgradeIfNeeded_refusesDatabaseThatIsStillOpen() throws Exception {
        Path dbFile = writeSyntheticMvStoreHeader(
                tempDir.resolve("busy.mv.db"), "H:2,block:1,format:2,version:2", null);
        byte[] before = Files.readAllBytes(dbFile);

        try (FileChannel channel = FileChannel.open(dbFile, StandardOpenOption.READ, StandardOpenOption.WRITE);
             FileLock ignored = channel.lock()) {
            SQLException ex = assertThrows(SQLException.class, () ->
                    H2DatabaseUpgrader.upgradeIfNeeded(dbFile, _ -> {
                        throw new AssertionError("Driver loader must not run while the database is in use");
                    }));
            assertTrue(ex.getMessage().contains("in use"), ex.getMessage());
        }
        assertArrayEquals(before, Files.readAllBytes(dbFile));
        assertNoWorkFiles();
    }

    @Test
    void upgradeIfNeeded_refusesDatabaseOpenedByAnotherProcess() throws Exception {
        Path dbFile = writeSyntheticMvStoreHeader(
                tempDir.resolve("other.mv.db"), "H:2,block:1,format:2,version:2", null);
        Process holder = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), LockHolder.class.getName(), dbFile.toString())
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();
        try {
            assertEquals('L', holder.getInputStream().read(), "Helper process must report the lock");
            SQLException ex = assertThrows(SQLException.class, () ->
                    H2DatabaseUpgrader.upgradeIfNeeded(dbFile, _ -> {
                        throw new AssertionError("Driver loader must not run while the database is in use");
                    }));
            assertTrue(ex.getMessage().contains("in use"), ex.getMessage());
        } finally {
            holder.destroyForcibly().waitFor();
        }
    }

    /** Stands in for a second proxy: holds the exclusive lock H2 takes on an open database. */
    static final class LockHolder {
        private LockHolder() {
        }

        public static void main(String[] args) throws Exception {
            try (FileChannel channel = FileChannel.open(
                    Path.of(args[0]), StandardOpenOption.READ, StandardOpenOption.WRITE);
                 FileLock ignored = channel.lock()) {
                System.out.print('L');
                System.out.flush();
                Thread.sleep(60_000L);
            }
        }
    }

    @Test
    void replaceWith_failedSwapLeavesOriginalInPlaceWithoutBackup() throws Exception {
        Path dbFile = Files.writeString(tempDir.resolve("swap.mv.db"), "original");
        Path replacement = Files.writeString(tempDir.resolve("replacement"), "upgraded");

        try (ExclusiveDatabaseFile source = lockCurrent(dbFile)) {
            assertThrows(IOException.class, () -> source.replaceWith(tempDir.resolve("missing"), ".bak"));
        }
        assertEquals("original", Files.readString(dbFile));
        assertFalse(Files.exists(tempDir.resolve("swap.mv.db.bak")));
        try (ExclusiveDatabaseFile source = lockCurrent(dbFile)) {
            Path backup = source.replaceWith(replacement, ".bak");
            assertEquals("original", Files.readString(backup));
            assertEquals("upgraded", Files.readString(dbFile));
        }
    }

    @Test
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Windows itself refuses to replace a locked file")
    void replaceWith_leavesFileUpgradedByAnotherProxyAlone() throws Exception {
        Path dbFile = Files.writeString(tempDir.resolve("race.mv.db"), "original");
        Path replacement = Files.writeString(tempDir.resolve("replacement"), "upgraded by this proxy");
        Path otherUpgrade = Files.writeString(tempDir.resolve("other"), "upgraded by the other proxy");
        ExclusiveDatabaseFile.FileState inspected = ExclusiveDatabaseFile.FileState.of(dbFile);

        try (ExclusiveDatabaseFile source = ExclusiveDatabaseFile.lock(dbFile, inspected)) {
            Files.move(otherUpgrade, dbFile, StandardCopyOption.ATOMIC_MOVE);
            assertThrows(IOException.class, () -> source.replaceWith(replacement, ".bak"));
        }

        assertEquals("upgraded by the other proxy", Files.readString(dbFile));
        assertFalse(Files.exists(tempDir.resolve("race.mv.db.bak")));
        assertThrows(SQLException.class, () -> ExclusiveDatabaseFile.lock(dbFile, inspected),
                "A decision based on the old file must not be applied to the new one");
        lockCurrent(dbFile).close();
    }

    private static ExclusiveDatabaseFile lockCurrent(Path dbFile) throws Exception {
        return ExclusiveDatabaseFile.lock(dbFile, ExclusiveDatabaseFile.FileState.of(dbFile));
    }

    @Test
    void upgradeFromUppercaseSchema_nonNumericDateDoesNotBlockOtherAccounts() throws Exception {
        String url = "jdbc:h2:file:" + tempDir.resolve("bad-date").toAbsolutePath().normalize();
        try (Connection conn = org.h2.Driver.load().connect(url, new Properties());
             Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE AUTH (NICKNAME VARCHAR(255), LOWERCASENICKNAME VARCHAR(255) PRIMARY KEY, "
                    + "HASH VARCHAR(255), REGDATE VARCHAR(32))");
            stmt.execute("INSERT INTO AUTH VALUES ('Bad', 'bad', 'h', 'abc'), ('Good', 'good', 'h', '1700000000000')");
        }

        assertEquals(H2DatabaseUpgrader.UpgradeOutcome.UPGRADED_FROM_UPPERCASE_SCHEMA,
                H2DatabaseUpgrader.upgradeIfNeeded(tempDir, "bad-date"));

        try (Connection conn = openLowercase("bad-date");
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT `REGDATE` FROM `AUTH` ORDER BY `LOWERCASENICKNAME`")) {
            assertTrue(rs.next());
            assertNull(rs.getObject(1));
            assertTrue(rs.next());
            assertEquals(1_700_000_000_000L, rs.getLong(1));
        }
    }

    private Connection openLowercase(String name) throws SQLException {
        return org.h2.Driver.load().connect("jdbc:h2:file:" + tempDir.resolve(name).toAbsolutePath().normalize()
                + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE", new Properties());
    }

    private void createLowercaseTables(String name, boolean withAccount) throws SQLException {
        try (Connection conn = openLowercase(name); Statement stmt = conn.createStatement()) {
            stmt.execute("CREATE TABLE `AUTH` (`LOWERCASENICKNAME` VARCHAR(255) PRIMARY KEY, `NICKNAME` VARCHAR(255))");
            stmt.execute("CREATE TABLE `AUDIT_LOG` (`ID` BIGINT AUTO_INCREMENT PRIMARY KEY, `EVENT` VARCHAR(255))");
            stmt.execute("INSERT INTO `AUDIT_LOG` (`EVENT`) VALUES ('it''s \\ kept')");
            if (withAccount) {
                stmt.execute("INSERT INTO `AUTH` VALUES ('current', 'Current')");
            }
        }
    }

    private static long count(Connection conn, String table) throws SQLException {
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM `" + table + "`")) {
            assertTrue(rs.next());
            return rs.getLong(1);
        }
    }

    private void assertNoWorkFiles() throws IOException {
        try (var files = Files.list(tempDir)) {
            assertTrue(files.noneMatch(file -> file.getFileName().toString().startsWith(".veloauth-h2-")),
                    "Temporary copies of the account database must be removed");
        }
    }
}
