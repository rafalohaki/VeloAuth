package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DatabaseConfigTest {

    private static final String FIRST_HASH = "$2a$10$firsthashvaluefirsthashvaluefirsthashvaluefi";
    private static final String SECOND_HASH = "$2a$10$secondhashvaluesecondhashvaluesecondhashval";

    @TempDir
    Path tempDir;

    @Test
    void forLocalDatabase_defaultSqlitePath_shouldRemainUpgradeCompatible() {
        DatabaseConfig config = DatabaseConfig.forLocalDatabase("SQLITE", "veloauth");

        assertEquals("jdbc:sqlite:./data/veloauth.db", config.getJdbcUrl());
    }

    @Test
    void forLocalDatabaseWithMigration_freshInstall_resolvesPluginDataDirectory() {
        Path pluginDataDirectory = tempDir.resolve("plugins").resolve("veloauth");
        String database = "fresh_install_" + System.nanoTime();

        DatabaseConfig config = DatabaseConfig.forLocalDatabaseWithMigration(
                "H2", database, pluginDataDirectory, org.slf4j.helpers.NOPLogger.NOP_LOGGER);

        String expectedPath = pluginDataDirectory.toAbsolutePath().normalize()
                .resolve("data").resolve(database).toString();
        assertEquals("jdbc:h2:file:" + expectedPath + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE",
                config.getJdbcUrl());
    }

    @Test
    void initialize_freshSqliteInstallation_shouldCreateParentDirectoryAndDatabase() {
        Path databaseDirectory = tempDir.resolve("fresh-data");
        DatabaseConfig config = DatabaseConfig.forLocalDatabase(
                "SQLITE", "veloauth", databaseDirectory);
        Messages messages = new Messages();
        messages.setLanguage("en");
        DatabaseManager manager = new DatabaseManager(config, messages);

        assertFalse(Files.exists(databaseDirectory));
        try {
            assertTrue(manager.initialize().join(), "Fresh SQLite database should initialize");
            assertTrue(Files.isDirectory(databaseDirectory));
            assertTrue(Files.isRegularFile(databaseDirectory.resolve("veloauth.db")));
        } finally {
            manager.shutdown();
        }
    }

    @Test
    @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
    void insertPlayerIfAbsent_concurrentSqliteRegistrationsShouldKeepOneOwner()
            throws SQLException, InterruptedException, ExecutionException {
        DatabaseConfig config = DatabaseConfig.forLocalDatabase(
                "SQLITE", "registration-race", tempDir.resolve("sqlite-race"));
        Messages messages = new Messages();
        messages.setLanguage("en");
        DatabaseManager manager = new DatabaseManager(config, messages);
        assertTrue(manager.initialize().join(), "SQLite schema should initialize");
        JdbcAuthDao dao = new JdbcAuthDao(config);
        String address = InetAddress.getLoopbackAddress().getHostAddress();
        RegisteredPlayer first = new RegisteredPlayer(
                "SqliteOwner", FIRST_HASH, address, UUID.randomUUID().toString());
        RegisteredPlayer second = new RegisteredPlayer(
                "SqliteOwner", SECOND_HASH, address, UUID.randomUUID().toString());
        CountDownLatch start = new CountDownLatch(1);

        try {
            try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
                Future<Boolean> firstResult = executor.submit(() -> insertAfterLatch(dao, start, first));
                Future<Boolean> secondResult = executor.submit(() -> insertAfterLatch(dao, start, second));
                start.countDown();
                boolean firstCreated = firstResult.get();
                boolean secondCreated = secondResult.get();

                assertTrue(firstCreated ^ secondCreated,
                        "Exactly one concurrent registration must acquire nickname ownership");
                RegisteredPlayer stored = dao.findPlayerByLowercaseNickname("sqliteowner");
                assertEquals(firstCreated ? FIRST_HASH : SECOND_HASH, stored.getHash(),
                        "Stored row must belong to the writer that won the insert");
            }
        } finally {
            manager.shutdown();
        }
    }

    private boolean insertAfterLatch(JdbcAuthDao dao, CountDownLatch start, RegisteredPlayer player)
            throws InterruptedException, SQLException {
        start.await();
        return dao.insertPlayerIfAbsent(player);
    }

    @Test
    void jdbcUrlBuilder_normalizesLeadingAmpersandConnectionParameters() {
        String mysqlUrl = JdbcUrlBuilder.build(
                DatabaseType.MYSQL, "db.example", 3306, "veloauth",
                " &useSSL=true&serverTimezone=UTC ", null);
        assertEquals("jdbc:mysql://db.example:3306/veloauth?useSSL=true&serverTimezone=UTC", mysqlUrl);

        String pgUrl = JdbcUrlBuilder.build(
                DatabaseType.POSTGRESQL, "db.example", 5432, "veloauth",
                "&applicationName=VeloAuth", null);
        assertEquals(
                "jdbc:postgresql://db.example:5432/veloauth?applicationName=VeloAuth&ssl=true&sslmode=require&prepareThreshold=0",
                pgUrl);
    }

    @Test
    void jdbcUrlBuilder_bracketsIpv6HostAndLeavesOtherHostsUnchanged() {
        assertTrue(JdbcUrlBuilder.build(DatabaseType.MYSQL, "::1", 3306, "veloauth", "", null)
                .startsWith("jdbc:mysql://[::1]:3306/veloauth?"));
        assertTrue(JdbcUrlBuilder.build(DatabaseType.POSTGRESQL, "[fd00::5]", 5432, "veloauth", "", null)
                .startsWith("jdbc:postgresql://[fd00::5]:5432/veloauth?"));
        assertTrue(JdbcUrlBuilder.build(DatabaseType.POSTGRESQL, "10.0.0.5", 5432, "veloauth", "", null)
                .startsWith("jdbc:postgresql://10.0.0.5:5432/veloauth?"));
        assertTrue(JdbcUrlBuilder.build(
                        DatabaseType.MYSQL, "db1:3306,db2", 3306, "veloauth", "", null)
                .startsWith("jdbc:mysql://db1:3306,db2:3306/veloauth?"),
                "A driver host list must keep working after an upgrade");
    }

    @Test
    void databaseSettings_doNotDependOnTheSystemLanguage() {
        Locale original = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            assertEquals(DatabaseType.SQLITE, DatabaseType.fromName("sqlite"));
            Locale.setDefault(Locale.forLanguageTag("ar-EG-u-nu-arab"));
            assertTrue(JdbcUrlBuilder.build(DatabaseType.MYSQL, "db", 3306, "veloauth", "", null)
                    .startsWith("jdbc:mysql://db:3306/veloauth?"));
        } finally {
            Locale.setDefault(original);
        }
    }

    @Test
    void hikariConfigParams_preservesLongMaxLifetimeAboveIntMaxValue() {
        long thirtyDaysMs = 30L * 24 * 60 * 60 * 1000;
        HikariConfigParams params = HikariConfigParams.builder()
                .storageType("MYSQL")
                .hostname("localhost")
                .port(3306)
                .database("veloauth")
                .user("user")
                .password("pass")
                .connectionPoolSize(5)
                .maxLifetime(thirtyDaysMs)
                .build();

        assertEquals(thirtyDaysMs, params.maxLifetime());
    }
}
