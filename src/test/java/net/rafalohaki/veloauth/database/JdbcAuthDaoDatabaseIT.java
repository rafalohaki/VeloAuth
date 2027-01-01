package net.rafalohaki.veloauth.database;

import com.j256.ormlite.jdbc.JdbcConnectionSource;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.net.InetAddress;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Opt-in integration coverage for the production AUTH DAO on PostgreSQL and MySQL.
 * Run through the database scripts or provide the documented {@code veloauth.database.*}
 * system properties. Normal unit-test runs intentionally exclude classes ending in {@code IT}.
 */
class JdbcAuthDaoDatabaseIT {

    private static final String OWNER_HASH = "$2a$10$ownerhashvalueownerhashvalueownerhashvalueo";
    private static final String COMPETING_HASH = "$2a$10$competinghashcompetinghashcompetinghashc";
    private static final String LOOPBACK_ADDRESS = InetAddress.getLoopbackAddress().getHostAddress();

    private DatabaseSettings database;
    private JdbcConnectionSource connectionSource;
    private JdbcAuthDao dao;

    @BeforeEach
    void setUp() throws SQLException {
        database = DatabaseSettings.fromSystemProperties();

        DatabaseConfig config = DatabaseConfig.forRemoteJdbcUrl(
                database.type(), database.url(), database.user(), database.password());
        connectionSource = new JdbcConnectionSource(
                database.url(), database.user(), database.password());
        new DatabaseMigrationService(config).createTablesAndMigrate(
                connectionSource, "Creating dialect test tables", "Dialect test tables created");
        dao = new JdbcAuthDao(config);
    }

    @AfterEach
    void tearDown() throws SQLException {
        if (connectionSource != null) {
            try {
                connectionSource.close();
            } catch (Exception exception) {
                throw new SQLException("Failed to close database integration connection", exception);
            }
        }
    }

    @Test
    @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
    void targetedUpdatesShouldChangeOnlyTheAccountThatWasRead() throws SQLException {
        RegisteredPlayer owner = player(uniqueNickname("Target"), OWNER_HASH);
        assertTrue(dao.insertPlayerIfAbsent(owner), "Registration should create the AUTH row");
        RegisteredPlayer current = dao.findPlayerByLowercaseNickname(owner.getLowercaseNickname());
        current.setHash(COMPETING_HASH);
        current.setTotpToken("NEWSECRET1234567");

        assertTrue(dao.updatePasswordHash(current), "The password of the current account should change");
        assertTrue(dao.updateTotpToken(current), "The TOTP token of the current account should change");
        assertTrue(dao.updatePremiumBinding(current), "The current account should accept a premium update");

        RegisteredPlayer replaced = dao.findPlayerByLowercaseNickname(owner.getLowercaseNickname());
        replaced.setRegDate(replaced.getRegDate() - 1L);
        replaced.setHash(OWNER_HASH);
        assertFalse(dao.updatePasswordHash(replaced), "A replaced account must not change the new password");
        assertFalse(dao.updateTotpToken(replaced), "A replaced account must not change the new TOTP token");
        assertFalse(dao.updatePremiumBinding(replaced), "A replaced account must not change the premium link");
        assertEquals(COMPETING_HASH,
                dao.findPlayerByLowercaseNickname(owner.getLowercaseNickname()).getHash(),
                "The stored password must stay unchanged");
    }

    @Test
    @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
    void uuidOfAnotherAccountShouldStayProtectedAfterPremiumCleanup() throws SQLException {
        RegisteredPlayer account = player(uniqueNickname("Uuid"), OWNER_HASH);
        assertTrue(dao.insertPlayerIfAbsent(account), "Registration should create the AUTH row");
        UUID contestedUuid = UUID.fromString(account.getUuid());
        UUID freeUuid = UUID.randomUUID();
        PremiumUuidDao premiumDao = new PremiumUuidDao(connectionSource);
        premiumDao.saveOrUpdateStrict(contestedUuid, uniqueNickname("Mojang"));
        premiumDao.saveOrUpdateStrict(freeUuid, uniqueNickname("Gone"));

        assertEquals(account.getLowercaseNickname(), dao.findOtherUuidOwner("someone_else", contestedUuid),
                "The UUID of another AUTH row must be reported");
        org.junit.jupiter.api.Assertions.assertNull(
                dao.findOtherUuidOwner(account.getLowercaseNickname(), contestedUuid),
                "An account must not conflict with itself");

        premiumDao.cleanExpiredEntries(-1);

        assertTrue(premiumDao.findByUuidStrict(contestedUuid).isPresent(),
                "Cleanup must keep the premium owner of a UUID stored by another account");
        assertTrue(premiumDao.findByUuidStrict(freeUuid).isEmpty(), "Other expired entries must be removed");
    }

    @Test
    @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
    void insertPlayerIfAbsentDuplicateShouldPreserveOriginalOwner() throws SQLException {
        String nickname = uniqueNickname("Owner");
        RegisteredPlayer owner = player(nickname, OWNER_HASH);
        RegisteredPlayer competingRegistration = player(nickname, COMPETING_HASH);

        assertTrue(dao.insertPlayerIfAbsent(owner), "Initial registration should create the AUTH row");
        assertFalse(dao.insertPlayerIfAbsent(competingRegistration),
                "A duplicate registration must not replace the existing owner");

        RegisteredPlayer stored = dao.findPlayerByLowercaseNickname(owner.getLowercaseNickname());
        assertEquals(OWNER_HASH, stored.getHash(), "Original BCrypt hash must remain stored");
        assertEquals(owner.getUuid(), stored.getUuid(), "Original backend UUID must remain stored");
        assertEquals(1, countRows(owner.getLowercaseNickname()), "Nickname must have exactly one row");
    }

    @Test
    @SuppressWarnings({"PMD.UnitTestContainsTooManyAsserts", "PMD.ControlFlowInTest"}) // try/finally releases the DB lock even on assertion failure.
    void insertPlayerIfAbsentTimeoutDuringBlockedInsertShouldRollbackWithoutCreatingRow()
            throws Exception {
        String nickname = uniqueNickname("Cancel");
        RegisteredPlayer registration = player(nickname, OWNER_HASH);
        CountDownLatch insertEntered = new CountDownLatch(1);
        DatabaseManager.RegistrationCommitPermit permit =
                new DatabaseManager.RegistrationCommitPermit();

        try (Connection blocker = DriverManager.getConnection(
                database.url(), database.user(), database.password());
             ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            blocker.setAutoCommit(false);
            insertAuthRow(blocker, registration);
            JdbcAuthDao controlledDao = daoWithObservedInsert(insertEntered);
            Future<DatabaseManager.RegistrationResult> result = executor.submit(
                    () -> controlledDao.insertPlayerIfAbsent(registration, permit));
            try {
                assertTrue(insertEntered.await(5, java.util.concurrent.TimeUnit.SECONDS),
                        "Registration insert must reach the database lock");
                assertEquals(
                        DatabaseManager.RegistrationTimeoutDisposition.CANCELLED_BEFORE_COMMIT,
                        permit.onTimeout(),
                        "The command deadline must cancel before the transaction claims commit");
            } finally {
                blocker.rollback();
            }

            assertEquals(DatabaseManager.RegistrationResult.CANCELLED,
                    result.get(5, java.util.concurrent.TimeUnit.SECONDS),
                    "The DAO must return the cancellation outcome after releasing the lock");
        }

        assertEquals(0, countRows(registration.getLowercaseNickname()),
                "A timeout that owns PRE_COMMIT must leave no AUTH row");
    }

    @Test
    @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
    void upsertPlayerConcurrentWritersShouldCompleteWithoutDuplicateRows()
            throws SQLException, InterruptedException, ExecutionException {
        String nickname = uniqueNickname("Race");
        RegisteredPlayer first = player(nickname, OWNER_HASH);
        RegisteredPlayer second = player(nickname, COMPETING_HASH);
        CountDownLatch start = new CountDownLatch(1);

        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<Boolean> firstResult = executor.submit(() -> runAfterLatch(start, first));
            Future<Boolean> secondResult = executor.submit(() -> runAfterLatch(start, second));
            start.countDown();

            assertTrue(firstResult.get(), "First concurrent upsert should complete");
            assertTrue(secondResult.get(), "Second concurrent upsert should complete");
        }

        RegisteredPlayer stored = dao.findPlayerByLowercaseNickname(first.getLowercaseNickname());
        assertTrue(OWNER_HASH.equals(stored.getHash()) || COMPETING_HASH.equals(stored.getHash()),
                "The surviving row must contain one complete writer state");
        assertEquals(1, countRows(first.getLowercaseNickname()),
                "Concurrent upsert must preserve the primary-key invariant");
    }

    private boolean runAfterLatch(CountDownLatch start, RegisteredPlayer player)
            throws InterruptedException, SQLException {
        start.await();
        return dao.upsertPlayer(player);
    }

    private JdbcAuthDao daoWithObservedInsert(CountDownLatch insertEntered) throws SQLException {
        Connection realConnection = DriverManager.getConnection(
                database.url(), database.user(), database.password());
        Connection observedConnection = mock(
                Connection.class, org.mockito.AdditionalAnswers.delegatesTo(realConnection));
        org.mockito.Mockito.doAnswer(invocation -> {
            PreparedStatement realStatement = realConnection.prepareStatement(
                    invocation.getArgument(0, String.class));
            PreparedStatement observedStatement =
                    mock(
                            PreparedStatement.class,
                            org.mockito.AdditionalAnswers.delegatesTo(realStatement));
            org.mockito.Mockito.doAnswer(ignored -> {
                insertEntered.countDown();
                return realStatement.executeUpdate();
            }).when(observedStatement).executeUpdate();
            return observedStatement;
        }).when(observedConnection).prepareStatement(
                org.mockito.ArgumentMatchers.anyString());
        DataSource dataSource = mock(DataSource.class, invocation -> observedConnection);
        DatabaseConfig observedConfig = mock(DatabaseConfig.class, invocation -> {
            String method = invocation.getMethod().getName();
            if ("getStorageType".equals(method)) {
                return database.type();
            }
            return "getDataSource".equals(method) ? dataSource : null;
        });
        return new JdbcAuthDao(observedConfig);
    }

    private void insertAuthRow(Connection connection, RegisteredPlayer player) throws SQLException {
        boolean postgres = "POSTGRESQL".equalsIgnoreCase(database.type());
        String quote = postgres ? "\"" : "";
        String sql = "INSERT INTO " + quote + "AUTH" + quote + " ("
                + quotedColumns(quote,
                        "LOWERCASENICKNAME", "NICKNAME", "HASH", "IP", "LOGINIP",
                        "UUID", "REGDATE", "LOGINDATE", "PREMIUMUUID", "PRESERVE_UUID",
                        "TOTPTOKEN", "ISSUEDTIME", "CONFLICT_MODE", "CONFLICT_TIMESTAMP",
                        "ORIGINAL_NICKNAME")
                + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            Object[] values = {
                    player.getLowercaseNickname(),
                    player.getNickname(),
                    player.getHash(),
                    player.getIp(),
                    player.getLoginIp(),
                    player.getUuid(),
                    player.getRegDate(),
                    player.getLoginDate(),
                    player.getPremiumUuid(),
                    player.isPreserveUuid(),
                    player.getTotpToken(),
                    player.getIssuedTime(),
                    player.getConflictMode(),
                    player.getConflictTimestamp(),
                    player.getOriginalNickname()
            };
            for (int index = 0; index < values.length; index++) {
                bindColumn(statement, index + 1, values[index]);
            }
            statement.executeUpdate();
        }
    }

    private static void bindColumn(PreparedStatement statement, int index, Object value)
            throws SQLException {
        if (value instanceof Boolean flag) {
            statement.setBoolean(index, flag);
        } else if (value instanceof Long number) {
            statement.setLong(index, number);
        } else {
            statement.setString(index, (String) value);
        }
    }

    private String quotedColumns(String quote, String... columns) {
        return java.util.Arrays.stream(columns)
                .map(column -> quote + column + quote)
                .collect(java.util.stream.Collectors.joining(", "));
    }

    private RegisteredPlayer player(String nickname, String hash) {
        return new RegisteredPlayer(nickname, hash, LOOPBACK_ADDRESS, UUID.randomUUID().toString());
    }

    private String uniqueNickname(String prefix) {
        return prefix + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
    }

    private int countRows(String lowercaseNickname) throws SQLException {
        boolean postgres = "POSTGRESQL".equalsIgnoreCase(database.type());
        String table = postgres ? "\"AUTH\"" : "AUTH";
        String column = postgres ? "\"LOWERCASENICKNAME\"" : "LOWERCASENICKNAME";
        try (Connection connection = DriverManager.getConnection(database.url(), database.user(), database.password());
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT COUNT(*) FROM " + table + " WHERE " + column + " = ?")) {
            statement.setString(1, lowercaseNickname);
            try (ResultSet resultSet = statement.executeQuery()) {
                if (!resultSet.next()) {
                    throw new SQLException("Count query returned no row");
                }
                return resultSet.getInt(1);
            }
        }
    }

    private record DatabaseSettings(String type, String url, String user, String password) {
        private static DatabaseSettings fromSystemProperties() {
            return new DatabaseSettings(
                    requiredProperty("veloauth.database.type"),
                    requiredProperty("veloauth.database.url"),
                    requiredProperty("veloauth.database.user"),
                    requiredProperty("veloauth.database.password"));
        }
    }

    private static String requiredProperty(String name) {
        String value = System.getProperty(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("Missing database integration property: " + name);
        }
        return value;
    }
}
