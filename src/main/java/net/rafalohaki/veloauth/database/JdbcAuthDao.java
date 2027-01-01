package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.function.UnaryOperator;

/**
 * JDBC access for the login and registration hot paths, without the ORMLite overhead.
 * Thread-safe: it keeps no mutable state and every call uses its own connection.
 */
final class JdbcAuthDao {

    private static final Logger logger = LoggerFactory.getLogger(JdbcAuthDao.class);

    // Column name constants - synchronized with RegisteredPlayer ORMLite annotations
    private static final String COL_NICKNAME = "NICKNAME";
    private static final String COL_LOWERCASE_NICKNAME = "LOWERCASENICKNAME";
    private static final String COL_HASH = "HASH";
    private static final String COL_IP = "IP";
    private static final String COL_LOGIN_IP = "LOGINIP";
    private static final String COL_UUID = "UUID";
    private static final String COL_REG_DATE = "REGDATE";
    private static final String COL_LOGIN_DATE = "LOGINDATE";
    private static final String COL_PREMIUM_UUID = "PREMIUMUUID";
    private static final String COL_PRESERVE_UUID = "PRESERVE_UUID";
    private static final String COL_TOTP_TOKEN = "TOTPTOKEN";
    private static final String COL_ISSUED_TIME = "ISSUEDTIME";
    private static final String COL_CONFLICT_MODE = "CONFLICT_MODE";
    private static final String COL_CONFLICT_TIMESTAMP = "CONFLICT_TIMESTAMP";
    private static final String COL_ORIGINAL_NICKNAME = "ORIGINAL_NICKNAME";

    private static final String UNIQUE_VIOLATION_SQLSTATE = "23505";
    private static final String SERIALIZATION_FAILURE_SQLSTATE = "40001";
    private static final String POSTGRES_DEADLOCK_SQLSTATE = "40P01";
    private static final int MYSQL_DUPLICATE_KEY_ERROR_CODE = 1062;
    private static final int MYSQL_LOCK_WAIT_TIMEOUT_ERROR_CODE = 1205;
    private static final int MYSQL_DEADLOCK_ERROR_CODE = 1213;
    private static final int MAX_UPSERT_ATTEMPTS = 3;

    // Validation message constants
    private static final String PLAYER_MUST_NOT_BE_NULL = "player must not be null";

    private final DatabaseConfig config;
    private final Statements sql;

    JdbcAuthDao(DatabaseConfig config) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.sql = DatabaseType.POSTGRESQL.getName().equalsIgnoreCase(config.getStorageType())
                ? Statements.QUOTED
                : Statements.UNQUOTED;
    }

    /**
     * Every statement of this DAO. Values are always bound through a {@code ?} placeholder.
     * PostgreSQL receives the quoted identifiers as written, the other databases bare ones.
     *
     * <p>Password, TOTP and premium updates also compare REGDATE. A row read earlier (possibly from
     * the cache) must not change an account that was deleted and registered again under the same
     * nickname. Rows without a registration date are read as 0, hence the COALESCE.
     */
    private enum Statements {
        UNQUOTED(false),
        QUOTED(true);

        private static final String SELECT_PLAYER = """
                SELECT "NICKNAME", "LOWERCASENICKNAME", "HASH", "IP", "LOGINIP", "UUID", "REGDATE", "LOGINDATE", \
                "PREMIUMUUID", "PRESERVE_UUID", "TOTPTOKEN", "ISSUEDTIME", "CONFLICT_MODE", "CONFLICT_TIMESTAMP", \
                "ORIGINAL_NICKNAME" FROM "AUTH" WHERE \
                """;
        private static final String OF_PLAYER = " WHERE \"LOWERCASENICKNAME\" = ?";
        private static final String OF_SAME_REGISTRATION = OF_PLAYER + " AND COALESCE(\"REGDATE\", 0) = ?";

        private final String selectPlayer;
        private final String selectConflicts;
        private final String selectOtherUuidOwner;
        private final String insertPlayer;
        private final String updatePlayer;
        private final String deletePlayer;
        private final String updateLoginData;
        private final String markNicknameConflict;
        private final String countByIp;
        private final String updatePasswordHash;
        private final String updateTotpToken;
        private final String updatePremiumBinding;

        Statements(boolean quoted) {
            UnaryOperator<String> dialect = statement -> quoted ? statement : statement.replace("\"", "");
            selectPlayer = dialect.apply(SELECT_PLAYER + "\"LOWERCASENICKNAME\" = ?");
            selectConflicts = dialect.apply(SELECT_PLAYER + "\"CONFLICT_MODE\" = ?");
            selectOtherUuidOwner = dialect.apply("SELECT \"LOWERCASENICKNAME\" FROM \"AUTH\""
                    + " WHERE (\"UUID\" = ? OR \"PREMIUMUUID\" = ?) AND \"LOWERCASENICKNAME\" <> ?");
            insertPlayer = dialect.apply("""
                    INSERT INTO "AUTH" ("LOWERCASENICKNAME", "NICKNAME", "HASH", "IP", "LOGINIP", "UUID", \
                    "REGDATE", "LOGINDATE", "PREMIUMUUID", "PRESERVE_UUID", "TOTPTOKEN", "ISSUEDTIME", \
                    "CONFLICT_MODE", "CONFLICT_TIMESTAMP", "ORIGINAL_NICKNAME") \
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""");
            updatePlayer = dialect.apply("""
                    UPDATE "AUTH" SET "NICKNAME" = ?, "HASH" = ?, "IP" = ?, "LOGINIP" = ?, "UUID" = ?, \
                    "REGDATE" = ?, "LOGINDATE" = ?, "PREMIUMUUID" = ?, "PRESERVE_UUID" = ?, "TOTPTOKEN" = ?, \
                    "ISSUEDTIME" = ?, "CONFLICT_MODE" = ?, "CONFLICT_TIMESTAMP" = ?, "ORIGINAL_NICKNAME" = ?\
                    """ + OF_PLAYER);
            deletePlayer = dialect.apply("DELETE FROM \"AUTH\"" + OF_PLAYER);
            updateLoginData = dialect.apply("UPDATE \"AUTH\" SET \"LOGINIP\" = ?, \"LOGINDATE\" = ?" + OF_PLAYER);
            markNicknameConflict = dialect.apply("UPDATE \"AUTH\" SET \"CONFLICT_MODE\" = ?, "
                    + "\"CONFLICT_TIMESTAMP\" = ?, \"ORIGINAL_NICKNAME\" = ?" + OF_PLAYER);
            countByIp = dialect.apply("SELECT COUNT(*) FROM \"AUTH\" WHERE \"IP\" = ?");
            updatePasswordHash = dialect.apply("UPDATE \"AUTH\" SET \"HASH\" = ?" + OF_SAME_REGISTRATION);
            updateTotpToken = dialect.apply("UPDATE \"AUTH\" SET \"TOTPTOKEN\" = ?" + OF_SAME_REGISTRATION);
            updatePremiumBinding = dialect.apply("UPDATE \"AUTH\" SET \"PREMIUMUUID\" = ?, \"PRESERVE_UUID\" = ?"
                    + OF_SAME_REGISTRATION);
        }
    }

    /** Binds the parameters of one statement. */
    @FunctionalInterface
    private interface ParameterBinder {
        void bind(PreparedStatement statement) throws SQLException;
    }

    public RegisteredPlayer findPlayerByLowercaseNickname(String lowercaseNickname) throws SQLException {
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement(sql.selectPlayer)) {

            statement.setString(1, lowercaseNickname);

            try (ResultSet resultSet = statement.executeQuery()) {
                if (!resultSet.next()) {
                    return null;
                }
                return mapPlayerWithConflict(resultSet);
            }
        }
    }

    /**
     * Finds an account other than {@code lowercaseNickname} that stores {@code uuid} as its backend
     * or Mojang identity.
     *
     * @return the lowercase nickname of that account, or {@code null} when no other account uses the UUID
     */
    @javax.annotation.Nullable
    String findOtherUuidOwner(String lowercaseNickname, UUID uuid) throws SQLException {
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement(sql.selectOtherUuidOwner)) {
            statement.setString(1, uuid.toString());
            statement.setString(2, uuid.toString());
            statement.setString(3, lowercaseNickname);
            try (ResultSet resultSet = statement.executeQuery()) {
                return resultSet.next() ? resultSet.getString(1) : null;
            }
        }
    }

    /**
     * Creates a new AUTH row without ever mutating an existing nickname owner.
     * <p>
     * Registration deliberately uses this insert-only operation instead of the general
     * {@link #upsertPlayer(RegisteredPlayer)} path. The database uniqueness constraint is the
     * final concurrency boundary when multiple proxies register the same nickname at once.
     *
     * @return {@code true} when the row was created; {@code false} when it already existed
     */
    public boolean insertPlayerIfAbsent(RegisteredPlayer player) throws SQLException {
        DatabaseManager.RegistrationCommitPermit permit =
                new DatabaseManager.RegistrationCommitPermit();
        DatabaseManager.RegistrationResult result = insertPlayerIfAbsent(player, permit);
        if (result == DatabaseManager.RegistrationResult.COMMIT_UNKNOWN) {
            throw new SQLException("Registration commit outcome is unknown");
        }
        return result == DatabaseManager.RegistrationResult.CREATED;
    }

    DatabaseManager.RegistrationResult insertPlayerIfAbsent(
            RegisteredPlayer player,
            DatabaseManager.RegistrationCommitPermit permit) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        Objects.requireNonNull(permit, "permit must not be null");
        if (permit.isCancelled()) {
            return DatabaseManager.RegistrationResult.CANCELLED;
        }

        try (Connection connection = openConnection()) {
            boolean previousAutoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                if (permit.isCancelled()) {
                    connection.rollback();
                    return DatabaseManager.RegistrationResult.CANCELLED;
                }
                return executeRegistrationTransaction(connection, player, permit);
            } finally {
                restoreAutoCommitQuietly(connection, previousAutoCommit);
            }
        }
    }

    private static void restoreAutoCommitQuietly(Connection connection, boolean previousAutoCommit) {
        try {
            connection.setAutoCommit(previousAutoCommit);
        } catch (SQLException _) {
            // Preserve the transaction result or primary failure when restoring auto-commit fails.
        }
    }

    private DatabaseManager.RegistrationResult executeRegistrationTransaction(
            Connection connection, RegisteredPlayer player,
            DatabaseManager.RegistrationCommitPermit permit) throws SQLException {
        try {
            int inserted = executeInsert(connection, player);
            if (inserted != 1) {
                throw new SQLException("AUTH registration inserted an unexpected row count");
            }
            if (!permit.tryBeginCommit()) {
                connection.rollback();
                return DatabaseManager.RegistrationResult.CANCELLED;
            }
            return commitRegistration(connection, permit);
        } catch (SQLException exception) {
            rollbackAfterRegistrationFailure(connection, exception);
            if (isDuplicateKeyViolation(exception)) {
                return permit.resolveDuplicateAfterRollback();
            }
            if (permit.isCancelled()) {
                return DatabaseManager.RegistrationResult.CANCELLED;
            }
            permit.markFailed();
            throw exception;
        }
    }

    private DatabaseManager.RegistrationResult commitRegistration(
            Connection connection,
            DatabaseManager.RegistrationCommitPermit permit) {
        try {
            connection.commit();
            permit.markCommitted();
            return DatabaseManager.RegistrationResult.CREATED;
        } catch (SQLException commitException) {
            permit.markCommitUnknown();
            try {
                connection.rollback();
            } catch (SQLException rollbackException) {
                commitException.addSuppressed(rollbackException);
            }
            return DatabaseManager.RegistrationResult.COMMIT_UNKNOWN;
        }
    }

    private void rollbackAfterRegistrationFailure(
            Connection connection, SQLException failure) throws SQLException {
        try {
            connection.rollback();
        } catch (SQLException rollbackException) {
            rollbackException.addSuppressed(failure);
            throw rollbackException;
        }
    }

    public boolean upsertPlayer(RegisteredPlayer player) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        return upsertWithRetries(player, 1);
    }

    private boolean upsertWithRetries(RegisteredPlayer player, int attempt) throws SQLException {
        try {
            return upsertPlayerOnce(player);
        } catch (SQLException e) {
            if (!isRetryableTransactionFailure(e) || attempt == MAX_UPSERT_ATTEMPTS) {
                throw e;
            }
            if (logger.isDebugEnabled()) {
                logger.debug("Retrying AUTH upsert after transaction conflict for {} (attempt {}/{})",
                        player.getLowercaseNickname(), attempt + 1, MAX_UPSERT_ATTEMPTS);
            }
            return upsertWithRetries(player, attempt + 1);
        }
    }

    private boolean upsertPlayerOnce(RegisteredPlayer player) throws SQLException {
        boolean duplicateRace;
        try (Connection connection = openConnection()) {
            boolean previousAutoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                duplicateRace = executeUpsertTransaction(connection, player);
            } finally {
                connection.setAutoCommit(previousAutoCommit);
            }
        }

        if (duplicateRace) {
            return recoverDuplicateUpsert(player);
        }
        return true;
    }

    public boolean deletePlayer(String lowercaseNickname) throws SQLException {
        return changeRow(sql.deletePlayer, statement -> statement.setString(1, lowercaseNickname));
    }

    /** Updates only LOGINIP and LOGINDATE, with the result described in {@link #changeRow}. */
    public boolean updateLoginData(RegisteredPlayer player) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        return changeRow(sql.updateLoginData, statement -> {
            statement.setString(1, player.getLoginIp());
            statement.setLong(2, player.getLoginDate());
            statement.setString(3, player.getLowercaseNickname());
        });
    }

    /** Updates only HASH, unless the account was replaced by a new registration. */
    public boolean updatePasswordHash(RegisteredPlayer player) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        return changeRow(sql.updatePasswordHash, statement -> {
            statement.setString(1, player.getHash());
            statement.setString(2, player.getLowercaseNickname());
            statement.setLong(3, player.getRegDate());
        });
    }

    /** Updates only TOTPTOKEN, unless the account was replaced by a new registration. */
    public boolean updateTotpToken(RegisteredPlayer player) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        return changeRow(sql.updateTotpToken, statement -> {
            statement.setString(1, player.getTotpToken());
            statement.setString(2, player.getLowercaseNickname());
            statement.setLong(3, player.getRegDate());
        });
    }

    /** Updates only PREMIUMUUID and PRESERVE_UUID, unless the account was replaced by a new registration. */
    public boolean updatePremiumBinding(RegisteredPlayer player) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        return changeRow(sql.updatePremiumBinding, statement -> {
            statement.setString(1, player.getPremiumUuid());
            statement.setBoolean(2, player.isPreserveUuid());
            statement.setString(3, player.getLowercaseNickname());
            statement.setLong(4, player.getRegDate());
        });
    }

    /** Updates only the conflict tracking columns, with the result described in {@link #changeRow}. */
    public boolean markNicknameConflict(RegisteredPlayer player) throws SQLException {
        Objects.requireNonNull(player, PLAYER_MUST_NOT_BE_NULL);
        return changeRow(sql.markNicknameConflict, statement -> {
            statement.setBoolean(1, player.getConflictMode());
            statement.setLong(2, player.getConflictTimestamp());
            statement.setString(3, player.getOriginalNickname());
            statement.setString(4, player.getLowercaseNickname());
        });
    }

    /**
     * Changes one existing AUTH row. Never inserts: an account deleted meanwhile must stay deleted.
     *
     * @return {@code true} when a row was changed, {@code false} when no row matched any more
     */
    private boolean changeRow(String statementSql, ParameterBinder parameters) throws SQLException {
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement(statementSql)) { // nosemgrep - Statements only
            parameters.bind(statement);
            return statement.executeUpdate() > 0;
        }
    }

    /**
     * Counts registrations from a specific IP address.
     *
     * @param ip IP address to count registrations for
     * @return number of registrations from this IP
     */
    public long countRegistrationsByIp(String ip) throws SQLException {
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement(sql.countByIp)) {
            statement.setString(1, ip);
            try (ResultSet resultSet = statement.executeQuery()) {
                if (resultSet.next()) {
                    return resultSet.getLong(1);
                }
                return 0;
            }
        }
    }

    /** Returns whether the database answers a trivial query. */
    public boolean healthCheck() {
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement("SELECT 1");
                ResultSet resultSet = statement.executeQuery()) {
            return resultSet.next();
        } catch (SQLException _) {
            // Driver messages can echo connection properties or account names.
            logger.debug("Database health check failed");
            return false;
        }
    }

    private int executeUpdate(Connection connection, RegisteredPlayer player) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql.updatePlayer)) {
            bindUpdate(statement, player);
            return statement.executeUpdate();
        }
    }

    private int executeInsert(Connection connection, RegisteredPlayer player) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql.insertPlayer)) {
            bindInsert(statement, player);
            return statement.executeUpdate();
        }
    }

    /**
     * Executes the update-then-insert transaction.
     *
     * @return {@code true} when another writer inserted the same key after our update check
     */
    private boolean executeUpsertTransaction(Connection connection, RegisteredPlayer player) throws SQLException {
        try {
            int updated = executeUpdate(connection, player);
            if (updated > 1) {
                throw new SQLException("AUTH upsert updated multiple rows for " + player.getLowercaseNickname());
            }
            if (updated == 0 && insertLostDuplicateRace(connection, player)) {
                return true;
            }
            connection.commit();
            return false;
        } catch (SQLException e) {
            connection.rollback();
            throw e;
        }
    }

    /**
     * Attempts the insert half of the upsert.
     *
     * @return {@code true} when a concurrent writer inserted the same key first; the
     *         transaction has already been rolled back and recovery must run on a fresh
     *         connection, exactly as before this method was extracted
     */
    private boolean insertLostDuplicateRace(Connection connection, RegisteredPlayer player) throws SQLException {
        try {
            executeInsert(connection, player);
            return false;
        } catch (SQLException e) {
            if (!isDuplicateKeyViolation(e)) {
                throw e;
            }
            // PostgreSQL marks the whole transaction as failed after a unique violation.
            // Roll it back and recover on a fresh connection instead of issuing UPDATE here.
            connection.rollback();
            return true;
        }
    }

    private boolean recoverDuplicateUpsert(RegisteredPlayer player) throws SQLException {
        try (Connection connection = openConnection()) {
            boolean previousAutoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                int recoveredUpdateCount = executeUpdate(connection, player);
                if (recoveredUpdateCount != 1) {
                    throw new SQLException("Failed to recover duplicate-key upsert for "
                            + player.getLowercaseNickname());
                }
                connection.commit();
            } catch (SQLException e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(previousAutoCommit);
            }

            if (logger.isDebugEnabled()) {
                logger.debug("Recovered duplicate-key race during AUTH upsert for {}",
                        player.getLowercaseNickname());
            }
            return true;
        }
    }

    private void bindInsert(PreparedStatement statement, RegisteredPlayer player) throws SQLException {
        statement.setString(1, player.getLowercaseNickname());
        bindCorePlayerFields(statement, player, 2);
    }

    private void bindUpdate(PreparedStatement statement, RegisteredPlayer player) throws SQLException {
        int nextIndex = bindCorePlayerFields(statement, player, 1);
        statement.setString(nextIndex, player.getLowercaseNickname());
    }

    private int bindCorePlayerFields(PreparedStatement statement, RegisteredPlayer player, int startIndex) throws SQLException {
        int idx = startIndex;
        statement.setString(idx++, player.getNickname());
        statement.setString(idx++, player.getHash());
        statement.setString(idx++, player.getIp());
        statement.setString(idx++, player.getLoginIp());
        statement.setString(idx++, player.getUuid());
        statement.setLong(idx++, player.getRegDate());
        statement.setLong(idx++, player.getLoginDate());
        statement.setString(idx++, player.getPremiumUuid());
        statement.setBoolean(idx++, player.isPreserveUuid());
        statement.setString(idx++, player.getTotpToken());
        statement.setLong(idx++, player.getIssuedTime());
        statement.setBoolean(idx++, player.getConflictMode());
        statement.setLong(idx++, player.getConflictTimestamp());
        statement.setString(idx++, player.getOriginalNickname());
        return idx;
    }

    private RegisteredPlayer mapPlayer(ResultSet resultSet) throws SQLException {
        String nickname = resultSet.getString(COL_NICKNAME);
        String storedLowercaseNickname = resultSet.getString(COL_LOWERCASE_NICKNAME);
        if (nickname == null || nickname.isBlank()) {
            throw new SQLException("Invalid nickname stored in database");
        }

        RegisteredPlayer player = new RegisteredPlayer();
        try {
            populatePlayer(player, resultSet, nickname, storedLowercaseNickname);
            return player;
        } catch (IllegalArgumentException e) {
            if (logger.isWarnEnabled()) {
                logger.warn("Invalid AUTH row in database for {}: {}", nickname, e.getMessage());
            }
            if (logger.isDebugEnabled()) {
                logger.debug("Invalid AUTH row failure details for {}", nickname, e);
            }
            throw new SQLException("Invalid AUTH row stored in database for player: " + nickname, e);
        }
    }

    private void populatePlayer(RegisteredPlayer player, ResultSet resultSet, String nickname,
                                String storedLowercaseNickname) throws SQLException {
        player.setNickname(nickname);
        if (storedLowercaseNickname == null || storedLowercaseNickname.isBlank()
                || !storedLowercaseNickname.equals(player.getLowercaseNickname())) {
            throw new IllegalArgumentException("Stored lowercase nickname does not match nickname");
        }
        player.setHash(resultSet.getString(COL_HASH));
        player.setIp(resultSet.getString(COL_IP));
        player.setLoginIp(resultSet.getString(COL_LOGIN_IP));
        player.setUuid(resultSet.getString(COL_UUID));
        player.setRegDate(resultSet.getLong(COL_REG_DATE));
        player.setLoginDate(resultSet.getLong(COL_LOGIN_DATE));
        player.setPremiumUuid(resultSet.getString(COL_PREMIUM_UUID));
        player.setPreserveUuid(resultSet.getBoolean(COL_PRESERVE_UUID));
        player.setTotpToken(resultSet.getString(COL_TOTP_TOKEN));
        player.setIssuedTime(resultSet.getLong(COL_ISSUED_TIME));
    }

    /** Finds every player in conflict mode, or none when a shared LimboAuth table has no conflict columns. */
    public List<RegisteredPlayer> findAllPlayersInConflictMode() throws SQLException {
        try (Connection connection = openConnection();
                PreparedStatement statement = connection.prepareStatement(sql.selectConflicts)) {
            statement.setBoolean(1, true);
            try (ResultSet resultSet = statement.executeQuery()) {
                List<RegisteredPlayer> conflicts = new ArrayList<>();
                while (resultSet.next()) {
                    conflicts.add(mapPlayerWithConflict(resultSet));
                }
                return conflicts;
            }
        } catch (SQLException e) {
            if (isMissingConflictColumnsError(e)) {
                if (logger.isDebugEnabled()) {
                    logger.debug("Conflict columns not available in database (shared LimboAuth?): {}", e.getMessage());
                }
                return List.of();
            }
            if (logger.isErrorEnabled()) {
                logger.error("Failed to query conflict-mode players", e);
            }
            throw e;
        }
    }

    /**
     * Maps ResultSet to RegisteredPlayer including conflict tracking fields.
     */
    private RegisteredPlayer mapPlayerWithConflict(ResultSet resultSet) throws SQLException {
        RegisteredPlayer player = mapPlayer(resultSet);

        // Conflict tracking fields (may not exist in pure LimboAuth databases)
        try {
            player.setConflictMode(resultSet.getBoolean(COL_CONFLICT_MODE));
        } catch (SQLException e) {
            player.setConflictMode(false); // Default if column doesn't exist
        }

        try {
            player.setConflictTimestamp(resultSet.getLong(COL_CONFLICT_TIMESTAMP));
        } catch (SQLException e) {
            player.setConflictTimestamp(0L); // Default if column doesn't exist
        }

        try {
            player.setOriginalNickname(resultSet.getString(COL_ORIGINAL_NICKNAME));
        } catch (SQLException e) {
            player.setOriginalNickname(null); // Default if column doesn't exist
        }

        return player;
    }

    private Connection openConnection() throws SQLException {
        DataSource dataSource = config.getDataSource();
        if (dataSource != null) {
            return dataSource.getConnection();
        }
        String user = config.getUser();
        String password = config.getPassword();
        if (user != null || password != null) {
            return DriverManager.getConnection(config.getJdbcUrl(), user, password);
        }
        return DriverManager.getConnection(config.getJdbcUrl());
    }

    private boolean isDuplicateKeyViolation(SQLException exception) {
        String sqlState = exception.getSQLState();
        if (UNIQUE_VIOLATION_SQLSTATE.equals(sqlState)
                || exception.getErrorCode() == MYSQL_DUPLICATE_KEY_ERROR_CODE) {
            return true;
        }
        String message = exception.getMessage();
        if (message == null) {
            return false;
        }
        String normalizedMessage = message.toLowerCase(Locale.ROOT);
        return normalizedMessage.contains("duplicate")
                || normalizedMessage.contains("unique constraint")
                || normalizedMessage.contains("unique index")
                || normalizedMessage.contains("primary key");
    }

    private boolean isRetryableTransactionFailure(SQLException exception) {
        SQLException current = exception;
        while (current != null) {
            String sqlState = current.getSQLState();
            int errorCode = current.getErrorCode();
            if (SERIALIZATION_FAILURE_SQLSTATE.equals(sqlState)
                    || POSTGRES_DEADLOCK_SQLSTATE.equals(sqlState)
                    || errorCode == MYSQL_LOCK_WAIT_TIMEOUT_ERROR_CODE
                    || errorCode == MYSQL_DEADLOCK_ERROR_CODE) {
                return true;
            }
            current = current.getNextException();
        }
        return false;
    }

    private boolean isMissingConflictColumnsError(SQLException exception) {
        String sqlState = exception.getSQLState();
        if ("42S22".equals(sqlState) || "42122".equals(sqlState)) {
            return true;
        }
        String message = exception.getMessage();
        if (message == null) {
            return false;
        }
        String normalizedMessage = message.toLowerCase(Locale.ROOT);
        return (normalizedMessage.contains("column") || normalizedMessage.contains("field"))
                && (normalizedMessage.contains("conflict_mode")
                || normalizedMessage.contains("conflict_timestamp")
                || normalizedMessage.contains("original_nickname"));
    }
}
