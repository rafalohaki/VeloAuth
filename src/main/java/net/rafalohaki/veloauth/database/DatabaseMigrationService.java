package net.rafalohaki.veloauth.database;

import com.j256.ormlite.support.ConnectionSource;
import com.j256.ormlite.support.DatabaseConnection;
import com.j256.ormlite.table.TableUtils;
import net.rafalohaki.veloauth.model.AuditLogEntry;
import net.rafalohaki.veloauth.model.PremiumUuid;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.model.SchemaVersion;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.sql.SQLException;
import java.util.List;
import java.util.Locale;

/**
 * Handles database schema creation, migration, and index management.
 * Extracted from DatabaseManager for single-responsibility.
 */
class DatabaseMigrationService {

    private static final Logger logger = LoggerFactory.getLogger(DatabaseMigrationService.class);
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");

    private static final String ALTER_TABLE = "ALTER TABLE ";
    private static final String ADD_COLUMN = " ADD COLUMN ";
    private static final String AUTH_TABLE = "AUTH";
    private static final String PREMIUM_UUIDS_TABLE = "PREMIUM_UUIDS";
    private static final String AUDIT_LOG_TABLE = "VELOAUTH_AUDIT_LOG";
    private static final String CREATE_SEQUENCE = "CREATE SEQUENCE ";
    private static final String CREATE_SEQUENCE_IF_NOT_EXISTS = "CREATE SEQUENCE IF NOT EXISTS ";
    private static final String CREATE_TABLE = "CREATE TABLE ";
    private static final String CREATE_TABLE_IF_NOT_EXISTS = "CREATE TABLE IF NOT EXISTS ";
    private static final String COLUMN_PREMIUM_UUID = "PREMIUMUUID";
    private static final String COLUMN_PRESERVE_UUID = "PRESERVE_UUID";
    private static final String COLUMN_UUID = "UUID";
    private static final String UUID_V3_LIKE_PATTERN = "________-____-3%";

    private final DatabaseConfig config;

    DatabaseMigrationService(DatabaseConfig config) {
        this.config = config;
    }

    /**
     * Creates tables if they don't exist and migrates schema for limboauth compatibility.
     */
    public MigrationResult createTablesAndMigrate(ConnectionSource connectionSource, String createTablesMsg,
                                                   String tablesCreatedMsg) throws SQLException {
        if (logger.isDebugEnabled()) {
            logger.debug(createTablesMsg);
        }

        createTablesQuietly(connectionSource);

        MigrationResult migrationResult = migrateAuthTableForLimboauth(connectionSource);
        createIndexesIfNotExists(connectionSource);

        if (logger.isDebugEnabled()) {
            logger.debug(tablesCreatedMsg);
        }
        return migrationResult;
    }

    /**
     * Creates tables using ORMLite's createTableIfNotExists, suppressing ORMLite's
     * verbose INFO logging ("creating table 'AUTH'", SQL statements) which fires
     * on every startup even when tables already exist.
     *
     * Uses ORMLite's own Logger API since Velocity runs Log4j2 which ignores JUL setLevel calls.
     */
    private void createTablesQuietly(ConnectionSource connectionSource) throws SQLException {
        try {
            // Suppress ORMLite's internal INFO logs during table creation check
            com.j256.ormlite.logger.Logger.setGlobalLogLevel(com.j256.ormlite.logger.Level.WARNING);

            TableUtils.createTableIfNotExists(connectionSource, RegisteredPlayer.class);
            TableUtils.createTableIfNotExists(connectionSource, PremiumUuid.class);
            TableUtils.createTableIfNotExists(connectionSource, SchemaVersion.class);
            createAuditLogTableIfMissing(connectionSource);

            if (logger.isDebugEnabled()) {
                logger.debug(DB_MARKER, "Tables verified (CREATE TABLE IF NOT EXISTS)");
            }
        } finally {
            // Reset to default (null = no global override, use per-logger levels)
            com.j256.ormlite.logger.Logger.setGlobalLogLevel(null);
        }
    }

    private void createAuditLogTableIfMissing(ConnectionSource connectionSource) throws SQLException {
        if (DatabaseType.fromName(config.getStorageType()) != DatabaseType.POSTGRESQL) {
            TableUtils.createTableIfNotExists(connectionSource, AuditLogEntry.class);
            return;
        }
        createPostgresAuditLogTableIfMissing(connectionSource);
    }

    private void createPostgresAuditLogTableIfMissing(ConnectionSource connectionSource) throws SQLException {
        DatabaseConnection connection = connectionSource.getReadWriteConnection(AUDIT_LOG_TABLE);
        try {
            List<String> statements = TableUtils.getCreateTableStatements(connectionSource, AuditLogEntry.class);
            for (String statement : statements) {
                connection.executeStatement(
                        postgresCreateStatementIfNotExists(statement),
                        DatabaseConnection.DEFAULT_RESULT_FLAGS);
            }
            if (logger.isDebugEnabled()) {
                logger.debug(DB_MARKER, "PostgreSQL audit log table verified with idempotent sequence creation");
            }
        } finally {
            connectionSource.releaseConnection(connection);
        }
    }

    static String postgresCreateStatementIfNotExists(String statement) {
        if (statement.startsWith(CREATE_SEQUENCE)
                && !statement.startsWith(CREATE_SEQUENCE_IF_NOT_EXISTS)) {
            return CREATE_SEQUENCE_IF_NOT_EXISTS + statement.substring(CREATE_SEQUENCE.length());
        }
        if (statement.startsWith(CREATE_TABLE)
                && !statement.startsWith(CREATE_TABLE_IF_NOT_EXISTS)) {
            return CREATE_TABLE_IF_NOT_EXISTS + statement.substring(CREATE_TABLE.length());
        }
        return statement;
    }

    private MigrationResult migrateAuthTableForLimboauth(ConnectionSource connectionSource) throws SQLException {
        DatabaseConnection dbConnection = connectionSource.getReadWriteConnection(null);
        try {
            return performColumnMigration(dbConnection);
        } finally {
            connectionSource.releaseConnection(dbConnection);
        }
    }

    private MigrationResult performColumnMigration(DatabaseConnection dbConnection) throws SQLException {
        java.sql.Connection connection = dbConnection.getUnderlyingConnection();
        ColumnMigrationResult migrationResult = checkExistingColumns(connection);
        DatabaseType dbType = DatabaseType.fromName(config.getStorageType());
        String quote = identifierQuote(dbType);

        addMissingColumns(connection, migrationResult, quote);
        AuthHashConstraintMigration.relaxHashNotNullIfNeeded(connection, dbType, logger, DB_MARKER);
        int cleared = clearUnboundNonV3PreserveUuidFlags(connection, quote);
        if (cleared > 0 && logger.isInfoEnabled()) {
            logger.info(DB_MARKER,
                    "Cleared unused PRESERVE_UUID flag on {} AUTH row(s) with a Mojang UUID", cleared);
        }
        int marked = markLegacyPremiumRowsForUuidPreservation(connection, quote);
        logMigrationComplete(migrationResult);
        return new MigrationResult(marked);
    }

    /**
     * Removes the marker from rows whose Mojang-style UUID may belong to a previous owner of the
     * nickname. A row already bound to a verified player keeps it: that player has been using this
     * backend UUID, and another one would separate them from their inventory and permissions.
     */
    // Safe: every interpolated fragment is a compile-time constant identifier passed through
    // quoteIdentifier for the active dialect; all row values are bound via '?' placeholders.
    @SuppressWarnings("java:S2077")
    private int clearUnboundNonV3PreserveUuidFlags(java.sql.Connection connection, String quote)
            throws SQLException {
        String preserveUuid = quoteIdentifier(quote, COLUMN_PRESERVE_UUID);
        String uuidCol = quoteIdentifier(quote, COLUMN_UUID);
        String clearSql = "UPDATE " + quoteIdentifier(quote, AUTH_TABLE) + " SET " + preserveUuid + " = ?"
                + " WHERE " + preserveUuid + " = ?"
                + " AND (" + uuidCol + " IS NULL OR " + uuidCol + " NOT LIKE ?)"
                + " AND " + withoutSeparatePremiumUuid(quote);
        try (java.sql.PreparedStatement update = connection.prepareStatement(clearSql)) {
            update.setBoolean(1, false);
            update.setBoolean(2, true);
            update.setString(3, UUID_V3_LIKE_PATTERN);
            update.setString(4, "");
            return update.executeUpdate();
        }
    }

    /**
     * Marks passwordless rows that still carry an offline (v3) UUID, so the player keeps it after
     * Mojang verification. Mojang (v4) UUIDs are never marked: with a recycled nickname the new
     * owner would inherit the previous owner's backend identity.
     *
     * <p>One statement, so a row that another proxy replaces at the same moment is not marked.
     */
    // Safe: every interpolated fragment is a compile-time constant identifier passed through
    // quoteIdentifier for the active dialect; all row values are bound via '?' placeholders.
    @SuppressWarnings("java:S2077")
    private int markLegacyPremiumRowsForUuidPreservation(java.sql.Connection connection, String quote)
            throws SQLException {
        String preserveUuid = quoteIdentifier(quote, COLUMN_PRESERVE_UUID);
        String hash = quoteIdentifier(quote, "HASH");
        String markSql = "UPDATE " + quoteIdentifier(quote, AUTH_TABLE) + " SET " + preserveUuid + " = ?"
                + " WHERE (" + hash + " IS NULL OR TRIM(" + hash + ") = ?)"
                + " AND (" + preserveUuid + " IS NULL OR " + preserveUuid + " = ?)"
                + " AND " + quoteIdentifier(quote, COLUMN_UUID) + " LIKE ?"
                + " AND " + withoutSeparatePremiumUuid(quote);
        try (java.sql.PreparedStatement update = connection.prepareStatement(markSql)) {
            update.setBoolean(1, true);
            update.setString(2, "");
            update.setBoolean(3, false);
            update.setString(4, UUID_V3_LIKE_PATTERN);
            update.setString(5, "");
            return update.executeUpdate();
        }
    }

    /** Condition with one empty-string parameter: no verified identity is stored beside AUTH.UUID. */
    private String withoutSeparatePremiumUuid(String quote) {
        String premiumUuid = quoteIdentifier(quote, COLUMN_PREMIUM_UUID);
        return "(" + premiumUuid + " IS NULL OR TRIM(" + premiumUuid + ") = ? OR "
                + premiumUuid + " = " + quoteIdentifier(quote, COLUMN_UUID) + ")";
    }

    private ColumnMigrationResult checkExistingColumns(java.sql.Connection connection) throws SQLException {
        boolean hasPremiumUuid = columnExists(connection, AUTH_TABLE, COLUMN_PREMIUM_UUID);
        boolean hasTotpToken = columnExists(connection, AUTH_TABLE, "TOTPTOKEN");
        boolean hasIssuedTime = columnExists(connection, AUTH_TABLE, "ISSUEDTIME");
        boolean hasConflictMode = columnExists(connection, AUTH_TABLE, "CONFLICT_MODE");
        boolean hasConflictTimestamp = columnExists(connection, AUTH_TABLE, "CONFLICT_TIMESTAMP");
        boolean hasOriginalNickname = columnExists(connection, AUTH_TABLE, "ORIGINAL_NICKNAME");
        boolean hasPreserveUuid = columnExists(connection, AUTH_TABLE, COLUMN_PRESERVE_UUID);
        return new ColumnMigrationResult(hasPremiumUuid, hasTotpToken, hasIssuedTime, hasConflictMode,
                hasConflictTimestamp, hasOriginalNickname, hasPreserveUuid);
    }

    private void addMissingColumns(java.sql.Connection connection, ColumnMigrationResult result, String quote) throws SQLException {
        addColumnIfMissing(connection, quote, result.hasPremiumUuid, COLUMN_PREMIUM_UUID, "VARCHAR(36)");
        addColumnIfMissing(connection, quote, result.hasTotpToken, "TOTPTOKEN", "VARCHAR(32)");
        addColumnIfMissing(connection, quote, result.hasIssuedTime, "ISSUEDTIME", "BIGINT DEFAULT 0");
        addColumnIfMissing(connection, quote, result.hasConflictMode, "CONFLICT_MODE", "BOOLEAN DEFAULT FALSE");
        addColumnIfMissing(connection, quote, result.hasConflictTimestamp, "CONFLICT_TIMESTAMP", "BIGINT DEFAULT 0");
        addColumnIfMissing(connection, quote, result.hasOriginalNickname, "ORIGINAL_NICKNAME", "VARCHAR(16)");
        addColumnIfMissing(connection, quote, result.hasPreserveUuid, COLUMN_PRESERVE_UUID, "BOOLEAN DEFAULT FALSE");
    }

    private void addColumnIfMissing(java.sql.Connection connection, String quote, boolean alreadyPresent,
                                    String columnName, String columnDefinition) throws SQLException {
        if (alreadyPresent) {
            return;
        }
        addColumn(connection, quote, columnName, columnDefinition, "Added column " + columnName + " to AUTH table");
    }

    private void addColumn(java.sql.Connection connection, String quote, String columnName, String columnDefinition, String logMessage) throws SQLException {
        String sql = ALTER_TABLE + quote + AUTH_TABLE + quote + ADD_COLUMN + quote + columnName + quote + " " + columnDefinition;
        try {
            executeAlterTable(connection, sql);
            if (logger.isInfoEnabled()) {
                logger.info(DB_MARKER, logMessage);
            }
        } catch (SQLException e) {
            String normalizedMessage = normalizeSqlMessage(e);
            if (e.getErrorCode() == 42121
                    || normalizedMessage.contains("duplicate column")
                    || normalizedMessage.contains("already exists")) {
                if (logger.isDebugEnabled()) {
                    logger.debug(DB_MARKER, "Column {} already exists in table {} - skipping (expected behavior)",
                              columnName, AUTH_TABLE);
                }
            } else {
                throw e;
            }
        }
    }

    private void logMigrationComplete(ColumnMigrationResult result) {
        if (logger.isDebugEnabled() && result.hasMissingColumns()) {
            logger.debug(DB_MARKER, "AUTH schema migration for limboauth completed");
        }
    }

    @SuppressWarnings("java:S2077")
    private void executeAlterTable(java.sql.Connection connection, String sql) throws SQLException {
        try (java.sql.Statement stmt = connection.createStatement()) {
            stmt.execute(sql);
        }
    }

    private boolean columnExists(java.sql.Connection connection, String tableName, String columnName) throws SQLException {
        TableMetadata metadata = tableMetadata(connection, tableName);
        if (metadata.resolvedName() == null) {
            return false;
        }

        try (java.sql.ResultSet columns = metadata.metaData().getColumns(
                metadata.scope().catalog(), metadata.scope().schema(), metadata.resolvedName(), null)) {
            while (columns.next()) {
                String existingColumn = columns.getString("COLUMN_NAME");
                if (existingColumn != null && existingColumn.equalsIgnoreCase(columnName)) {
                    if (logger.isDebugEnabled()) {
                        logger.debug(DB_MARKER, "Column {} exists in table {} (found as: {})",
                                   columnName, tableName, existingColumn);
                    }
                    return true;
                }
            }
        }

        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "Column {} does not exist in table {}", columnName, tableName);
        }
        return false;
    }

    private String findTableName(java.sql.DatabaseMetaData metaData, MetadataScope scope,
                                 String tableName) throws SQLException {
        try (java.sql.ResultSet tables = metaData.getTables(
                scope.catalog(), scope.schema(), null, null)) {
            while (tables.next()) {
                String existingTable = tables.getString("TABLE_NAME");
                if (existingTable != null && existingTable.equalsIgnoreCase(tableName)) {
                    return existingTable;
                }
            }
        }
        return null;
    }

    private MetadataScope metadataScope(java.sql.Connection connection) throws SQLException {
        return new MetadataScope(connection.getCatalog(), connection.getSchema());
    }

    private void createIndexesIfNotExists(ConnectionSource connectionSource) {
        DatabaseType dbType = DatabaseType.fromName(config.getStorageType());
        String quote = identifierQuote(dbType);
        createIndexIfMissing(connectionSource, quote, AUTH_TABLE, "idx_auth_ip", "IP");
        createIndexIfMissing(connectionSource, quote, AUTH_TABLE, "idx_auth_uuid", "UUID");
        createIndexIfMissing(connectionSource, quote, AUTH_TABLE, "idx_auth_logindate", "LOGINDATE");
        createIndexIfMissing(connectionSource, quote, AUTH_TABLE, "idx_auth_regdate", "REGDATE");
        createIndexIfMissing(connectionSource, quote, PREMIUM_UUIDS_TABLE, "idx_premium_uuids_nickname", "NICKNAME");
        createIndexIfMissing(connectionSource, quote, PREMIUM_UUIDS_TABLE, "idx_premium_uuids_last_seen", "LAST_SEEN");
        createIndexIfMissing(connectionSource, quote, AUTH_TABLE, "idx_auth_premiumuuid", COLUMN_PREMIUM_UUID);
        createIndexIfMissing(connectionSource, quote, AUDIT_LOG_TABLE, "idx_audit_player", "PLAYER_LOWERCASE");
        createIndexIfMissing(connectionSource, quote, AUDIT_LOG_TABLE, "idx_audit_timestamp", "TIMESTAMP");
    }

    private String buildCreateIndexSql(String quote, String indexName, String tableName, String columnName) {
        return "CREATE INDEX " + indexName + " ON " + quoteIdentifier(quote, tableName)
                + " (" + quoteIdentifier(quote, columnName) + ")";
    }

    private String quoteIdentifier(String quote, String identifier) {
        return quote + identifier + quote;
    }

    private void createIndexIfMissing(ConnectionSource connectionSource, String quote, String tableName,
                                      String indexName, String columnName) {
        String sql = buildCreateIndexSql(quote, indexName, tableName, columnName);
        if (connectionSource == null) {
            return;
        }
        DatabaseConnection connection = null;
        try {
            connection = connectionSource.getReadWriteConnection(null);
            java.sql.Connection underlyingConnection = connection.getUnderlyingConnection();
            if (indexExists(underlyingConnection, tableName, indexName)) {
                if (logger.isDebugEnabled()) {
                    logger.debug(DB_MARKER, "Index {} already exists on table {}", indexName, tableName);
                }
                return;
            }
            connection.executeStatement(sql, DatabaseConnection.DEFAULT_RESULT_FLAGS);
        } catch (SQLException e) {
            logIndexFailure(e, sql);
        } finally {
            releaseIndexConnection(connectionSource, connection);
        }
    }

    private void logIndexFailure(SQLException e, String sql) {
        String normalizedMessage = normalizeSqlMessage(e);
        if (normalizedMessage.contains("already exists") || normalizedMessage.contains("duplicate")) {
            logger.debug(DB_MARKER, "Index already exists: {}", e.getMessage());
        } else {
            logger.error(DB_MARKER, "Index creation FAILED (not a duplicate): {}", sql, e);
        }
    }

    private void releaseIndexConnection(ConnectionSource connectionSource, DatabaseConnection connection) {
        if (connection == null) {
            return;
        }
        try {
            connectionSource.releaseConnection(connection);
        } catch (SQLException e) {
            logger.error(DB_MARKER, "Failed to release connection after index creation", e);
        }
    }

    private boolean indexExists(java.sql.Connection connection, String tableName, String indexName) throws SQLException {
        TableMetadata metadata = tableMetadata(connection, tableName);
        return metadata.resolvedName() != null
                && indexExists(metadata.metaData(), metadata.scope(), metadata.resolvedName(), indexName);
    }

    private TableMetadata tableMetadata(java.sql.Connection connection, String tableName) throws SQLException {
        java.sql.DatabaseMetaData metaData = connection.getMetaData();
        MetadataScope scope = metadataScope(connection);
        return new TableMetadata(metaData, scope, findTableName(metaData, scope, tableName));
    }

    private boolean indexExists(java.sql.DatabaseMetaData metaData, MetadataScope scope,
                                String tableName, String indexName) throws SQLException {
        try (java.sql.ResultSet indexes = metaData.getIndexInfo(
                scope.catalog(), scope.schema(), tableName, false, false)) {
            while (indexes.next()) {
                String existingIndex = indexes.getString("INDEX_NAME");
                if (existingIndex != null && existingIndex.equalsIgnoreCase(indexName)) {
                    return true;
                }
            }
        }
        return false;
    }

    private String identifierQuote(DatabaseType dbType) {
        return dbType == DatabaseType.POSTGRESQL ? "\"" : "`";
    }

    private String normalizeSqlMessage(SQLException e) {
        String message = e.getMessage();
        return message == null ? "" : message.toLowerCase(Locale.ROOT);
    }

    private record ColumnMigrationResult(boolean hasPremiumUuid, boolean hasTotpToken, boolean hasIssuedTime,
                                         boolean hasConflictMode, boolean hasConflictTimestamp,
                                         boolean hasOriginalNickname, boolean hasPreserveUuid) {

        boolean hasMissingColumns() {
            return !hasPremiumUuid || !hasTotpToken || !hasIssuedTime
                    || !hasConflictMode || !hasConflictTimestamp || !hasOriginalNickname
                    || !hasPreserveUuid;
        }
    }

    record MigrationResult(int legacyUuidRowsMarked) {
    }

    private record MetadataScope(String catalog, String schema) {
    }

    private record TableMetadata(java.sql.DatabaseMetaData metaData, MetadataScope scope, String resolvedName) {
    }
}
