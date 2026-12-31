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

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Handles database schema creation, migration, and index management.
 * Extracted from DatabaseManager for single-responsibility.
 */
class DatabaseMigrationService {

    private static final Logger logger = LoggerFactory.getLogger(DatabaseMigrationService.class);
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");

    private static final String AUTH_TABLE = "AUTH";
    private static final String PREMIUM_UUIDS_TABLE = "PREMIUM_UUIDS";
    private static final String AUDIT_LOG_TABLE = "VELOAUTH_AUDIT_LOG";
    private static final String CREATE_SEQUENCE = "CREATE SEQUENCE ";
    private static final String CREATE_SEQUENCE_IF_NOT_EXISTS = "CREATE SEQUENCE IF NOT EXISTS ";
    private static final String CREATE_TABLE = "CREATE TABLE ";
    private static final String CREATE_TABLE_IF_NOT_EXISTS = "CREATE TABLE IF NOT EXISTS ";
    private static final String COLUMN_UUID = "UUID";
    private static final int H2_DUPLICATE_COLUMN = 42121;
    private static final String UUID_V3_LIKE_PATTERN = "________-____-3%";

    /** AUTH columns that LimboAuth or an older VeloAuth version may not have yet. */
    private enum AddedColumn {
        PREMIUMUUID("VARCHAR(36)"),
        TOTPTOKEN("VARCHAR(32)"),
        ISSUEDTIME("BIGINT DEFAULT 0"),
        CONFLICT_MODE("BOOLEAN DEFAULT FALSE"),
        CONFLICT_TIMESTAMP("BIGINT DEFAULT 0"),
        ORIGINAL_NICKNAME("VARCHAR(16)"),
        PRESERVE_UUID("BOOLEAN DEFAULT FALSE");

        private final String definition;

        AddedColumn(String definition) {
            this.definition = definition;
        }
    }

    private final DatabaseType dbType;

    DatabaseMigrationService(DatabaseConfig config) {
        this.dbType = DatabaseType.fromName(config.getStorageType());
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
        if (dbType != DatabaseType.POSTGRESQL) {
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
        Connection connection = dbConnection.getUnderlyingConnection();
        addMissingColumns(connection);
        AuthHashConstraintMigration.relaxHashNotNullIfNeeded(connection, dbType, logger, DB_MARKER);
        int cleared = clearUnboundNonV3PreserveUuidFlags(connection);
        if (cleared > 0 && logger.isInfoEnabled()) {
            logger.info(DB_MARKER,
                    "Cleared unused PRESERVE_UUID flag on {} AUTH row(s) with a Mojang UUID", cleared);
        }
        int marked = markLegacyPremiumRowsForUuidPreservation(connection);
        return new MigrationResult(marked);
    }

    /**
     * Removes the marker from rows whose Mojang-style UUID may belong to a previous owner of the
     * nickname. A row already bound to a verified player keeps it: that player has been using this
     * backend UUID, and another one would separate them from their inventory and permissions.
     */
    @SuppressWarnings("java:S2077") // Only constant identifiers are put into the text, every value is bound
    private int clearUnboundNonV3PreserveUuidFlags(Connection connection) throws SQLException {
        String preserveUuid = DatabaseType.quoteIdentifier(dbType, AddedColumn.PRESERVE_UUID.name());
        String uuidCol = DatabaseType.quoteIdentifier(dbType, COLUMN_UUID);
        String clearSql = "UPDATE " + DatabaseType.quoteIdentifier(dbType, AUTH_TABLE) + " SET " + preserveUuid + " = ?"
                + " WHERE " + preserveUuid + " = ?"
                + " AND (" + uuidCol + " IS NULL OR " + uuidCol + " NOT LIKE ?)"
                + " AND " + withoutSeparatePremiumUuid();
        try (PreparedStatement update = connection.prepareStatement(clearSql)) {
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
    @SuppressWarnings("java:S2077") // Only constant identifiers are put into the text, every value is bound
    private int markLegacyPremiumRowsForUuidPreservation(Connection connection) throws SQLException {
        String preserveUuid = DatabaseType.quoteIdentifier(dbType, AddedColumn.PRESERVE_UUID.name());
        String hash = DatabaseType.quoteIdentifier(dbType, "HASH");
        String markSql = "UPDATE " + DatabaseType.quoteIdentifier(dbType, AUTH_TABLE) + " SET " + preserveUuid + " = ?"
                + " WHERE (" + hash + " IS NULL OR TRIM(" + hash + ") = ?)"
                + " AND (" + preserveUuid + " IS NULL OR " + preserveUuid + " = ?)"
                + " AND " + DatabaseType.quoteIdentifier(dbType, COLUMN_UUID) + " LIKE ?"
                + " AND " + withoutSeparatePremiumUuid();
        try (PreparedStatement update = connection.prepareStatement(markSql)) {
            update.setBoolean(1, true);
            update.setString(2, "");
            update.setBoolean(3, false);
            update.setString(4, UUID_V3_LIKE_PATTERN);
            update.setString(5, "");
            return update.executeUpdate();
        }
    }

    /** Condition with one empty-string parameter: no verified identity is stored beside AUTH.UUID. */
    private String withoutSeparatePremiumUuid() {
        String premiumUuid = DatabaseType.quoteIdentifier(dbType, AddedColumn.PREMIUMUUID.name());
        return "(" + premiumUuid + " IS NULL OR TRIM(" + premiumUuid + ") = ? OR "
                + premiumUuid + " = " + DatabaseType.quoteIdentifier(dbType, COLUMN_UUID) + ")";
    }

    private void addMissingColumns(Connection connection) throws SQLException {
        Set<String> existing = columnNames(connection, AUTH_TABLE);
        for (AddedColumn column : AddedColumn.values()) {
            if (!existing.contains(column.name())) {
                addColumn(connection, column);
            }
        }
    }

    @SuppressWarnings("java:S2077") // Name and type come only from the AddedColumn constants
    private void addColumn(Connection connection, AddedColumn column) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("ALTER TABLE " + DatabaseType.quoteIdentifier(dbType, AUTH_TABLE)
                    + " ADD COLUMN " + DatabaseType.quoteIdentifier(dbType, column.name())
                    + " " + column.definition);
            logger.info(DB_MARKER, "Added column {} to AUTH table", column);
        } catch (SQLException e) {
            String normalizedMessage = normalizeSqlMessage(e);
            boolean addedByAnotherProxy = e.getErrorCode() == H2_DUPLICATE_COLUMN
                    || normalizedMessage.contains("duplicate column")
                    || normalizedMessage.contains("already exists");
            if (!addedByAnotherProxy) {
                throw e;
            }
            logger.debug(DB_MARKER, "Column {} already exists in AUTH table - skipping", column);
        }
    }

    /** Returns the column names of a table in upper case, or none when the table does not exist. */
    private Set<String> columnNames(Connection connection, String tableName) throws SQLException {
        Set<String> names = new HashSet<>();
        TableMetadata table = tableMetadata(connection, tableName);
        if (table.resolvedName() == null) {
            return names;
        }
        try (ResultSet columns = table.metaData().getColumns(
                table.scope().catalog(), table.scope().schema(), table.resolvedName(), null)) {
            while (columns.next()) {
                names.add(columns.getString("COLUMN_NAME").toUpperCase(Locale.ROOT));
            }
        }
        return names;
    }

    private String findTableName(DatabaseMetaData metaData, MetadataScope scope,
                                 String tableName) throws SQLException {
        try (ResultSet tables = metaData.getTables(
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

    private MetadataScope metadataScope(Connection connection) throws SQLException {
        return new MetadataScope(connection.getCatalog(), connection.getSchema());
    }

    private void createIndexesIfNotExists(ConnectionSource connectionSource) {
        createIndexIfMissing(connectionSource, AUTH_TABLE, "idx_auth_ip", "IP");
        createIndexIfMissing(connectionSource, AUTH_TABLE, "idx_auth_uuid", "UUID");
        createIndexIfMissing(connectionSource, AUTH_TABLE, "idx_auth_logindate", "LOGINDATE");
        createIndexIfMissing(connectionSource, AUTH_TABLE, "idx_auth_regdate", "REGDATE");
        createIndexIfMissing(connectionSource, PREMIUM_UUIDS_TABLE, "idx_premium_uuids_nickname", "NICKNAME");
        createIndexIfMissing(connectionSource, PREMIUM_UUIDS_TABLE, "idx_premium_uuids_last_seen", "LAST_SEEN");
        createIndexIfMissing(connectionSource, AUTH_TABLE, "idx_auth_premiumuuid", AddedColumn.PREMIUMUUID.name());
        createIndexIfMissing(connectionSource, AUDIT_LOG_TABLE, "idx_audit_player", "PLAYER_LOWERCASE");
        createIndexIfMissing(connectionSource, AUDIT_LOG_TABLE, "idx_audit_timestamp", "TIMESTAMP");
    }

    private void createIndexIfMissing(ConnectionSource connectionSource, String tableName,
                                      String indexName, String columnName) {
        String sql = "CREATE INDEX " + indexName + " ON " + DatabaseType.quoteIdentifier(dbType, tableName)
                + " (" + DatabaseType.quoteIdentifier(dbType, columnName) + ")";
        if (connectionSource == null) {
            return;
        }
        DatabaseConnection connection = null;
        try {
            connection = connectionSource.getReadWriteConnection(null);
            Connection underlyingConnection = connection.getUnderlyingConnection();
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

    private boolean indexExists(Connection connection, String tableName, String indexName) throws SQLException {
        TableMetadata metadata = tableMetadata(connection, tableName);
        return metadata.resolvedName() != null
                && indexExists(metadata.metaData(), metadata.scope(), metadata.resolvedName(), indexName);
    }

    private TableMetadata tableMetadata(Connection connection, String tableName) throws SQLException {
        DatabaseMetaData metaData = connection.getMetaData();
        MetadataScope scope = metadataScope(connection);
        return new TableMetadata(metaData, scope, findTableName(metaData, scope, tableName));
    }

    private boolean indexExists(DatabaseMetaData metaData, MetadataScope scope,
                                String tableName, String indexName) throws SQLException {
        try (ResultSet indexes = metaData.getIndexInfo(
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

    private String normalizeSqlMessage(SQLException e) {
        String message = e.getMessage();
        return message == null ? "" : message.toLowerCase(Locale.ROOT);
    }

    record MigrationResult(int legacyUuidRowsMarked) {
    }

    private record MetadataScope(String catalog, String schema) {
    }

    private record TableMetadata(DatabaseMetaData metaData, MetadataScope scope, String resolvedName) {
    }
}
