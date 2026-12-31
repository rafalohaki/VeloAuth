package net.rafalohaki.veloauth.database;

import org.slf4j.Logger;
import org.slf4j.Marker;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * Relaxes LimboAuth's {@code AUTH.HASH NOT NULL} constraint so VeloAuth can persist
 * {@code NULL} password hashes for premium accounts across H2, SQLite, MySQL, and PostgreSQL.
 *
 * <p>LimboAuth declares {@code @DatabaseField(canBeNull = false, columnName = "HASH")} with an
 * empty-string default, whereas VeloAuth normalizes blank hashes to {@code NULL}. Without
 * relaxing this constraint, updating or inserting premium rows fails with a {@code NOT NULL}
 * violation.
 */
final class AuthHashConstraintMigration {

    private static final String AUTH_TABLE = "AUTH";
    private static final String HASH_COLUMN = "HASH";
    private static final String SQLITE_TEMP_TABLE = "AUTH_VELOAUTH_MIGRATION_TMP";

    private record SqliteColumn(String name, String type, boolean notNull, String defaultValue, int primaryKeyOrder) {
    }

    private AuthHashConstraintMigration() {
    }

    static boolean relaxHashNotNullIfNeeded(
            Connection connection, DatabaseType dbType, Logger logger, Marker dbMarker) throws SQLException {
        if (dbType == null) {
            return false;
        }
        if (dbType == DatabaseType.SQLITE) {
            return relaxSqliteHashNotNull(connection, logger, dbMarker);
        }
        return relaxStandardDialectHashNotNull(connection, dbType, logger, dbMarker);
    }

    private static boolean relaxStandardDialectHashNotNull(
            Connection connection, DatabaseType dbType, Logger logger, Marker dbMarker) throws SQLException {
        DatabaseMetaData metaData = connection.getMetaData();
        String catalog = connection.getCatalog();
        String schema = connection.getSchema();
        String resolvedTable = findTableName(metaData, catalog, schema, AUTH_TABLE);
        if (resolvedTable == null) {
            return false;
        }
        ColumnNullability info = inspectHashColumn(metaData, catalog, schema, resolvedTable);
        if (info == null || !info.notNull()) {
            return false;
        }
        String alterSql = buildAlterHashNullableSql(dbType, resolvedTable, info);
        executeStatement(connection, alterSql);
        logger.info(dbMarker,
                "Relaxed legacy LimboAuth NOT NULL constraint on AUTH.HASH ({})", dbType.getName());
        return true;
    }

    private static ColumnNullability inspectHashColumn(
            DatabaseMetaData metaData, String catalog, String schema, String tableName) throws SQLException {
        try (ResultSet columns = metaData.getColumns(catalog, schema, tableName, null)) {
            while (columns.next()) {
                String columnName = columns.getString("COLUMN_NAME");
                if (HASH_COLUMN.equalsIgnoreCase(columnName)) {
                    int nullable = columns.getInt("NULLABLE");
                    String isNullable = columns.getString("IS_NULLABLE");
                    boolean isNotNull = nullable == DatabaseMetaData.columnNoNulls
                            || "NO".equalsIgnoreCase(isNullable);
                    String typeName = columns.getString("TYPE_NAME");
                    int columnSize = columns.getInt("COLUMN_SIZE");
                    return new ColumnNullability(columnName, isNotNull, typeName, columnSize);
                }
            }
        }
        return null;
    }

    private static String buildAlterHashNullableSql(
            DatabaseType dbType, String tableName, ColumnNullability info) {
        String table = "ALTER TABLE " + DatabaseType.quoteIdentifier(dbType, tableName);
        String column = DatabaseType.quoteIdentifier(dbType, info.columnName());
        return switch (dbType) {
            case H2 -> table + " ALTER COLUMN " + column + " SET NULL";
            case POSTGRESQL -> table + " ALTER COLUMN " + column + " DROP NOT NULL";
            case MYSQL -> table + " MODIFY COLUMN " + column + " " + mysqlNullableHashType(info) + " NULL";
            case SQLITE -> throw new IllegalStateException("SQLite handled via table rebuild");
        };
    }

    private static String mysqlNullableHashType(ColumnNullability info) {
        String type = info.typeName() == null ? "" : info.typeName().trim().toUpperCase(Locale.ROOT);
        if ("TEXT".equals(type) || "MEDIUMTEXT".equals(type) || "LONGTEXT".equals(type) || "TINYTEXT".equals(type)) {
            return type;
        }
        int length = Math.max(255, info.columnSize());
        return "VARCHAR(" + length + ")";
    }

    private static boolean relaxSqliteHashNotNull(
            Connection connection, Logger logger, Marker dbMarker) throws SQLException {
        List<SqliteColumn> columns = readSqliteColumns(connection);
        if (!hasNotNullHashColumn(columns)) {
            return false;
        }
        long expectedRows = countRows(connection, "`AUTH`");
        boolean previousAutoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            rebuildSqliteAuthTable(connection, columns, expectedRows);
            connection.commit();
            logger.info(dbMarker,
                    "Relaxed legacy LimboAuth NOT NULL constraint on SQLite AUTH.HASH ({} row(s) preserved)",
                    expectedRows);
            return true;
        } catch (SQLException e) {
            rollbackQuietly(connection);
            throw e;
        } finally {
            restoreAutoCommitQuietly(connection, previousAutoCommit);
        }
    }

    private static void rebuildSqliteAuthTable(
            Connection connection, List<SqliteColumn> columns, long expectedRows) throws SQLException {
        executeStatement(connection, "DROP TABLE IF EXISTS `" + SQLITE_TEMP_TABLE + "`");
        executeStatement(connection, buildSqliteCreateTableSql(columns));
        String columnList = sqliteColumnList(columns);
        executeStatement(connection,
                "INSERT INTO `" + SQLITE_TEMP_TABLE + "` (" + columnList + ") SELECT "
                        + columnList + " FROM `AUTH`");
        long copiedRows = countRows(connection, "`" + SQLITE_TEMP_TABLE + "`");
        if (copiedRows != expectedRows) {
            throw new SQLException("SQLite AUTH rebuild row count mismatch: expected "
                    + expectedRows + ", copied " + copiedRows);
        }
        List<String> dependentObjects = readSqliteIndexesAndTriggers(connection);
        executeStatement(connection, "DROP TABLE `AUTH`");
        executeStatement(connection, "ALTER TABLE `" + SQLITE_TEMP_TABLE + "` RENAME TO `AUTH`");
        for (String createSql : dependentObjects) {
            executeStatement(connection, createSql);
        }
    }

    /** Dropping a SQLite table also drops its indexes and triggers, including ones added by the server owner. */
    private static List<String> readSqliteIndexesAndTriggers(Connection connection) throws SQLException {
        List<String> statements = new ArrayList<>();
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT sql FROM sqlite_master "
                     + "WHERE type IN ('index', 'trigger') AND UPPER(tbl_name) = 'AUTH' AND sql IS NOT NULL")) {
            while (rs.next()) {
                statements.add(rs.getString(1));
            }
        }
        return statements;
    }

    private static List<SqliteColumn> readSqliteColumns(Connection connection) throws SQLException {
        List<SqliteColumn> columns = new ArrayList<>();
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info('AUTH')")) {
            while (rs.next()) {
                columns.add(new SqliteColumn(
                        rs.getString("name"),
                        rs.getString("type"),
                        rs.getInt("notnull") != 0,
                        rs.getString("dflt_value"),
                        rs.getInt("pk")));
            }
        }
        return columns;
    }

    private static boolean hasNotNullHashColumn(List<SqliteColumn> columns) {
        for (SqliteColumn column : columns) {
            if (HASH_COLUMN.equalsIgnoreCase(column.name())) {
                return column.notNull();
            }
        }
        return false;
    }

    private static String buildSqliteCreateTableSql(List<SqliteColumn> columns) {
        List<SqliteColumn> primaryKeys = columns.stream()
                .filter(column -> column.primaryKeyOrder() > 0)
                .sorted(Comparator.comparingInt(SqliteColumn::primaryKeyOrder))
                .toList();
        boolean inlineSinglePk = primaryKeys.size() == 1;
        String definitions = columns.stream()
                .map(column -> sqliteColumnDefinition(column, inlineSinglePk))
                .collect(Collectors.joining(", "));
        String compositeKey = primaryKeys.size() > 1
                ? ", PRIMARY KEY (" + sqliteColumnList(primaryKeys) + ")"
                : "";
        return "CREATE TABLE `" + SQLITE_TEMP_TABLE + "` (" + definitions + compositeKey + ")";
    }

    private static String sqliteColumnDefinition(SqliteColumn column, boolean inlineSinglePk) {
        StringBuilder sql = new StringBuilder(DatabaseType.quoteIdentifier(DatabaseType.SQLITE, column.name()));
        if (column.type() != null && !column.type().isBlank()) {
            sql.append(' ').append(column.type());
        }
        if (inlineSinglePk && column.primaryKeyOrder() == 1) {
            sql.append(" PRIMARY KEY");
        }
        if (column.notNull() && !HASH_COLUMN.equalsIgnoreCase(column.name())) {
            sql.append(" NOT NULL");
        }
        if (column.defaultValue() != null) {
            sql.append(" DEFAULT ").append(column.defaultValue());
        }
        return sql.toString();
    }

    private static String sqliteColumnList(List<SqliteColumn> columns) {
        return columns.stream()
                .map(column -> DatabaseType.quoteIdentifier(DatabaseType.SQLITE, column.name()))
                .collect(Collectors.joining(", "));
    }

    @SuppressWarnings("java:S2077") // Internal constant table identifier
    private static long countRows(Connection connection, String quotedTable) throws SQLException {
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM " + quotedTable)) { // nosemgrep - constant table name
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    @SuppressWarnings("java:S2077") // DDL built exclusively from verified metadata and compile-time constants
    private static void executeStatement(Connection connection, String sql) throws SQLException {
        try (Statement stmt = connection.createStatement()) {
            stmt.execute(sql); // nosemgrep - built only from quoted schema metadata, DDL cannot bind names
        }
    }

    private static String findTableName(
            DatabaseMetaData metaData, String catalog, String schema, String targetName) throws SQLException {
        try (ResultSet tables = metaData.getTables(catalog, schema, null, new String[]{"TABLE"})) {
            while (tables.next()) {
                String name = tables.getString("TABLE_NAME");
                if (name != null && name.equalsIgnoreCase(targetName)) {
                    return name;
                }
            }
        }
        return null;
    }

    private static void rollbackQuietly(Connection connection) {
        try {
            connection.rollback();
        } catch (SQLException _) {
            // Preserve primary migration failure.
        }
    }

    private static void restoreAutoCommitQuietly(Connection connection, boolean previousAutoCommit) {
        try {
            connection.setAutoCommit(previousAutoCommit);
        } catch (SQLException _) {
            // Best-effort restore.
        }
    }

    private record ColumnNullability(String columnName, boolean notNull, String typeName, int columnSize) {
    }
}
