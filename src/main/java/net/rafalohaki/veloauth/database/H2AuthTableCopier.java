package net.rafalohaki.veloauth.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Copies the account table of a legacy H2 database into a new VeloAuth table. Known columns are
 * matched by name in any order, unknown ones are skipped, and dates kept as SQL timestamps by old
 * versions become epoch milliseconds.
 */
final class H2AuthTableCopier {

    private static final Logger logger = LoggerFactory.getLogger(H2AuthTableCopier.class);
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");
    private static final int BATCH_SIZE = 500;
    private static final String SHORT_TEXT = "VARCHAR(255)";
    private static final String LONG_TEXT = "VARCHAR";
    private static final String NUMBER = "BIGINT";
    private static final String FLAG = "BOOLEAN";

    private enum ColumnKind {
        STRING,
        NULLABLE_BLANK_STRING,
        LONG,
        BOOLEAN
    }

    private enum AuthColumn {
        LOWERCASENICKNAME(SHORT_TEXT + " NOT NULL PRIMARY KEY", ColumnKind.STRING),
        NICKNAME(SHORT_TEXT + " NOT NULL", ColumnKind.STRING),
        HASH(LONG_TEXT, ColumnKind.NULLABLE_BLANK_STRING),
        IP(SHORT_TEXT, ColumnKind.STRING),
        TOTPTOKEN(LONG_TEXT, ColumnKind.NULLABLE_BLANK_STRING),
        ISSUEDTIME(NUMBER, ColumnKind.LONG),
        UUID(SHORT_TEXT, ColumnKind.STRING),
        PREMIUMUUID(SHORT_TEXT, ColumnKind.NULLABLE_BLANK_STRING),
        REGDATE(NUMBER, ColumnKind.LONG),
        LOGINDATE(NUMBER, ColumnKind.LONG),
        LOGINIP(SHORT_TEXT, ColumnKind.STRING),
        CONFLICT_MODE(FLAG, ColumnKind.BOOLEAN),
        CONFLICT_TIMESTAMP(NUMBER, ColumnKind.LONG),
        ORIGINAL_NICKNAME(SHORT_TEXT, ColumnKind.STRING),
        PRESERVE_UUID(FLAG, ColumnKind.BOOLEAN);

        private final String ddlType;
        private final ColumnKind kind;

        AuthColumn(String ddlType, ColumnKind kind) {
            this.ddlType = ddlType;
            this.kind = kind;
        }

        private static AuthColumn fromName(String name) {
            for (AuthColumn column : values()) {
                if (column.name().equals(name.toUpperCase(Locale.ROOT))) {
                    return column;
                }
            }
            return null;
        }
    }

    private record SourceColumn(int index, int sqlType) {
    }

    private H2AuthTableCopier() {
    }

    /** Creates the target table, copies every row in one transaction and returns the row count. */
    @SuppressWarnings("java:S2077") // H2TableRef accepts only plain identifiers
    static long copy(Connection source, H2TableRef sourceTable, Connection target) throws SQLException {
        target.setAutoCommit(false);
        try (Statement select = source.createStatement();
             ResultSet rows = select.executeQuery("SELECT * FROM " + sourceTable.quoted())) {
            Map<AuthColumn, SourceColumn> columns = resolveColumns(rows.getMetaData());
            createTable(target, columns);
            long copied = insertRows(rows, target, columns);
            target.commit();
            return copied;
        } catch (SQLException e) {
            rollbackQuietly(target, e);
            throw e;
        }
    }

    private static Map<AuthColumn, SourceColumn> resolveColumns(ResultSetMetaData metaData) throws SQLException {
        Map<AuthColumn, SourceColumn> columns = new EnumMap<>(AuthColumn.class);
        for (int i = 1; i <= metaData.getColumnCount(); i++) {
            AuthColumn column = AuthColumn.fromName(metaData.getColumnLabel(i));
            if (column != null) {
                columns.putIfAbsent(column, new SourceColumn(i, metaData.getColumnType(i)));
            }
        }
        if (!columns.containsKey(AuthColumn.LOWERCASENICKNAME) || !columns.containsKey(AuthColumn.NICKNAME)) {
            throw new SQLException(
                    "Legacy AUTH table is missing required NICKNAME or LOWERCASENICKNAME columns");
        }
        return columns;
    }

    @SuppressWarnings("java:S2077") // Column names and types come only from the AuthColumn constants
    private static void createTable(Connection target, Map<AuthColumn, SourceColumn> columns) throws SQLException {
        String definitions = columns.keySet().stream()
                .map(column -> '`' + column.name() + "` " + column.ddlType)
                .collect(Collectors.joining(", "));
        try (Statement statement = target.createStatement()) {
            statement.execute("CREATE TABLE `AUTH` (" + definitions + ")");
        }
    }

    @SuppressWarnings("java:S2077") // Column names come only from the AuthColumn constants, values are bound
    private static long insertRows(ResultSet rows, Connection target, Map<AuthColumn, SourceColumn> columns)
            throws SQLException {
        String names = columns.keySet().stream()
                .map(column -> '`' + column.name() + '`')
                .collect(Collectors.joining(", "));
        String placeholders = String.join(", ", Collections.nCopies(columns.size(), "?"));
        long copied = 0L;
        try (PreparedStatement insert = target.prepareStatement(
                "INSERT INTO `AUTH` (" + names + ") VALUES (" + placeholders + ")")) {
            while (rows.next()) {
                bindRow(rows, insert, columns);
                insert.addBatch();
                copied++;
                if (copied % BATCH_SIZE == 0) {
                    insert.executeBatch();
                }
            }
            insert.executeBatch();
        }
        return copied;
    }

    private static void bindRow(ResultSet rows, PreparedStatement insert, Map<AuthColumn, SourceColumn> columns)
            throws SQLException {
        int parameter = 1;
        for (Map.Entry<AuthColumn, SourceColumn> entry : columns.entrySet()) {
            AuthColumn column = entry.getKey();
            SourceColumn source = entry.getValue();
            switch (column.kind) {
                case STRING -> insert.setString(parameter, rows.getString(source.index()));
                case NULLABLE_BLANK_STRING ->
                        insert.setString(parameter, blankToNull(rows.getString(source.index())));
                case LONG -> insert.setObject(parameter, readLong(rows, source, column), Types.BIGINT);
                case BOOLEAN -> insert.setObject(
                        parameter, toBoolean(rows.getObject(source.index())), Types.BOOLEAN);
            }
            parameter++;
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static Long readLong(ResultSet rows, SourceColumn source, AuthColumn column) throws SQLException {
        return switch (source.sqlType()) {
            case Types.TIMESTAMP_WITH_TIMEZONE -> {
                OffsetDateTime value = rows.getObject(source.index(), OffsetDateTime.class);
                yield value == null ? null : value.toInstant().toEpochMilli();
            }
            case Types.TIMESTAMP -> {
                LocalDateTime value = rows.getObject(source.index(), LocalDateTime.class);
                yield value == null ? null : toEpochMillis(value.atZone(ZoneId.systemDefault()));
            }
            case Types.DATE -> {
                LocalDate value = rows.getObject(source.index(), LocalDate.class);
                yield value == null ? null : toEpochMillis(value.atStartOfDay(ZoneId.systemDefault()));
            }
            default -> toLong(rows.getObject(source.index()), column);
        };
    }

    private static Long toEpochMillis(ZonedDateTime value) {
        return value.toInstant().toEpochMilli();
    }

    private static Long toLong(Object value, AuthColumn column) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        String text = value == null ? "" : value.toString().trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return Long.valueOf(text);
        } catch (NumberFormatException _) {
            // One damaged timestamp must not keep every other account from being migrated.
            logger.warn(DB_MARKER,
                    "Ignoring a non-numeric {} value in the legacy AUTH table; the original is kept in the .bak backup",
                    column);
            return null;
        }
    }

    @SuppressWarnings("java:S2447") // Null keeps a missing value missing in the copied row
    private static Boolean toBoolean(Object value) {
        return switch (value) {
            case null -> null;
            case Boolean flag -> flag;
            case Number number -> number.intValue() != 0;
            default -> Boolean.valueOf(value.toString().trim());
        };
    }

    private static void rollbackQuietly(Connection connection, SQLException primaryFailure) {
        try {
            connection.rollback();
        } catch (SQLException e) {
            primaryFailure.addSuppressed(e);
        }
    }
}
