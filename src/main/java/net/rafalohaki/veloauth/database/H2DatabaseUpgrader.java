package net.rafalohaki.veloauth.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Pattern;

/**
 * Automatically upgrades legacy local H2 database files before VeloAuth opens them with
 * bundled H2 2.6.x ({@code MODE=MySQL;DATABASE_TO_LOWER=TRUE}):
 *
 * <ul>
 *   <li>MVStore format 1 (H2 1.4.x / LimboAuth v1) and format 2 (H2 2.0-2.1 / LimboAuth v2)
 *       databases, which otherwise fail with {@code MVStoreException: The write format N is
 *       smaller than the supported format 3}.</li>
 *   <li>Format 3 H2 databases with an uppercase {@code PUBLIC.AUTH} table (for example,
 *       LimboAuth databases manually converted without {@code DATABASE_TO_LOWER=TRUE}),
 *       which would otherwise appear empty under VeloAuth's lowercase mode.</li>
 * </ul>
 *
 * <p>Upgrades refuse to touch a database that is still in use, operate on an isolated copy of
 * the source file, verify the migrated MVStore format and exact {@code AUTH} row count, preserve
 * the original file as a non-clobbering {@code .bak} backup, and put the upgraded file in place
 * with one atomic rename.
 */
final class H2DatabaseUpgrader {

    private static final Logger logger = LoggerFactory.getLogger(H2DatabaseUpgrader.class);
    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");

    static final int CURRENT_MVSTORE_FORMAT = 3;
    private static final int MVSTORE_BLOCK_SIZE = 4096;
    private static final int MVSTORE_HEADER_BYTES = MVSTORE_BLOCK_SIZE * 2;
    private static final int COPY_BATCH_SIZE = 500;
    private static final Pattern SAFE_IDENTIFIER = Pattern.compile("[A-Za-z0-9_]+");
    private static final String MV_DB_SUFFIX = ".mv.db";
    private static final String LOWERCASE_VIEW = ";MODE=MySQL;DATABASE_TO_LOWER=TRUE;IFEXISTS=TRUE";
    private static final String UPPERCASE_VIEW = ";IFEXISTS=TRUE";
    private static final String READ_ONLY = ";ACCESS_MODE_DATA=r;TRACE_LEVEL_FILE=0";
    private static final ConcurrentHashMap<Path, ReentrantLock> FILE_LOCKS = new ConcurrentHashMap<>();

    /** Functional seam allowing unit tests to supply a driver without network downloads. */
    @FunctionalInterface
    interface LegacyDriverLoader {
        H2LegacyDriverProvider.IsolatedDriver load(H2LegacyDriverProvider.LegacyH2Format format) throws IOException;
    }

    enum UpgradeOutcome {
        NO_UPGRADE_NEEDED,
        UPGRADED_FROM_FORMAT_1,
        UPGRADED_FROM_FORMAT_2,
        UPGRADED_FROM_UPPERCASE_SCHEMA
    }

    private enum ColumnKind {
        STRING,
        NULLABLE_BLANK_STRING,
        LONG,
        BOOLEAN
    }

    private enum AuthColumn {
        LOWERCASENICKNAME("VARCHAR(255) NOT NULL PRIMARY KEY", ColumnKind.STRING),
        NICKNAME("VARCHAR(255) NOT NULL", ColumnKind.STRING),
        HASH("VARCHAR", ColumnKind.NULLABLE_BLANK_STRING),
        IP("VARCHAR(255)", ColumnKind.STRING),
        TOTPTOKEN("VARCHAR", ColumnKind.NULLABLE_BLANK_STRING),
        ISSUEDTIME("BIGINT", ColumnKind.LONG),
        UUID("VARCHAR(255)", ColumnKind.STRING),
        PREMIUMUUID("VARCHAR(255)", ColumnKind.NULLABLE_BLANK_STRING),
        REGDATE("BIGINT", ColumnKind.LONG),
        LOGINDATE("BIGINT", ColumnKind.LONG),
        LOGINIP("VARCHAR(255)", ColumnKind.STRING),
        CONFLICT_MODE("BOOLEAN", ColumnKind.BOOLEAN),
        CONFLICT_TIMESTAMP("BIGINT", ColumnKind.LONG),
        ORIGINAL_NICKNAME("VARCHAR(255)", ColumnKind.STRING),
        PRESERVE_UUID("BOOLEAN", ColumnKind.BOOLEAN);

        private static final Map<String, AuthColumn> BY_NAME = buildLookup();

        private final String ddlType;
        private final ColumnKind kind;

        AuthColumn(String ddlType, ColumnKind kind) {
            this.ddlType = ddlType;
            this.kind = kind;
        }

        private static Map<String, AuthColumn> buildLookup() {
            Map<String, AuthColumn> map = new LinkedHashMap<>();
            for (AuthColumn column : values()) {
                map.put(column.name(), column);
            }
            return map;
        }

        static AuthColumn fromName(String name) {
            return name == null ? null : BY_NAME.get(name.toUpperCase(Locale.ROOT));
        }
    }

    private record SourceColumn(AuthColumn target, int sourceIndex, int sqlType) {
    }

    private record TableRef(String schema, String table) {
        String quoted() {
            return "\"" + schema + "\".\"" + table + "\"";
        }
    }

    private record HeaderInfo(int format, long version) {
    }

    private H2DatabaseUpgrader() {
    }

    /**
     * Checks the local H2 database file for {@code databaseName} inside {@code localDataDirectory}
     * and upgrades it in-place if it uses a legacy MVStore format (1 or 2) or an uppercase
     * {@code PUBLIC.AUTH} schema.
     */
    static UpgradeOutcome upgradeIfNeeded(Path localDataDirectory, String databaseName) throws SQLException {
        Objects.requireNonNull(localDataDirectory, "localDataDirectory must not be null");
        Objects.requireNonNull(databaseName, "databaseName must not be null");
        Path normalizedDir = localDataDirectory.toAbsolutePath().normalize();
        Path dbFile = normalizedDir.resolve(databaseName + MV_DB_SUFFIX).normalize();
        H2LegacyDriverProvider provider = new H2LegacyDriverProvider(normalizedDir, logger, DB_MARKER);
        return upgradeIfNeeded(dbFile, provider::loadDriver);
    }

    static UpgradeOutcome upgradeIfNeeded(Path dbFile, LegacyDriverLoader legacyDriverLoader) throws SQLException {
        Path normalizedFile = Objects.requireNonNull(dbFile, "dbFile must not be null")
                .toAbsolutePath().normalize();
        ReentrantLock lock = FILE_LOCKS.computeIfAbsent(normalizedFile, _ -> new ReentrantLock());
        lock.lock();
        try {
            return upgradeLocked(normalizedFile, legacyDriverLoader);
        } finally {
            lock.unlock();
        }
    }

    private static UpgradeOutcome upgradeLocked(Path dbFile, LegacyDriverLoader legacyDriverLoader)
            throws SQLException {
        if (!Files.isRegularFile(dbFile)) {
            return UpgradeOutcome.NO_UPGRADE_NEEDED;
        }
        ExclusiveDatabaseFile.FileState inspected = readFileState(dbFile);
        OptionalInt formatOpt = readMvStoreFormat(dbFile);
        if (formatOpt.isEmpty()) {
            return UpgradeOutcome.NO_UPGRADE_NEEDED;
        }
        int format = formatOpt.getAsInt();
        if (format == 1 || format == 2) {
            return upgradeLegacyMvStoreFormat(dbFile, inspected, format, legacyDriverLoader);
        }
        if (format >= CURRENT_MVSTORE_FORMAT) {
            return upgradeUppercaseFormat3IfNeeded(dbFile, inspected);
        }
        return UpgradeOutcome.NO_UPGRADE_NEEDED;
    }

    private static ExclusiveDatabaseFile.FileState readFileState(Path dbFile) throws SQLException {
        try {
            return ExclusiveDatabaseFile.FileState.of(dbFile);
        } catch (IOException e) {
            throw new SQLException("Cannot read H2 database file " + dbFile + ": " + e.getMessage(), e);
        }
    }

    private static UpgradeOutcome upgradeLegacyMvStoreFormat(
            Path dbFile, ExclusiveDatabaseFile.FileState inspected, int format,
            LegacyDriverLoader legacyDriverLoader) throws SQLException {
        H2LegacyDriverProvider.LegacyH2Format legacyFormat =
                H2LegacyDriverProvider.LegacyH2Format.fromFormatVersion(format);
        if (legacyFormat == null) {
            throw new SQLException("Unsupported legacy H2 MVStore format: " + format);
        }
        logger.info(DB_MARKER,
                "Detected legacy H2 MVStore format {} database at {}; starting automatic upgrade to format {}",
                format, dbFile, CURRENT_MVSTORE_FORMAT);
        try (ExclusiveDatabaseFile source = ExclusiveDatabaseFile.lock(dbFile, inspected);
             H2LegacyDriverProvider.IsolatedDriver isolated = legacyDriverLoader.load(legacyFormat)) {
            Path backup = migrateWithDriver(
                    source, isolated.driver(), ".legacy-format" + format + ".bak", false);
            logger.info(DB_MARKER,
                    "Upgraded H2 database {} from MVStore format {} to format {} (backup saved at {})",
                    dbFile.getFileName(), format, CURRENT_MVSTORE_FORMAT, backup.getFileName());
            return format == 1
                    ? UpgradeOutcome.UPGRADED_FROM_FORMAT_1
                    : UpgradeOutcome.UPGRADED_FROM_FORMAT_2;
        } catch (IOException e) {
            throw new SQLException(e.getMessage(), e);
        }
    }

    /**
     * H2 shows either the uppercase or the lowercase schema of a file depending on
     * {@code DATABASE_TO_LOWER}, never both. A file opened by an older VeloAuth release can
     * therefore hold an empty lowercase {@code auth} table next to an uppercase {@code AUTH}
     * table that still has every account, so both views have to be checked.
     */
    private static UpgradeOutcome upgradeUppercaseFormat3IfNeeded(
            Path dbFile, ExclusiveDatabaseFile.FileState inspected) throws SQLException {
        OptionalLong lowercaseRows;
        OptionalLong uppercaseRows;
        try {
            uppercaseRows = countAuthRows(dbFile, UPPERCASE_VIEW, "PUBLIC", "AUTH");
            if (uppercaseRows.orElse(0L) == 0L) {
                return UpgradeOutcome.NO_UPGRADE_NEEDED;
            }
            lowercaseRows = countAuthRows(dbFile, LOWERCASE_VIEW, "public", "auth");
        } catch (SQLException e) {
            logger.warn(DB_MARKER, "Could not check H2 database {} for a legacy uppercase AUTH table: {}",
                    dbFile.getFileName(), e.getMessage());
            return UpgradeOutcome.NO_UPGRADE_NEEDED;
        }
        if (lowercaseRows.orElse(0L) > 0L) {
            logger.warn(DB_MARKER,
                    "H2 database {} contains two account tables: VeloAuth keeps using its own table with {} "
                            + "account(s), and an older uppercase AUTH table with {} account(s) is ignored. "
                            + "Nothing was changed. See docs/migration-limboauth.md to restore the older accounts.",
                    dbFile, lowercaseRows.getAsLong(), uppercaseRows.getAsLong());
            return UpgradeOutcome.NO_UPGRADE_NEEDED;
        }
        logger.info(DB_MARKER,
                "Detected H2 format 3 database with uppercase PUBLIC.AUTH schema at {}; "
                        + "converting to VeloAuth lowercase schema to preserve all accounts",
                dbFile);
        try (ExclusiveDatabaseFile source = ExclusiveDatabaseFile.lock(dbFile, inspected)) {
            Path backup = migrateWithDriver(
                    source, org.h2.Driver.load(), ".legacy-uppercase.bak", lowercaseRows.isPresent());
            logger.info(DB_MARKER,
                    "Converted uppercase H2 database {} to VeloAuth schema (backup saved at {})",
                    dbFile.getFileName(), backup.getFileName());
            return UpgradeOutcome.UPGRADED_FROM_UPPERCASE_SCHEMA;
        } catch (IOException e) {
            throw new SQLException("Failed to release H2 database " + dbFile + ": " + e.getMessage(), e);
        }
    }

    private static OptionalLong countAuthRows(Path dbFile, String view, String schema, String table)
            throws SQLException {
        try {
            return queryAuthRows(dbFile, view + READ_ONLY, schema, table);
        } catch (SQLException e) {
            logger.debug(DB_MARKER, "Read-only schema probe of {} failed, retrying on a copy: {}",
                    dbFile.getFileName(), e.getMessage());
        }
        // A database that was not closed cleanly may need recovery, which requires write access.
        Path workDir = null;
        try {
            workDir = Files.createTempDirectory(dbFile.getParent(), ".veloauth-h2-probe-");
            Path probeFile = workDir.resolve("probe" + MV_DB_SUFFIX);
            Files.copy(dbFile, probeFile);
            return queryAuthRows(probeFile, view, schema, table);
        } catch (IOException e) {
            throw new SQLException("Failed to copy H2 database for schema probe: " + e.getMessage(), e);
        } finally {
            deleteDirectoryQuietly(workDir);
        }
    }

    private static OptionalLong queryAuthRows(Path dbFile, String options, String schema, String table)
            throws SQLException {
        try (Connection conn = openBundled(dbFile, options)) {
            return tableExistsExact(conn, schema, table)
                    ? OptionalLong.of(countRows(conn, new TableRef(schema, table)))
                    : OptionalLong.empty();
        }
    }

    private static Connection openBundled(Path dbFile, String options) throws SQLException {
        Connection conn = org.h2.Driver.load().connect(
                "jdbc:h2:file:" + stripMvDbSuffix(dbFile) + options, new Properties());
        if (conn == null) {
            throw new SQLException("Bundled H2 driver refused JDBC URL for " + dbFile);
        }
        return conn;
    }

    @SuppressWarnings("java:S2077") // TableRef holds constants or identifiers validated against [A-Za-z0-9_]+
    private static long countRows(Connection conn, TableRef table) throws SQLException {
        try (Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM " + table.quoted())) {
            return rs.next() ? rs.getLong(1) : 0L;
        }
    }

    private static Path migrateWithDriver(
            ExclusiveDatabaseFile source, Driver sourceDriver, String backupSuffix, boolean keepVeloAuthTables)
            throws SQLException {
        Path workDir = null;
        try {
            workDir = Files.createTempDirectory(source.file().getParent(), ".veloauth-h2-upgrade-");
            Path sourceCopy = workDir.resolve("source" + MV_DB_SUFFIX);
            Path stagingFile = workDir.resolve("staging" + MV_DB_SUFFIX);
            source.copyTo(sourceCopy);

            if (keepVeloAuthTables) {
                copyVeloAuthTables(sourceCopy, stagingFile, workDir.resolve("tables.sql"));
            }
            long copiedRows = exportSourceToStaging(sourceDriver, sourceCopy, stagingFile);
            verifyStagingDatabase(stagingFile, copiedRows);
            return source.replaceWith(stagingFile, backupSuffix);
        } catch (IOException e) {
            throw new SQLException("Failed to upgrade H2 database " + source.file() + ": " + e.getMessage(), e);
        } finally {
            deleteDirectoryQuietly(workDir);
        }
    }

    /**
     * Carries over the other lowercase tables (audit log, premium cache, schema version) and drops
     * the empty {@code auth} table so the uppercase accounts can take its place.
     */
    private static void copyVeloAuthTables(Path sourceCopy, Path stagingFile, Path script) throws SQLException {
        try (Connection sourceConn = openBundled(sourceCopy, LOWERCASE_VIEW);
             PreparedStatement export = sourceConn.prepareStatement("SCRIPT TO ?")) {
            if (countRows(sourceConn, new TableRef("public", "auth")) > 0L) {
                throw new SQLException("H2 database changed during upgrade; restart to try again");
            }
            export.setString(1, script.toString());
            export.execute();
        }
        try (Connection stagingConn = openBundled(stagingFile, ";MODE=MySQL;DATABASE_TO_LOWER=TRUE");
             PreparedStatement restore = stagingConn.prepareStatement("RUNSCRIPT FROM ?");
             Statement drop = stagingConn.createStatement()) {
            restore.setString(1, script.toString());
            restore.execute();
            drop.execute("DROP TABLE `AUTH`");
        }
    }

    private static long exportSourceToStaging(Driver sourceDriver, Path sourceCopy, Path stagingFile)
            throws SQLException {
        String sourceUrl = "jdbc:h2:file:" + stripMvDbSuffix(sourceCopy) + ";IFEXISTS=TRUE";

        try (Connection sourceConn = openSourceConnection(sourceDriver, sourceUrl);
             Connection stagingConn = openBundled(stagingFile, ";MODE=MySQL;DATABASE_TO_LOWER=TRUE")) {
            TableRef authRef = findAuthTable(sourceConn);
            if (authRef == null) {
                rejectIfOtherUserTablesExist(sourceConn);
                logger.info(DB_MARKER, "Legacy H2 database contains no user tables; creating empty format 3 database");
                return -1L;
            }
            warnIfExtraUserTablesExist(sourceConn, authRef);
            return copyAuthTable(sourceConn, authRef, stagingConn);
        }
    }

    private static Connection openSourceConnection(Driver sourceDriver, String sourceUrl) throws SQLException {
        Connection conn = sourceDriver.connect(sourceUrl, new Properties());
        if (conn == null) {
            throw new SQLException("Legacy H2 driver returned null connection for " + sourceUrl);
        }
        return conn;
    }

    @SuppressWarnings("java:S2077") // TableRef schema/table validated strictly against [A-Za-z0-9_]+
    private static long copyAuthTable(Connection sourceConn, TableRef authRef, Connection stagingConn)
            throws SQLException {
        stagingConn.setAutoCommit(false);
        try (Statement selectStmt = sourceConn.createStatement();
             ResultSet rs = selectStmt.executeQuery("SELECT * FROM " + authRef.quoted())) {
            List<SourceColumn> mapped = resolveMappedColumns(rs.getMetaData());
            createStagingAuthTable(stagingConn, mapped);
            long copied = insertRowsInBatches(rs, stagingConn, mapped);
            stagingConn.commit();
            return copied;
        } catch (SQLException e) {
            rollbackQuietly(stagingConn);
            throw e;
        }
    }

    private static List<SourceColumn> resolveMappedColumns(ResultSetMetaData metaData) throws SQLException {
        List<SourceColumn> mapped = new ArrayList<>();
        boolean hasLowercaseNickname = false;
        boolean hasNickname = false;
        int columnCount = metaData.getColumnCount();
        for (int i = 1; i <= columnCount; i++) {
            String label = metaData.getColumnLabel(i);
            AuthColumn target = AuthColumn.fromName(label);
            if (target != null && !containsTarget(mapped, target)) {
                mapped.add(new SourceColumn(target, i, metaData.getColumnType(i)));
                if (target == AuthColumn.LOWERCASENICKNAME) {
                    hasLowercaseNickname = true;
                } else if (target == AuthColumn.NICKNAME) {
                    hasNickname = true;
                }
            }
        }
        if (!hasLowercaseNickname || !hasNickname) {
            throw new SQLException(
                    "Legacy AUTH table is missing required NICKNAME or LOWERCASENICKNAME columns");
        }
        return mapped;
    }

    private static boolean containsTarget(List<SourceColumn> mapped, AuthColumn candidate) {
        for (SourceColumn column : mapped) {
            if (column.target() == candidate) {
                return true;
            }
        }
        return false;
    }

    @SuppressWarnings("java:S2077") // Column names and DDL types come strictly from AuthColumn enum constants
    private static void createStagingAuthTable(Connection stagingConn, List<SourceColumn> mapped)
            throws SQLException {
        StringBuilder ddl = new StringBuilder("CREATE TABLE `AUTH` (");
        for (int i = 0; i < mapped.size(); i++) {
            if (i > 0) {
                ddl.append(", ");
            }
            AuthColumn col = mapped.get(i).target();
            ddl.append('`').append(col.name()).append("` ").append(col.ddlType);
        }
        ddl.append(')');
        try (Statement stmt = stagingConn.createStatement()) {
            stmt.execute(ddl.toString());
        }
    }

    @SuppressWarnings("java:S2077") // Column names come strictly from AuthColumn enum constants; values use '?'
    private static long insertRowsInBatches(ResultSet rs, Connection stagingConn, List<SourceColumn> mapped)
            throws SQLException {
        String insertSql = buildInsertSql(mapped);
        long totalRows = 0L;
        int batchCount = 0;
        try (PreparedStatement insert = stagingConn.prepareStatement(insertSql)) {
            while (rs.next()) {
                bindRowParameters(rs, insert, mapped);
                insert.addBatch();
                totalRows++;
                batchCount++;
                if (batchCount >= COPY_BATCH_SIZE) {
                    insert.executeBatch();
                    batchCount = 0;
                }
            }
            if (batchCount > 0) {
                insert.executeBatch();
            }
        }
        return totalRows;
    }

    private static String buildInsertSql(List<SourceColumn> mapped) {
        StringBuilder cols = new StringBuilder();
        StringBuilder placeholders = new StringBuilder();
        for (int i = 0; i < mapped.size(); i++) {
            if (i > 0) {
                cols.append(", ");
                placeholders.append(", ");
            }
            cols.append('`').append(mapped.get(i).target().name()).append('`');
            placeholders.append('?');
        }
        return "INSERT INTO `AUTH` (" + cols + ") VALUES (" + placeholders + ")";
    }

    private static void bindRowParameters(ResultSet rs, PreparedStatement insert, List<SourceColumn> mapped)
            throws SQLException {
        for (int i = 0; i < mapped.size(); i++) {
            SourceColumn col = mapped.get(i);
            int paramIndex = i + 1;
            switch (col.target().kind) {
                case STRING -> bindString(insert, paramIndex, rs.getString(col.sourceIndex()));
                case NULLABLE_BLANK_STRING -> bindNullableBlankString(insert, paramIndex, rs.getString(col.sourceIndex()));
                case LONG -> bindLongColumn(rs, col, insert, paramIndex);
                case BOOLEAN -> bindBoolean(insert, paramIndex, rs.getObject(col.sourceIndex()));
            }
        }
    }

    private static void bindString(PreparedStatement insert, int index, String value) throws SQLException {
        if (value == null) {
            insert.setNull(index, Types.VARCHAR);
        } else {
            insert.setString(index, value);
        }
    }

    private static void bindNullableBlankString(PreparedStatement insert, int index, String value)
            throws SQLException {
        if (value == null || value.isBlank()) {
            insert.setNull(index, Types.VARCHAR);
        } else {
            insert.setString(index, value);
        }
    }

    private static void bindLongColumn(ResultSet rs, SourceColumn col, PreparedStatement insert, int index)
            throws SQLException {
        switch (col.sqlType()) {
            case Types.TIMESTAMP_WITH_TIMEZONE -> {
                OffsetDateTime value = rs.getObject(col.sourceIndex(), OffsetDateTime.class);
                bindNullableLong(insert, index, value == null ? null : value.toInstant().toEpochMilli());
            }
            case Types.TIMESTAMP -> {
                LocalDateTime value = rs.getObject(col.sourceIndex(), LocalDateTime.class);
                bindNullableLong(insert, index,
                        value == null ? null : value.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli());
            }
            case Types.DATE -> {
                LocalDate value = rs.getObject(col.sourceIndex(), LocalDate.class);
                bindNullableLong(insert, index,
                        value == null ? null : value.atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli());
            }
            default -> bindLong(insert, index, rs.getObject(col.sourceIndex()), col.target());
        }
    }

    private static void bindNullableLong(PreparedStatement insert, int index, Long value) throws SQLException {
        if (value == null) {
            insert.setNull(index, Types.BIGINT);
        } else {
            insert.setLong(index, value);
        }
    }

    private static void bindLong(PreparedStatement insert, int index, Object value, AuthColumn column)
            throws SQLException {
        switch (value) {
            case null -> insert.setNull(index, Types.BIGINT);
            case Number number -> insert.setLong(index, number.longValue());
            case Instant instant -> insert.setLong(index, instant.toEpochMilli());
            case OffsetDateTime offsetDateTime ->
                    insert.setLong(index, offsetDateTime.toInstant().toEpochMilli());
            case LocalDateTime localDateTime -> insert.setLong(
                    index, localDateTime.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli());
            case LocalDate localDate -> insert.setLong(
                    index, localDate.atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli());
            default -> bindNullableLong(insert, index, parseLongOrNull(value.toString().trim(), column));
        }
    }

    // One damaged timestamp must not keep every other account from being migrated.
    private static Long parseLongOrNull(String value, AuthColumn column) {
        if (value.isEmpty()) {
            return null;
        }
        try {
            return Long.valueOf(value);
        } catch (NumberFormatException _) {
            logger.warn(DB_MARKER,
                    "Ignoring a non-numeric {} value in the legacy AUTH table; the original is kept in the .bak backup",
                    column);
            return null;
        }
    }

    private static void bindBoolean(PreparedStatement insert, int index, Object value) throws SQLException {
        switch (value) {
            case null -> insert.setNull(index, Types.BOOLEAN);
            case Boolean bool -> insert.setBoolean(index, bool);
            case Number number -> insert.setBoolean(index, number.intValue() != 0);
            default -> insert.setBoolean(index, Boolean.parseBoolean(value.toString().trim()));
        }
    }

    private static void verifyStagingDatabase(Path stagingFile, long expectedRows) throws SQLException {
        OptionalInt stagingFormat = readMvStoreFormat(stagingFile);
        if (stagingFormat.isEmpty() || stagingFormat.getAsInt() < CURRENT_MVSTORE_FORMAT) {
            throw new SQLException("Upgraded H2 staging database did not produce MVStore format >= "
                    + CURRENT_MVSTORE_FORMAT + " (got " + stagingFormat + ")");
        }
        if (expectedRows < 0L) {
            return;
        }
        try (Connection conn = openBundled(stagingFile, LOWERCASE_VIEW)) {
            long actualRows = countRows(conn, new TableRef("public", "auth"));
            if (actualRows != expectedRows) {
                throw new SQLException("H2 upgrade verification failed: expected " + expectedRows
                        + " AUTH rows, found " + actualRows);
            }
        }
    }

    private static boolean tableExistsExact(Connection conn, String schemaName, String tableName)
            throws SQLException {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?";
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, schemaName);
            stmt.setString(2, tableName);
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    private static TableRef findAuthTable(Connection conn) throws SQLException {
        String sql = "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE UPPER(TABLE_NAME) = 'AUTH' AND UPPER(TABLE_SCHEMA) = 'PUBLIC'";
        try (PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            if (!rs.next()) {
                return null;
            }
            String schema = rs.getString(1);
            String table = rs.getString(2);
            if (!isSafeIdentifier(schema) || !isSafeIdentifier(table)) {
                throw new SQLException("Unexpected H2 table identifier: " + schema + "." + table);
            }
            return new TableRef(schema, table);
        }
    }

    private static void rejectIfOtherUserTablesExist(Connection conn) throws SQLException {
        List<String> otherTables = listPublicTables(conn, null);
        if (!otherTables.isEmpty()) {
            throw new SQLException("Refusing to upgrade legacy H2 database without an AUTH table "
                    + "because it contains other tables: " + String.join(", ", otherTables));
        }
    }

    private static void warnIfExtraUserTablesExist(Connection conn, TableRef authRef) throws SQLException {
        List<String> otherTables = listPublicTables(conn, authRef.table());
        if (!otherTables.isEmpty()) {
            logger.warn(DB_MARKER,
                    "Legacy H2 database contained additional tables ({}) alongside AUTH; "
                            + "only AUTH was migrated, and the full original file is preserved in the .bak backup",
                    String.join(", ", otherTables));
        }
    }

    private static List<String> listPublicTables(Connection conn, String excludeTable) throws SQLException {
        List<String> tables = new ArrayList<>();
        String sql = "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE UPPER(TABLE_SCHEMA) = 'PUBLIC'";
        try (PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                String name = rs.getString(1);
                if (name != null && (excludeTable == null || !name.equalsIgnoreCase(excludeTable))) {
                    tables.add(name);
                }
            }
        }
        return tables;
    }

    private static boolean isSafeIdentifier(String value) {
        return value != null && SAFE_IDENTIFIER.matcher(value).matches();
    }

    static OptionalInt readMvStoreFormat(Path mvDbFile) throws SQLException {
        byte[] header = new byte[MVSTORE_HEADER_BYTES];
        int bytesRead;
        try {
            bytesRead = readHeaderBytes(mvDbFile, header);
        } catch (IOException e) {
            // Windows blocks reads of a locked file. Skipping the upgrade here could start VeloAuth
            // with an empty account table once the other proxy releases the file.
            throw new SQLException("Cannot read H2 database " + mvDbFile + ", it may be in use. "
                    + "Stop any other proxy or tool using this database first: " + e.getMessage(), e);
        }
        if (bytesRead <= 0) {
            return OptionalInt.empty();
        }
        HeaderInfo block0 = parseHeaderBlock(header, 0, Math.min(bytesRead, MVSTORE_BLOCK_SIZE));
        HeaderInfo block1 = bytesRead > MVSTORE_BLOCK_SIZE
                ? parseHeaderBlock(header, MVSTORE_BLOCK_SIZE, bytesRead - MVSTORE_BLOCK_SIZE)
                : null;
        HeaderInfo winner = selectNewerHeader(block0, block1);
        return winner == null ? OptionalInt.empty() : OptionalInt.of(winner.format());
    }

    private static int readHeaderBytes(Path file, byte[] buffer) throws IOException {
        int totalRead = 0;
        try (InputStream input = Files.newInputStream(file)) {
            while (totalRead < buffer.length) {
                int read = input.read(buffer, totalRead, buffer.length - totalRead);
                if (read == -1) {
                    break;
                }
                totalRead += read;
            }
        }
        return totalRead;
    }

    private static HeaderInfo parseHeaderBlock(byte[] bytes, int offset, int length) {
        if (length < 2 || bytes[offset] != 'H' || bytes[offset + 1] != ':') {
            return null;
        }
        int end = offset;
        int limit = offset + length;
        while (end < limit && bytes[end] != '\n' && bytes[end] != '\r' && bytes[end] != 0) {
            end++;
        }
        String line = new String(bytes, offset, end - offset, StandardCharsets.ISO_8859_1);
        return parseHeaderLine(line);
    }

    private static HeaderInfo parseHeaderLine(String line) {
        int format = -1;
        long version = -1L;
        for (String token : line.split(",")) {
            int colon = token.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String key = token.substring(0, colon);
            String value = token.substring(colon + 1);
            if ("format".equals(key)) {
                format = parseIntOrNegative(value);
            } else if ("version".equals(key)) {
                version = parseLongOrNegative(value);
            }
        }
        return format > 0 ? new HeaderInfo(format, version) : null;
    }

    private static HeaderInfo selectNewerHeader(HeaderInfo first, HeaderInfo second) {
        if (first == null) {
            return second;
        }
        if (second == null) {
            return first;
        }
        return second.version() >= first.version() ? second : first;
    }

    private static int parseIntOrNegative(String value) {
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException _) {
            return -1;
        }
    }

    private static long parseLongOrNegative(String value) {
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException _) {
            return -1L;
        }
    }

    private static String stripMvDbSuffix(Path mvDbFile) {
        String raw = mvDbFile.toAbsolutePath().normalize().toString();
        if (raw.endsWith(MV_DB_SUFFIX)) {
            return raw.substring(0, raw.length() - MV_DB_SUFFIX.length());
        }
        return raw;
    }

    private static void rollbackQuietly(Connection conn) {
        try {
            conn.rollback();
        } catch (SQLException _) {
            // Preserve the primary migration failure.
        }
    }

    private static void deleteDirectoryQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var stream = Files.walk(dir)) {
            List<Path> paths = stream.sorted((a, b) -> b.compareTo(a)).toList();
            for (Path path : paths) {
                Files.deleteIfExists(path);
            }
        } catch (IOException _) {
            // Best-effort temp cleanup.
        }
    }
}
