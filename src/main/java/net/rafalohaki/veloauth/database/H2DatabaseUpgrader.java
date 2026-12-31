package net.rafalohaki.veloauth.database;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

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
    static final String MV_DB_SUFFIX = ".mv.db";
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

    /** H2 shows the uppercase or the lowercase tables of a file, depending on how it is opened. */
    private record SchemaView(String settings, H2TableRef accounts) {
        static final SchemaView UPPERCASE = new SchemaView("", H2TableRef.UPPERCASE_ACCOUNTS);
        static final SchemaView VELOAUTH = new SchemaView(
                ";MODE=MySQL;DATABASE_TO_LOWER=TRUE", H2TableRef.VELOAUTH_ACCOUNTS);
    }

    private enum FileAccess {
        CREATE(""),
        READ_WRITE(";IFEXISTS=TRUE"),
        READ_ONLY(";IFEXISTS=TRUE;ACCESS_MODE_DATA=r;TRACE_LEVEL_FILE=0");

        private final String settings;

        FileAccess(String settings) {
            this.settings = settings;
        }
    }

    private H2DatabaseUpgrader() {
    }

    /**
     * Upgrades {@code dbFile} in place if it uses a legacy MVStore format (1 or 2) or an uppercase
     * {@code PUBLIC.AUTH} schema. Drivers needed for that are cached in {@code localDataDirectory}.
     */
    static UpgradeOutcome upgradeIfNeeded(Path localDataDirectory, Path dbFile) throws SQLException {
        Objects.requireNonNull(localDataDirectory, "localDataDirectory must not be null");
        Path normalizedDir = localDataDirectory.toAbsolutePath().normalize();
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
        OptionalInt formatOpt = H2MvStoreHeader.readFormat(dbFile);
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
            uppercaseRows = countAuthRows(dbFile, SchemaView.UPPERCASE);
            if (uppercaseRows.orElse(0L) == 0L) {
                return UpgradeOutcome.NO_UPGRADE_NEEDED;
            }
            lowercaseRows = countAuthRows(dbFile, SchemaView.VELOAUTH);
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

    private static OptionalLong countAuthRows(Path dbFile, SchemaView view) throws SQLException {
        try {
            return queryAuthRows(dbFile, view, FileAccess.READ_ONLY);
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
            return queryAuthRows(probeFile, view, FileAccess.READ_WRITE);
        } catch (IOException e) {
            throw new SQLException("Failed to copy H2 database for schema probe: " + e.getMessage(), e);
        } finally {
            deleteDirectoryQuietly(workDir);
        }
    }

    private static OptionalLong queryAuthRows(Path dbFile, SchemaView view, FileAccess access)
            throws SQLException {
        try (Connection conn = openBundled(dbFile, view, access)) {
            return tableExistsExact(conn, view.accounts)
                    ? OptionalLong.of(view.accounts.countRows(conn))
                    : OptionalLong.empty();
        }
    }

    private static Connection openBundled(Path dbFile, SchemaView view, FileAccess access) throws SQLException {
        return open(org.h2.Driver.load(), dbFile, view, access);
    }

    private static Connection open(Driver driver, Path dbFile, SchemaView view, FileAccess access)
            throws SQLException {
        String url = "jdbc:h2:file:" + stripMvDbSuffix(dbFile) + view.settings + access.settings;
        Connection conn = driver.connect(url, new Properties());
        if (conn == null) {
            throw new SQLException("H2 driver refused JDBC URL " + url);
        }
        return conn;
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
            OptionalLong copiedRows = exportSourceToStaging(sourceDriver, sourceCopy, stagingFile);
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
        try (Connection sourceConn = openBundled(sourceCopy, SchemaView.VELOAUTH, FileAccess.READ_WRITE);
             PreparedStatement export = sourceConn.prepareStatement("SCRIPT TO ?")) {
            if (H2TableRef.VELOAUTH_ACCOUNTS.countRows(sourceConn) > 0L) {
                throw new SQLException("H2 database changed during upgrade; restart to try again");
            }
            export.setString(1, script.toString());
            export.execute();
        }
        try (Connection stagingConn = openBundled(stagingFile, SchemaView.VELOAUTH, FileAccess.CREATE);
             PreparedStatement restore = stagingConn.prepareStatement("RUNSCRIPT FROM ?");
             Statement drop = stagingConn.createStatement()) {
            restore.setString(1, script.toString());
            restore.execute();
            drop.execute("DROP TABLE `AUTH`");
        }
    }

    /** Returns the number of copied accounts, or empty when the source has no tables at all. */
    private static OptionalLong exportSourceToStaging(Driver sourceDriver, Path sourceCopy, Path stagingFile)
            throws SQLException {
        try (Connection sourceConn = open(sourceDriver, sourceCopy, SchemaView.UPPERCASE, FileAccess.READ_WRITE);
             Connection stagingConn = openBundled(stagingFile, SchemaView.VELOAUTH, FileAccess.CREATE)) {
            H2TableRef authTable = findAuthTable(sourceConn);
            List<String> otherTables = listPublicTables(sourceConn, authTable);
            if (authTable == null) {
                if (!otherTables.isEmpty()) {
                    throw new SQLException("Refusing to upgrade legacy H2 database without an AUTH table "
                            + "because it contains other tables: " + String.join(", ", otherTables));
                }
                logger.info(DB_MARKER, "Legacy H2 database contains no user tables; creating empty format 3 database");
                return OptionalLong.empty();
            }
            if (!otherTables.isEmpty()) {
                logger.warn(DB_MARKER,
                        "Legacy H2 database contained additional tables {} alongside AUTH; "
                                + "only AUTH was migrated, and the full original file is preserved in the .bak backup",
                        otherTables);
            }
            return OptionalLong.of(H2AuthTableCopier.copy(sourceConn, authTable, stagingConn));
        }
    }

    private static void verifyStagingDatabase(Path stagingFile, OptionalLong expectedRows) throws SQLException {
        OptionalInt stagingFormat = H2MvStoreHeader.readFormat(stagingFile);
        if (stagingFormat.isEmpty() || stagingFormat.getAsInt() < CURRENT_MVSTORE_FORMAT) {
            throw new SQLException("Upgraded H2 staging database did not produce MVStore format >= "
                    + CURRENT_MVSTORE_FORMAT + " (got " + stagingFormat + ")");
        }
        if (expectedRows.isEmpty()) {
            return;
        }
        try (Connection conn = openBundled(stagingFile, SchemaView.VELOAUTH, FileAccess.READ_WRITE)) {
            long actualRows = H2TableRef.VELOAUTH_ACCOUNTS.countRows(conn);
            if (actualRows != expectedRows.getAsLong()) {
                throw new SQLException("H2 upgrade verification failed: expected " + expectedRows.getAsLong()
                        + " AUTH rows, found " + actualRows);
            }
        }
    }

    private static boolean tableExistsExact(Connection conn, H2TableRef table) throws SQLException {
        String sql = "SELECT 1 FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?";
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, table.schema());
            stmt.setString(2, table.table());
            try (ResultSet rs = stmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    private static H2TableRef findAuthTable(Connection conn) throws SQLException {
        String sql = "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE UPPER(TABLE_NAME) = 'AUTH' AND UPPER(TABLE_SCHEMA) = 'PUBLIC'";
        try (PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            return rs.next() ? new H2TableRef(rs.getString(1), rs.getString(2)) : null;
        }
    }

    private static List<String> listPublicTables(Connection conn, H2TableRef excluded) throws SQLException {
        List<String> tables = new ArrayList<>();
        String sql = "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE UPPER(TABLE_SCHEMA) = 'PUBLIC'";
        try (PreparedStatement stmt = conn.prepareStatement(sql);
             ResultSet rs = stmt.executeQuery()) {
            while (rs.next()) {
                String name = rs.getString(1);
                if (excluded == null || !name.equalsIgnoreCase(excluded.table())) {
                    tables.add(name);
                }
            }
        }
        return tables;
    }

    private static String stripMvDbSuffix(Path mvDbFile) {
        String raw = mvDbFile.toAbsolutePath().normalize().toString();
        if (raw.endsWith(MV_DB_SUFFIX)) {
            return raw.substring(0, raw.length() - MV_DB_SUFFIX.length());
        }
        return raw;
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
