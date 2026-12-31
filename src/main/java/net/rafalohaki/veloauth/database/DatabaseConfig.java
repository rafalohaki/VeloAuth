package net.rafalohaki.veloauth.database;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.Objects;

/**
 * Immutable, thread-safe database configuration. Remote databases are created through
 * {@link #forRemoteWithHikari(HikariConfigParams)}, local ones through the static factories.
 *
 * @see HikariConfigParams
 * @see DatabaseType
 */
public final class DatabaseConfig {

    private static final Logger logger = LoggerFactory.getLogger(DatabaseConfig.class);

    private final String storageType;
    private final String hostname;
    private final int port;
    private final String database;
    private final String user;
    private final String password;
    private final int connectionPoolSize;
    private final DataSource dataSource;
    private final String jdbcUrl;
    /** Parent directory for file-backed local databases; null for remote databases. */
    private final Path localDataDirectory;

    /** Parameter carrier that keeps the private constructor short. */
    private static final record InternalParams(String storageType, String hostname, int port,
                                               String database, String user, String password,
                                               int connectionPoolSize, DataSource dataSource, String jdbcUrl,
                                               Path localDataDirectory) {
    }

    private DatabaseConfig(InternalParams p) {
        this.storageType = p.storageType();
        this.hostname = p.hostname();
        this.port = p.port();
        this.database = p.database();
        this.user = p.user();
        this.password = p.password();
        this.connectionPoolSize = p.connectionPoolSize();
        this.dataSource = p.dataSource();
        this.jdbcUrl = p.jdbcUrl();
        this.localDataDirectory = p.localDataDirectory();
    }


    /**
     * Tworzy konfigurację dla lokalnych baz danych (H2, SQLite).
     *
     * @param storageType Typ bazy danych (H2 lub SQLITE)
     * @param database    Nazwa bazy danych
     * @return DatabaseConfig
     */
    public static DatabaseConfig forLocalDatabase(String storageType, String database) {
        DatabaseType dbType = DatabaseType.fromName(storageType);
        if (dbType == null || !dbType.isLocalDatabase()) {
            throw new IllegalArgumentException("Invalid local database type: " + storageType);
        }
        String jdbcUrl = JdbcUrlBuilder.build(dbType, null, 0, database, null, null);
        return new DatabaseConfig(new InternalParams(
                dbType.getName(), null, 0, database, null, null, 1, null, jdbcUrl, Path.of("data")));
    }

    /**
     * Creates a local (H2/SQLite) configuration rooted in the plugin data directory,
     * transparently migrating legacy {@code ./data} files from the proxy working directory.
     *
     * @param storageType         database type name (H2 or SQLITE)
     * @param database            database name
     * @param pluginDataDirectory the plugin data directory (e.g. {@code plugins/veloauth})
     * @param logger              operator-facing logger for migration outcomes
     * @return DatabaseConfig pointing at the migrated (or legacy fallback) location
     */
    public static DatabaseConfig forLocalDatabaseWithMigration(
            String storageType, String database, Path pluginDataDirectory, Logger logger) {
        DatabaseType dbType = DatabaseType.fromName(storageType);
        if (dbType == null || !dbType.isLocalDatabase()) {
            throw new IllegalArgumentException("Invalid local database type: " + storageType);
        }
        Objects.requireNonNull(pluginDataDirectory, "pluginDataDirectory must not be null");
        Objects.requireNonNull(logger, "logger must not be null");
        Path directory = LocalDatabaseMigrator.resolveDataDirectory(
                dbType, database,
                Path.of("data"),
                pluginDataDirectory.resolve("data"),
                Files::move,
                logger);
        return forLocalDatabase(storageType, database, directory);
    }

    /** Test seam for verifying fresh local installations without changing the legacy path. */
    static DatabaseConfig forLocalDatabase(String storageType, String database, Path localDataDirectory) {
        DatabaseType dbType = DatabaseType.fromName(storageType);
        if (dbType == null || !dbType.isLocalDatabase()) {
            throw new IllegalArgumentException("Invalid local database type: " + storageType);
        }
        Path directory = Objects.requireNonNull(localDataDirectory, "localDataDirectory must not be null");
        String jdbcUrl = JdbcUrlBuilder.buildLocal(dbType, database, directory);
        return new DatabaseConfig(new InternalParams(
                dbType.getName(), null, 0, database, null, null, 1, null, jdbcUrl, directory));
    }

    /** Test seam for exercising real remote dialects with an isolated JDBC URL. */
    static DatabaseConfig forRemoteJdbcUrl(String storageType, String jdbcUrl,
                                           String user, String password) {
        DatabaseType dbType = DatabaseType.fromName(storageType);
        if (dbType == null || dbType.isLocalDatabase()) {
            throw new IllegalArgumentException("Invalid remote database type: " + storageType);
        }
        String validatedJdbcUrl = Objects.requireNonNull(jdbcUrl, "jdbcUrl must not be null");
        return new DatabaseConfig(new InternalParams(
                dbType.getName(), null, 0, null, user, password, 1, null,
                validatedJdbcUrl, null));
    }

    /**
     * Tworzy konfigurację dla zdalnej bazy danych z HikariCP.
     * HikariCP to szybki connection pool z lepszą wydajnością niż JDBC c3p0.
     * 
     * <p><b>Recommended Method (v2.0.0):</b>
     * This is the preferred method for creating remote database configurations.
     * The deprecated 11-parameter constructor has been removed.
     *
     * @param params Configuration parameters for HikariCP built using {@link HikariConfigParams.Builder}
     * @return DatabaseConfig z HikariCP
     * @throws IllegalArgumentException if storageType is not supported or driver class not found
     * @since 1.0.0
     * @see HikariConfigParams
     */
    public static DatabaseConfig forRemoteWithHikari(HikariConfigParams params) {
        DatabaseType dbType = DatabaseType.fromName(params.storageType());
        if (dbType == null) {
            throw new IllegalArgumentException("Unsupported database type: " + params.storageType());
        }

        String jdbcUrl = JdbcUrlBuilder.build(dbType, params.hostname(), params.port(),
                params.database(), params.connectionParameters(), params.postgreSQLSettings());
        String driverClass = dbType.getDriverClass();

        // Never log the JDBC URL: connection-parameters may contain credentials.
        if (params.debugEnabled()) {
            logger.debug("[VeloAuth DEBUG] Database Type: {}", dbType);
            logger.debug("[VeloAuth DEBUG] Hostname: {}:{}", params.hostname(), params.port());
            logger.debug("[VeloAuth DEBUG] SSL Settings: {}", (params.postgreSQLSettings() != null ? "enabled" : "using defaults"));
        }

        HikariConfig hikariConfig = HikariConfiguration.create(params, dbType, jdbcUrl, driverClass);
        HikariDataSource dataSource = new HikariDataSource(hikariConfig);

        return new DatabaseConfig(new InternalParams(
                params.storageType(), null, 0, null, null, null,
                params.connectionPoolSize(), dataSource, jdbcUrl, null));
    }

    /**
     * Tworzy konfigurację dla zdalnych baz danych (MySQL, PostgreSQL).
     *
     * @param storageType        Typ bazy danych (MYSQL lub POSTGRESQL)
     * @param hostname           Hostname serwera
     * @param port               Port serwera
     * @param database           Nazwa bazy danych
     * @param user               Użytkownik
     * @param password           Hasło
     * @param connectionPoolSize Rozmiar connection pool
     * @return DatabaseConfig
     */
    public static DatabaseConfig forRemoteDatabase(String storageType, String hostname,
                                                   int port, String database,
                                                   String user, String password,
                                                   int connectionPoolSize) {
        DatabaseType dbType = DatabaseType.fromName(storageType);
        if (dbType == null) {
            throw new IllegalArgumentException("Unsupported database type: " + storageType);
        }
        String jdbcUrl = JdbcUrlBuilder.build(dbType, hostname, port, database, null, null);
        return new DatabaseConfig(new InternalParams(
                dbType.getName(), hostname, port, database, user, password,
                connectionPoolSize, null, jdbcUrl, null));
    }

    /** Returns the configured storage type name. */
    public String getStorageType() {
        return storageType;
    }

    /** Returns the configured database user. */
    public String getUser() {
        return user;
    }

    /** Returns the configured database password. */
    public String getPassword() {
        return password;
    }

    /** Returns the HikariCP DataSource, or null for plain JDBC connections. */
    public DataSource getDataSource() {
        return dataSource;
    }

    /**
     * Closes the configured DataSource when it supports explicit shutdown.
     * Needed for pooled remote connections because ORMLite's DataSourceConnectionSource
     * does not close the wrapped DataSource.
     */
    public void closeDataSource() {
        if (dataSource == null) {
            return;
        }
        if (dataSource instanceof HikariDataSource hikariDataSource) {
            hikariDataSource.close();
            return;
        }
        if (dataSource instanceof AutoCloseable autoCloseable) {
            try {
                autoCloseable.close();
            } catch (Exception e) {
                throw new IllegalStateException("Failed to close DataSource", e);
            }
        }
    }

    /** Returns the JDBC URL of this configuration. */
    public String getJdbcUrl() {
        return jdbcUrl;
    }

    void prepareLocalStorage() throws SQLException {
        if (localDataDirectory == null) {
            return;
        }
        try {
            Files.createDirectories(localDataDirectory);
        } catch (IOException | SecurityException e) {
            throw new SQLException("Failed to create local database directory", e);
        }
        if (DatabaseType.fromName(storageType) == DatabaseType.H2 && database != null) {
            H2DatabaseUpgrader.upgradeIfNeeded(
                    localDataDirectory, localDataDirectory.resolve(database + H2DatabaseUpgrader.MV_DB_SUFFIX));
        }
    }

    /** Whether a HikariCP DataSource is configured. */
    public boolean hasDataSource() {
        return dataSource != null;
    }

    private boolean isLocalDatabase() {
        DatabaseType dbType = DatabaseType.fromName(storageType);
        return dbType != null && dbType.isLocalDatabase();
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (obj == null || getClass() != obj.getClass()) {
            return false;
        }
        DatabaseConfig that = (DatabaseConfig) obj;
        return port == that.port
                && connectionPoolSize == that.connectionPoolSize
                && sameConnectionIdentity(that);
    }

    /** Compares the nullable connection fields of both configurations. */
    private boolean sameConnectionIdentity(DatabaseConfig that) {
        return Objects.equals(storageType, that.storageType)
                && Objects.equals(hostname, that.hostname)
                && Objects.equals(database, that.database)
                && Objects.equals(user, that.user)
                && Objects.equals(password, that.password)
                && Objects.equals(jdbcUrl, that.jdbcUrl)
                && Objects.equals(localDataDirectory, that.localDataDirectory);
    }

    @Override
    public int hashCode() {
        return Objects.hash(storageType, hostname, port, database,
                user, password, connectionPoolSize, jdbcUrl, localDataDirectory);
    }

    @Override
    @SuppressWarnings("java:S2068") // Masked password in toString - not a hardcoded credential
    public String toString() {
        return "DatabaseConfig{" +
                "storageType='" + storageType + '\'' +
                ", hostname='" + hostname + '\'' +
                ", port=" + port +
                ", database='<configured>'" +
                ", user='" + user + '\'' +
                ", password='***'" + // NOSONAR - Masked password, not real credential
                ", connectionPoolSize=" + connectionPoolSize +
                ", jdbcUrl='<redacted>'" +
                ", isLocal=" + isLocalDatabase() +
                '}';
    }
}
