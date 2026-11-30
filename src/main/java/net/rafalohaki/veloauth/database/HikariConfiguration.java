package net.rafalohaki.veloauth.database;

import com.zaxxer.hikari.HikariConfig;
import net.rafalohaki.veloauth.config.Settings;

/**
 * Applies the VeloAuth HikariCP settings for a remote database: pool sizing, timeouts,
 * dialect-specific driver properties and the trusted JDBC driver check.
 */
final class HikariConfiguration {

    private HikariConfiguration() {
    }

    static HikariConfig create(HikariConfigParams params, DatabaseType dbType, String jdbcUrl,
                               String driverClass) {
        HikariConfig hikariConfig = new HikariConfig();
        configureBasicSettings(hikariConfig, jdbcUrl, params);
        configureDatabaseOptimizations(hikariConfig, dbType, params.postgreSQLSettings());
        hikariConfig.setDriverClassName(driverClass);
        loadDriver(dbType);
        return hikariConfig;
    }

    private static void configureBasicSettings(HikariConfig hikariConfig, String jdbcUrl,
                                               HikariConfigParams params) {
        hikariConfig.setJdbcUrl(jdbcUrl);
        hikariConfig.setUsername(params.user());
        hikariConfig.setPassword(params.password());
        hikariConfig.setMaximumPoolSize(params.connectionPoolSize());
        hikariConfig.setMinimumIdle(Math.min(5, params.connectionPoolSize()));
        hikariConfig.setMaxLifetime(params.maxLifetime());
        hikariConfig.setConnectionTimeout(5000);
        hikariConfig.setIdleTimeout(300000);
        hikariConfig.setAutoCommit(true);
        hikariConfig.setPoolName("VeloAuth-HikariCP");
        // loginTimeout is expressed in seconds by both MySQL Connector/J and pgJDBC. The
        // socketTimeout unit depends on the driver (milliseconds or seconds), so
        // configureDatabaseOptimizations applies it separately.
        hikariConfig.addDataSourceProperty("loginTimeout", "3");
        hikariConfig.setValidationTimeout(5000);
        hikariConfig.setLeakDetectionThreshold(10000);
    }

    private static void configureDatabaseOptimizations(HikariConfig hikariConfig, DatabaseType dbType,
                                                       Settings.PostgreSQLSettings postgreSQLSettings) {
        if (dbType == DatabaseType.MYSQL) {
            hikariConfig.addDataSourceProperty("cachePrepStmts", "true");
            hikariConfig.addDataSourceProperty("prepStmtCacheSize", "250");
            hikariConfig.addDataSourceProperty("prepStmtCacheSqlLimit", "2048");
            hikariConfig.addDataSourceProperty("useServerPrepStmts", "true");
            // Connector/J socketTimeout is in MILLISECONDS (dev.mysql.com, Networking Properties)
            hikariConfig.addDataSourceProperty("socketTimeout", "10000");
        } else if (dbType == DatabaseType.POSTGRESQL) {
            // pgJDBC socketTimeout is in SECONDS (pgjdbc connection parameters docs)
            hikariConfig.addDataSourceProperty("socketTimeout", "10");
            hikariConfig.addDataSourceProperty("prepareThreshold", "1");
            hikariConfig.addDataSourceProperty("preparedStatementCacheQueries", "256");
            hikariConfig.addDataSourceProperty("preparedStatementCacheSizeMiB", "5");
            configurePostgreSqlSsl(hikariConfig, postgreSQLSettings);
        }
    }

    private static void configurePostgreSqlSsl(HikariConfig hikariConfig,
                                               Settings.PostgreSQLSettings postgreSQLSettings) {
        if (postgreSQLSettings != null && postgreSQLSettings.isSslEnabled()) {
            hikariConfig.addDataSourceProperty("ssl", "true");
            hikariConfig.addDataSourceProperty("sslmode", postgreSQLSettings.getSslMode());
            addPropertyIfNotEmpty(hikariConfig, "sslcert", postgreSQLSettings.getSslCert());
            addPropertyIfNotEmpty(hikariConfig, "sslkey", postgreSQLSettings.getSslKey());
            addPropertyIfNotEmpty(hikariConfig, "sslrootcert", postgreSQLSettings.getSslRootCert());
            addPropertyIfNotEmpty(hikariConfig, "sslpassword", postgreSQLSettings.getSslPassword());
        }
    }

    private static void addPropertyIfNotEmpty(HikariConfig hikariConfig, String propertyName, String value) {
        if (value != null && !value.isEmpty()) {
            hikariConfig.addDataSourceProperty(propertyName, value);
        }
    }

    private static void loadDriver(DatabaseType dbType) {
        try {
            dbType.initializeDriver();
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException("Nie znaleziono sterownika JDBC: " + dbType.getDriverClass(), e);
        }
    }
}
