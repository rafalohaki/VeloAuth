package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.config.Settings;

import java.nio.file.Path;
import java.util.regex.Pattern;

/** Builds the JDBC URL of every supported database type; no connection is opened. */
final class JdbcUrlBuilder {

    private static final String MYSQL_DEFAULT_PARAMS =
            "?useSSL=false&serverTimezone=UTC&cachePrepStmts=true&prepStmtCacheSize=250&prepStmtCacheSqlLimit=2048";
    private static final String USE_SSL_DISABLED = "useSSL=false";
    private static final String SSL_ENABLED_PARAMS = "ssl=true";
    private static final String SSL_MODE_PARAM = "&sslmode=";
    private static final String PREPARE_THRESHOLD_PARAM = "prepareThreshold";
    private static final Pattern BARE_IPV6 =
            Pattern.compile("[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(?:%[0-9A-Za-z]+)?");

    private JdbcUrlBuilder() {
    }

    static String build(DatabaseType dbType, String hostname, int port, String database,
                        String connectionParameters, Settings.PostgreSQLSettings postgreSQLSettings) {
        String params = processConnectionParameters(connectionParameters);
        if (dbType == null) {
            throw new IllegalArgumentException("DatabaseType cannot be null");
        }
        return switch (dbType) {
            case MYSQL -> buildMySqlUrl(hostname, port, database, params);
            case POSTGRESQL -> buildPostgreSqlUrl(hostname, port, database, params, postgreSQLSettings);
            case H2 -> buildH2Url(database);
            case SQLITE -> buildSqliteUrl(database);
        };
    }

    static String buildLocal(DatabaseType dbType, String database, Path directory) {
        String databasePath = directory.resolve(database).toAbsolutePath().normalize().toString();
        return switch (dbType) {
            case H2 -> "jdbc:h2:file:" + databasePath + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
            case SQLITE -> "jdbc:sqlite:" + databasePath + ".db";
            default -> throw new IllegalArgumentException("Database type is not local: " + dbType);
        };
    }

    private static String processConnectionParameters(String connectionParameters) {
        if (connectionParameters == null) {
            return "";
        }
        String normalized = connectionParameters.trim().replaceFirst("^[?&]+", "");
        return normalized.isEmpty() ? "" : "?" + normalized;
    }

    /**
     * IPv6 addresses are configured without brackets, but a JDBC URL needs them. Other values with
     * a colon, such as the driver's {@code host1:3306,host2} list, stay unchanged.
     */
    private static String hostLiteral(String hostname) {
        return hostname != null && BARE_IPV6.matcher(hostname).matches()
                ? '[' + hostname + ']'
                : hostname;
    }

    private static String buildMySqlUrl(String hostname, int port, String database, String params) {
        return "jdbc:mysql://" + hostLiteral(hostname) + ':' + port + '/' + database
                + addMySqlDefaultParams(params);
    }

    private static String addMySqlDefaultParams(String params) {
        if (params.isEmpty()) {
            return MYSQL_DEFAULT_PARAMS;
        }
        if (hasMySqlParameter(params, "sslMode") || hasMySqlParameter(params, "useSSL")) {
            return params;
        }
        return params + (params.endsWith("?") || params.endsWith("&") ? "" : "&") + USE_SSL_DISABLED;
    }

    private static boolean hasMySqlParameter(String parameters, String expectedName) {
        String query = parameters.replaceFirst("^[?&]+", "");
        for (String pair : query.split("[&;]")) {
            int separator = pair.indexOf('=');
            String name = separator < 0 ? pair : pair.substring(0, separator);
            if (expectedName.equalsIgnoreCase(name.trim())) {
                return true;
            }
        }
        return false;
    }

    private static String buildPostgreSqlUrl(String hostname, int port, String database, String params,
                                             Settings.PostgreSQLSettings postgreSQLSettings) {
        return "jdbc:postgresql://" + hostLiteral(hostname) + ':' + port + '/' + database
                + mergeSslParams(params, buildPostgreSqlSslParams(postgreSQLSettings));
    }

    private static String buildH2Url(String database) {
        return "jdbc:h2:file:./data/" + database + ";MODE=MySQL;DATABASE_TO_LOWER=TRUE";
    }

    private static String buildSqliteUrl(String database) {
        return "jdbc:sqlite:./data/" + database + ".db";
    }

    private static String buildPostgreSqlSslParams(Settings.PostgreSQLSettings postgreSQLSettings) {
        if (postgreSQLSettings == null) {
            return "ssl=true&sslmode=require";
        }
        if (!postgreSQLSettings.isSslEnabled()) {
            return "sslmode=disable";
        }
        String sslParams = addSslMode(SSL_ENABLED_PARAMS, postgreSQLSettings.getSslMode());
        sslParams = appendIfPresent(sslParams, "sslcert", postgreSQLSettings.getSslCert());
        sslParams = appendIfPresent(sslParams, "sslkey", postgreSQLSettings.getSslKey());
        return appendIfPresent(sslParams, "sslrootcert", postgreSQLSettings.getSslRootCert());
    }

    private static String addSslMode(String sslParams, String sslMode) {
        return sslParams + SSL_MODE_PARAM
                + (sslMode == null || sslMode.isEmpty() ? "require" : sslMode);
    }

    private static String appendIfPresent(String sslParams, String propertyName, String value) {
        if (value == null || value.isEmpty()) {
            return sslParams;
        }
        return sslParams + "&" + propertyName + "=" + value;
    }

    /** Merges SSL parameters with existing ones and adds the Supabase pooler default. */
    private static String mergeSslParams(String existingParams, String sslParams) {
        String params = mergeSsl(existingParams, sslParams);
        if (!params.contains(PREPARE_THRESHOLD_PARAM)) {
            params += "&prepareThreshold=0";
        }
        return params;
    }

    private static String mergeSsl(String existingParams, String sslParams) {
        if (existingParams == null || existingParams.isEmpty()) {
            return "?" + sslParams;
        }
        String replaced = replaceSslPair(existingParams, sslParams);
        return replaced != null ? replaced : existingParams + "&" + sslParams;
    }

    /** Replaces the {@code ssl} pair in place, or returns null when the URL does not carry one. */
    private static String replaceSslPair(String existingParams, String sslParams) {
        String[] paramPairs = existingParams.substring(1).split("&");
        for (int i = 0; i < paramPairs.length; i++) {
            String[] pair = paramPairs[i].split("=", 2);
            if (pair.length == 2 && "ssl".equals(pair[0])) {
                paramPairs[i] = sslParams;
                return "?" + String.join("&", paramPairs);
            }
        }
        return null;
    }
}
