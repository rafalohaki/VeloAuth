package net.rafalohaki.veloauth.database;

import java.util.Locale;

/**
 * Enumeration of supported database types with their properties.
 * Thread-safe immutable enum.
 */
public enum DatabaseType {

    MYSQL("MYSQL", 3306),
    POSTGRESQL("POSTGRESQL", 5432),
    H2("H2", 0),
    SQLITE("SQLITE", 0);

    private static final String MYSQL_DRIVER = "com.mysql.cj.jdbc.Driver";
    private static final String POSTGRESQL_DRIVER = "org.postgresql.Driver";
    private static final String H2_DRIVER = "org.h2.Driver";
    private static final String SQLITE_DRIVER = "org.sqlite.JDBC";

    private final String name;
    private final int defaultPort;

    DatabaseType(String name, int defaultPort) {
        this.name = name;
        this.defaultPort = defaultPort;
    }

    /**
     * Finds database type by name (case-insensitive).
     *
     * @param name Database type name
     * @return DatabaseType or null if not found
     */
    public static DatabaseType fromName(String name) {
        if (name == null) {
            return null;
        }
        try {
            return valueOf(name.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    /**
     * Detects database type from connection URL.
     *
     * @param url Connection URL
     * @return DatabaseType or null if unsupported
     */
    public static DatabaseType fromUrl(String url) {
        if (url == null || url.isEmpty()) {
            return null;
        }

        if (url.startsWith("postgresql://")) {
            return POSTGRESQL;
        } else if (url.startsWith("mysql://")) {
            return MYSQL;
        } else if (url.startsWith("mariadb://")) {
            return MYSQL; // Use MySQL driver for MariaDB
        }
        return null;
    }

    /** Quotes a table or column name: with double quotes for PostgreSQL, otherwise with backticks. */
    static String quoteIdentifier(DatabaseType type, String identifier) {
        String quote = type == POSTGRESQL ? "\"" : "`";
        return quote + identifier.replace(quote, quote + quote) + quote;
    }

    public String getName() {
        return name;
    }

    public String getDriverClass() {
        return switch (this) {
            case MYSQL -> MYSQL_DRIVER;
            case POSTGRESQL -> POSTGRESQL_DRIVER;
            case H2 -> H2_DRIVER;
            case SQLITE -> SQLITE_DRIVER;
        };
    }

    /**
     * Initialises the JDBC driver class so its static registration runs before a pool opens.
     *
     * @throws ClassNotFoundException if the driver is missing from the runtime classpath
     */
    void initializeDriver() throws ClassNotFoundException {
        switch (this) {
            case MYSQL -> Class.forName(MYSQL_DRIVER);
            case POSTGRESQL -> Class.forName(POSTGRESQL_DRIVER);
            case H2 -> Class.forName(H2_DRIVER);
            case SQLITE -> Class.forName(SQLITE_DRIVER);
        }
    }

    public int getDefaultPort() {
        return defaultPort;
    }

    public boolean isRemoteDatabase() {
        return this == MYSQL || this == POSTGRESQL;
    }

    public boolean isLocalDatabase() {
        return this == H2 || this == SQLITE;
    }
}
