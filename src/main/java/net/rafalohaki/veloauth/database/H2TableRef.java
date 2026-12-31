package net.rafalohaki.veloauth.database;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.regex.Pattern;

/**
 * Exact name of an H2 table. Table names cannot be bound through {@code ?}, so only plain
 * identifiers are accepted here and every statement built from this record is safe to run.
 */
record H2TableRef(String schema, String table) {

    // Declared first: the constants below are checked against it while the class loads.
    private static final Pattern SAFE_IDENTIFIER = Pattern.compile("\\w+");

    /** Accounts as VeloAuth stores them. */
    static final H2TableRef VELOAUTH_ACCOUNTS = new H2TableRef("public", "auth");
    /** Accounts as LimboAuth stores them when H2 keeps its default uppercase names. */
    static final H2TableRef UPPERCASE_ACCOUNTS = new H2TableRef("PUBLIC", "AUTH");

    H2TableRef {
        if (!isSafe(schema) || !isSafe(table)) {
            throw new IllegalArgumentException("Unexpected H2 table identifier: " + schema + "." + table);
        }
    }

    private static boolean isSafe(String identifier) {
        return identifier != null && SAFE_IDENTIFIER.matcher(identifier).matches();
    }

    String quoted() {
        return "\"" + schema + "\".\"" + table + "\"";
    }

    @SuppressWarnings("java:S2077") // Both identifiers were checked in the constructor
    long countRows(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT COUNT(*) FROM " + quoted())) {
            return rows.next() ? rows.getLong(1) : 0L;
        }
    }
}
