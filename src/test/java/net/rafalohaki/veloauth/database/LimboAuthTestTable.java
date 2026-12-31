package net.rafalohaki.veloauth.database;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;

/** The AUTH table as LimboAuth creates and fills it, for the migration tests. */
final class LimboAuthTestTable {

    private LimboAuthTestTable() {
    }

    static void create(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE AUTH (
                        NICKNAME VARCHAR(255) NOT NULL,
                        LOWERCASENICKNAME VARCHAR(255) NOT NULL PRIMARY KEY,
                        HASH VARCHAR(255) NOT NULL,
                        IP VARCHAR(255),
                        TOTPTOKEN VARCHAR(255),
                        REGDATE BIGINT,
                        UUID VARCHAR(255),
                        PREMIUMUUID VARCHAR(255),
                        LOGINIP VARCHAR(255),
                        LOGINDATE BIGINT,
                        ISSUEDTIME BIGINT
                    )
                    """);
        }
    }

    /** Adds one account. LimboAuth stores a missing password, TOTP secret or premium UUID as an empty text. */
    static void insert(Connection connection, Account account) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO AUTH VALUES (?, LOWER(?), ?, ?, ?, 1700000000000, ?, ?, ?, 1700000001000, 1700000000000)
                """)) {
            statement.setString(1, account.nickname());
            statement.setString(2, account.nickname());
            statement.setString(3, account.hash());
            statement.setString(4, account.ip());
            statement.setString(5, account.totpToken());
            statement.setString(6, account.uuid());
            statement.setString(7, account.premiumUuid());
            statement.setString(8, account.ip());
            statement.executeUpdate();
        }
    }

    record Account(String nickname, String hash, String ip, String totpToken, String uuid, String premiumUuid) {
    }
}
