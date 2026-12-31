package net.rafalohaki.veloauth.database;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.OptionalInt;

/**
 * Reads the storage format from the header of an H2 {@code .mv.db} file without opening the
 * database. H2 keeps two copies of the header and the one with the higher version is current.
 */
final class H2MvStoreHeader {

    private static final int BLOCK_SIZE = 4096;
    private static final int HEXADECIMAL = 16;
    private static final Header UNREADABLE = new Header(-1, -1L);

    private record Header(int format, long version) {
    }

    private H2MvStoreHeader() {
    }

    /** Returns the format number, or empty when the file is not an MVStore database. */
    static OptionalInt readFormat(Path mvDbFile) throws SQLException {
        byte[] bytes;
        try (InputStream input = Files.newInputStream(mvDbFile)) {
            bytes = input.readNBytes(BLOCK_SIZE * 2);
        } catch (IOException e) {
            // Windows blocks reads of a locked file. Skipping the upgrade here could start VeloAuth
            // with an empty account table once the other proxy releases the file.
            throw new SQLException("Cannot read H2 database " + mvDbFile + ", it may be in use. "
                    + "Stop any other proxy or tool using this database first: " + e.getMessage(), e);
        }
        Header first = parseBlock(bytes, 0);
        Header second = parseBlock(bytes, BLOCK_SIZE);
        boolean secondIsCurrent = second.format() > 0
                && (first.format() <= 0 || second.version() >= first.version());
        int format = (secondIsCurrent ? second : first).format();
        return format > 0 ? OptionalInt.of(format) : OptionalInt.empty();
    }

    private static Header parseBlock(byte[] bytes, int offset) {
        int limit = Math.min(bytes.length, offset + BLOCK_SIZE);
        if (limit - offset < 2 || bytes[offset] != 'H' || bytes[offset + 1] != ':') {
            return UNREADABLE;
        }
        int end = offset;
        while (end < limit && bytes[end] != '\n' && bytes[end] != '\r' && bytes[end] != 0) {
            end++;
        }
        return parseLine(new String(bytes, offset, end - offset, StandardCharsets.ISO_8859_1));
    }

    /** Parses {@code key:value} pairs separated by commas. H2 writes every number in hexadecimal. */
    private static Header parseLine(String line) {
        long format = -1L;
        long version = -1L;
        for (String token : line.split(",")) {
            if (token.startsWith("format:")) {
                format = parseHexOrNegative(token);
            } else if (token.startsWith("version:")) {
                version = parseHexOrNegative(token);
            }
        }
        return new Header((int) format, version);
    }

    private static long parseHexOrNegative(String token) {
        try {
            return Long.parseLong(token.substring(token.indexOf(':') + 1).trim(), HEXADECIMAL);
        } catch (NumberFormatException _) {
            return -1L;
        }
    }
}
