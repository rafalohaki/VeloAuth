package net.rafalohaki.veloauth.database;

import org.slf4j.Logger;
import org.slf4j.Marker;

import java.sql.SQLException;

/**
 * Logs a failed database operation: the operation name and row identifier at error level, and
 * the failure type with the SQLState and vendor code of the wrapped {@link SQLException} at
 * debug level. Neither message includes row values, so nicknames are safe to log.
 */
final class DatabaseFailureLogger {

    private final Logger logger;
    private final Marker marker;

    DatabaseFailureLogger(Logger logger, Marker marker) {
        this.logger = logger;
        this.marker = marker;
    }

    void log(String operation, String identifier, Throwable throwable) {
        if (logger.isErrorEnabled()) {
            logger.error(marker, "Database operation '{}' failed for {}", operation, identifier);
        }
        if (logger.isDebugEnabled()) {
            SQLException sqlException = findSqlException(throwable);
            logger.debug(marker,
                    "Database operation '{}' failure type={} sqlState={} vendorCode={}",
                    operation,
                    throwable == null ? "unknown" : throwable.getClass().getSimpleName(),
                    sqlException == null ? "n/a" : sqlException.getSQLState(),
                    sqlException == null ? 0 : sqlException.getErrorCode());
        }
    }

    private static SQLException findSqlException(Throwable throwable) {
        Throwable current = throwable;
        while (current != null) {
            if (current instanceof SQLException sqlException) {
                return sqlException;
            }
            current = current.getCause();
        }
        return null;
    }
}
