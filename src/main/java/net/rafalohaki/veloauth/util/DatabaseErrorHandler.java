package net.rafalohaki.veloauth.util;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager.DbResult;
import net.rafalohaki.veloauth.i18n.Messages;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.function.Consumer;
import java.util.function.Supplier;

import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;

/**
 * Utility class for consistent database error handling across the application.
 * Provides standardized error logging and user messaging for database operations.
 * <p>
 * Thread-safe: stateless utility methods.
 */
public final class DatabaseErrorHandler {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");

    private DatabaseErrorHandler() {
        // Utility class - prevent instantiation
    }

    private static final String DEFAULT_ERROR_KEY = "error.database.query";

    /**
     * Handles database errors for Player commands with standardized logging and messaging.
     *
     * @param result    Database result to check for errors
     * @param player    Player to send error message to
     * @param operation Description of the operation being performed
     * @param logger    Logger instance for error logging
     * @param messages  Messages instance for localized error messages
     * @param settings  Settings controlling client-language detection
     * @return true if there was a database error (handled), false if operation can continue
     */
    public static boolean handleError(DbResult<?> result, Player player, String operation,
                                      Logger logger, Messages messages, Settings settings) {
        return handleErrorWithKey(
                result, player, operation, logger, messages, settings, DEFAULT_ERROR_KEY);
    }

    /** Handles a player DB error while delegating delivery to an owner-aware message fence. */
    public static boolean handleError(
            DbResult<?> result, Player player, String operation, Logger logger, Messages messages,
            Settings settings, Consumer<Component> messageSender) {
        return handleError(result, new DatabaseErrorContext(
                player.getUsername(), operation, logger, messages, settings, player, messageSender));
    }

    /**
     * Handles an owner-fenced DB error using an identifier captured before asynchronous work,
     * so a connection retired meanwhile is never read on the success path.
     */
    public static boolean handleError(DbResult<?> result, DatabaseErrorContext context) {
        return handleErrorCore(result, context.identifier(), context.operation(), context.logger(),
                () -> playerMessage(context.player(), context.settings(), context.messages(),
                        DEFAULT_ERROR_KEY, NamedTextColor.RED),
                context.messageSender());
    }

    /**
     * Everything a player-scoped database error needs beyond the result itself: the identifier
     * captured before asynchronous work, the operation label, the diagnostics, and the
     * owner-fenced message sender.
     */
    public record DatabaseErrorContext(
            String identifier, String operation, Logger logger, Messages messages,
            Settings settings, Player player, Consumer<Component> messageSender) {
    }

    /**
     * Handles database errors for CommandSource (admin commands) with standardized logging and messaging.
     *
     * @param result     Database result to check for errors
     * @param source     CommandSource to send error message to
     * @param identifier Identifier for the operation (e.g., player nickname)
     * @param operation  Description of the operation being performed
     * @param logger     Logger instance for error logging
     * @param messages   Messages instance for localized error messages
     * @return true if there was a database error (handled), false if operation can continue
     */
    public static boolean handleError(DbResult<?> result, CommandSource source, String identifier,
                                      String operation, Logger logger, Messages messages) {
        return handleErrorCore(result, identifier, operation, logger,
                () -> messages.component(DEFAULT_ERROR_KEY, NamedTextColor.RED),
                message -> PlayerMessages.sendIfNotEmpty(source, message));
    }

    /**
     * Handles database errors with custom error message key.
     *
     * @param result    Database result to check for errors
     * @param player    Player to send error message to
     * @param operation Description of the operation being performed
     * @param logger    Logger instance for error logging
     * @param messages  Messages instance for localized error messages
     * @param settings  Settings controlling client-language detection
     * @param errorKey  Custom message key for error message
     * @return true if there was a database error (handled), false if operation can continue
     */
    public static boolean handleErrorWithKey(DbResult<?> result, Player player, String operation,
                                             Logger logger, Messages messages, Settings settings,
                                             String errorKey) {
        return handleErrorCore(result, player.getUsername(), operation, logger,
                () -> playerMessage(player, settings, messages, errorKey, NamedTextColor.RED),
                message -> PlayerMessages.sendIfNotEmpty(player, message));
    }

    /**
     * Core error handling logic shared by all handleError variants.
     */
    private static boolean handleErrorCore(DbResult<?> result, String identifier, String operation,
                                           Logger logger,
                                           Supplier<Component> errorMessage,
                                           Consumer<Component> messageSender) {
        if (!result.isDatabaseError()) {
            return false;
        }
        logDatabaseError(logger, operation, identifier, result.getErrorMessage());
        messageSender.accept(errorMessage.get());
        return true;
    }

    /**
     * Logs database error with standardized format.
     */
    private static void logDatabaseError(Logger logger, String operation, String identifier, String errorMessage) {
        if (logger.isErrorEnabled()) {
            logger.error(SECURITY_MARKER, "[DATABASE ERROR] {} failed for {}: {}",
                    operation, identifier, errorMessage);
        }
    }
}
