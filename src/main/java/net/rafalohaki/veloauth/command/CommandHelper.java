package net.rafalohaki.veloauth.command;

import net.rafalohaki.veloauth.util.PlayerMessages;

import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;

/**
 * Utility class for common command operations to reduce duplication.
 * Provides reusable methods for validation, messaging, and async execution.
 */
public final class CommandHelper {

    private static final String MSG_KEY_SERVER_SHUTTING_DOWN = "system.shutting_down";
    private static final String MSG_KEY_SERVER_OVERLOADED = "system.overloaded";
    static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");
    static final String ERROR_DATABASE_QUERY = "error.database.query";

    private CommandHelper() {
        // Utility class - prevent instantiation
    }

    /**
     * Validates that command source is a player and returns the player instance.
     *
     * @param source   Command source to validate
     * @param messages Messages for error reporting
     * @return Player instance if valid, null if invalid (error already sent)
     */
    public static Player validatePlayerSource(CommandSource source, Messages messages) {
        if (!(source instanceof Player player)) {
            PlayerMessages.sendIfNotEmpty(source, messages.component("error.player_only", NamedTextColor.RED));
            return null;
        }
        return player;
    }

    /**
     * Player-source + argument-count validation bundled into one call. Returns the player and
     * args when both checks pass; returns {@code null} when either fails (an error message has
     * already been sent to the source). Consolidates the boilerplate that every player command
     * used to copy at the top of its {@code execute}.
     */
    public static CommandInputs requirePlayerAndArgs(
            SimpleCommand.Invocation invocation, Messages messages, Settings settings,
            int requiredArgs, String usageKey) {
        Player player = validatePlayerSource(invocation.source(), messages);
        if (player == null) {
            return null;
        }
        String[] args = invocation.arguments();
        if (args.length != requiredArgs) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, usageKey,
                    NamedTextColor.YELLOW));
            return null;
        }
        return new CommandInputs(player, args);
    }

    /**
     * Player-source check + at-least-one-arg requirement. Used by commands that dispatch on
     * a subcommand keyword (e.g. {@code /2fa setup}).
     */
    public static CommandInputs requirePlayerWithAtLeastOneArg(
            SimpleCommand.Invocation invocation, Messages messages, Settings settings,
            String usageKey) {
        Player player = validatePlayerSource(invocation.source(), messages);
        if (player == null) {
            return null;
        }
        String[] args = invocation.arguments();
        if (args.length == 0) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, usageKey,
                    NamedTextColor.YELLOW));
            return null;
        }
        return new CommandInputs(player, args);
    }

    /**
     * Player + exactly-two-argument unpack shared by the password commands. Captures the password
     * settings snapshot at the same point on the command thread as the callers previously did.
     */
    static PasswordCommandInputs requirePasswordCommandInputs(
            SimpleCommand.Invocation invocation, CommandContext ctx, String usageKey,
            int passwordArgumentIndex, boolean requireConfirmation) {
        CommandInputs inputs = requirePlayerAndArgs(
                invocation, ctx.messages(), ctx.settings(), 2, usageKey);
        if (inputs == null) {
            return null;
        }
        Player player = inputs.player();
        String first = inputs.args()[0];
        String second = inputs.args()[1];
        Settings.PasswordSettings passwordSettings =
                ctx.settings().captureOperationSettings().password();
        if (!requireValidPassword(
                player, inputs.args()[passwordArgumentIndex], passwordSettings,
                ctx.settings(), ctx.messages())) {
            return null;
        }
        if (requireConfirmation
                && !requirePasswordsMatch(player, first, second, ctx.settings(), ctx.messages())) {
            return null;
        }
        ConnectionLifecycleRegistry.Operation operation =
                ctx.captureConnectionOperation(player);
        if (operation == null) {
            return null;
        }
        return new PasswordCommandInputs(player, first, second, passwordSettings, operation);
    }

    record PasswordCommandInputs(Player player, String first, String second,
                                 Settings.PasswordSettings passwordSettings,
                                 ConnectionLifecycleRegistry.Operation operation) {
    }

    /**
     * Carrier for the result of {@link #requirePlayerAndArgs(SimpleCommand.Invocation, Messages, Settings, int, String)}
     * — keeps the (player, args) pair as one return value so callers don't repeat the early-return guard.
     */
    public record CommandInputs(Player player, String[] args) {
        // Explicit equals/hashCode/toString so the String[] field is compared/printed by
        // content (Arrays.*) rather than by the record-default array identity. Callers only
        // unpack this immediately, but a content-based contract avoids surprises if it ever
        // lands in a collection or assertion.
        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            return o instanceof CommandInputs(Player otherPlayer, String[] otherArgs)
                    && Objects.equals(player, otherPlayer)
                    && Arrays.equals(args, otherArgs);
        }

        @Override
        public int hashCode() {
            return 31 * Objects.hashCode(player) + Arrays.hashCode(args);
        }

        @Override
        public String toString() {
            return "CommandInputs[player=" + player + ", args=<redacted>, argCount=" + args.length + "]";
        }
    }

    /**
     * {@link SimpleCommand#hasPermission} helper for commands that should only be reachable
     * while the player is parked on the auth limbo. Console always returns {@code true}.
     */
    public static boolean isPlayerOnAuthServer(SimpleCommand.Invocation invocation, CommandContext ctx) {
        if (!(invocation.source() instanceof Player player)) {
            return true;
        }
        return ctx.plugin().getConnectionManager().isPlayerOnAuthServer(player);
    }

    /**
     * Permission gate for authentication commands. An authorized player with a matching active
     * session no longer needs password commands even if a delayed transfer still leaves them on
     * limbo. An authorized player whose session expired keeps the commands visible so recovery
     * remains possible.
     */
    public static boolean isPlayerOnAuthServerAndNeedsAuthentication(
            SimpleCommand.Invocation invocation, CommandContext ctx) {
        if (!(invocation.source() instanceof Player player)) {
            return true;
        }
        if (!isPlayerOnAuthServer(invocation, ctx)) {
            return false;
        }
        String playerIp = PlayerAddressUtils.getPlayerIp(player);
        boolean authorized = ctx.authCache().isPlayerAuthorized(player.getUniqueId(), playerIp);
        boolean activeSession = ctx.authCache().hasActiveSession(
                player.getUniqueId(), player.getUsername(), playerIp);
        return !authorized || !activeSession;
    }

    /**
     * Checks whether a player holds both a matching authorization cache entry and an active
     * session for their current IP address.
     */
    public static boolean isPlayerFullyAuthorized(Player player, AuthCache authCache) {
        String playerIp = PlayerAddressUtils.getPlayerIp(player);
        return authCache.isPlayerAuthorized(player.getUniqueId(), playerIp)
                && authCache.hasActiveSession(player.getUniqueId(), player.getUsername(), playerIp);
    }

    /**
     * {@link SimpleCommand#hasPermission} helper for commands that require an already-authorized
     * player with an active session (e.g. {@code /changepassword}). Console always returns {@code true}.
     */
    public static boolean isPlayerAuthorized(SimpleCommand.Invocation invocation, CommandContext ctx) {
        if (!(invocation.source() instanceof Player player)) {
            return true;
        }
        return isPlayerFullyAuthorized(player, ctx.authCache());
    }

    /**
     * {@link SimpleCommand#hasPermission} helper for admin commands: requires
     * {@code veloauth.admin}, and when invoked by a player also requires full authentication.
     */
    private static boolean isPlayerAuthorizedForAdmin(Player player, CommandContext ctx) {
        if (isPlayerFullyAuthorized(player, ctx.authCache())) {
            return true;
        }
        return player.isOnlineMode() && ctx.captureConnectionOperation(player) != null;
    }

    public static boolean isAuthorizedAdmin(SimpleCommand.Invocation invocation, CommandContext ctx) {
        CommandSource source = invocation.source();
        if (!source.hasPermission("veloauth.admin")) {
            return false;
        }
        return !(source instanceof Player player)
                || isPlayerAuthorizedForAdmin(player, ctx);
    }

    /**
     * Runs {@link ValidationUtils#validatePassword} and short-circuits the caller with a player
     * error message when the password is rejected.
     *
     * @return {@code true} when the password passes policy; {@code false} after sending the error.
     */
    public static boolean requireValidPassword(
            Player player, String password, Settings settings, Messages messages) {
        return requireValidPassword(
                player, password, settings.getPasswordSettings(), settings, messages);
    }

    private static boolean requireValidPassword(
            Player player, String password, Settings.PasswordSettings passwordSettings,
            Settings settings, Messages messages) {
        ValidationUtils.ValidationResult result =
                ValidationUtils.validatePassword(password, passwordSettings, messages);
        return sendValidationErrorIfAny(player, settings, messages, result);
    }

    /**
     * Runs {@link ValidationUtils#validatePasswordMatch} and short-circuits the caller with a
     * player error message when the two passwords disagree.
     */
    public static boolean requirePasswordsMatch(
            Player player, String password, String confirm, Settings settings, Messages messages) {
        ValidationUtils.ValidationResult result =
                ValidationUtils.validatePasswordMatch(password, confirm, messages);
        return sendValidationErrorIfAny(player, settings, messages, result);
    }

    private static boolean sendValidationErrorIfAny(
            Player player, Settings settings, Messages messages,
            ValidationUtils.ValidationResult result) {
        if (result.valid()) {
            return true;
        }
        if (result.messageKey() != null) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, result.messageKey(),
                    NamedTextColor.RED, result.messageArguments().toArray()));
        } else {
            PlayerMessages.sendIfNotEmpty(player, messages.componentFromResolvedText(
                    result.getErrorMessage(), NamedTextColor.RED));
        }
        return false;
    }

    /**
     * Convenience wrapper: gate by admin permission, then run {@code body} with the unpacked
     * {@code (source, args)}. Callers that need the typical "permission check → bail on null →
     * unpack inputs" boilerplate use this directly instead of repeating those 6-7 lines.
     */
    public static void runAsAdmin(SimpleCommand.Invocation invocation, Messages messages,
                                  java.util.function.BiConsumer<CommandSource, String[]> body) {
        CommandSource source = invocation.source();
        if (!checkAdminPermission(source, messages)) {
            return;
        }
        body.accept(source, invocation.arguments());
    }

    /**
     * Convenience wrapper for admin commands that additionally enforces full player
     * authentication when invoked by a {@link Player} (console remains unaffected).
     */
    public static void runAsAuthorizedAdmin(SimpleCommand.Invocation invocation, CommandContext ctx,
                                            java.util.function.BiConsumer<CommandSource, String[]> body) {
        CommandSource source = invocation.source();
        if (!checkAdminPermission(source, ctx.messages())) {
            return;
        }
        if (source instanceof Player player && !isPlayerAuthorizedForAdmin(player, ctx)) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(
                    player, ctx.settings(), ctx.messages(), "auth.must_login", NamedTextColor.RED));
            return;
        }
        body.accept(source, invocation.arguments());
    }

    /**
     * Checks if source has admin permission and sends error message if not.
     *
     * @param source   Command source to check
     * @param messages Messages for error reporting
     * @return true if has permission, false if not (error already sent)
     */
    public static boolean checkAdminPermission(CommandSource source, Messages messages) {
        if (!source.hasPermission("veloauth.admin")) {
            PlayerMessages.sendIfNotEmpty(source, messages.component("error.permission", NamedTextColor.RED));
            return false;
        }
        return true;
    }

    /**
     * Sends an error message to the command source.
     *
     * @param source  Command source to send message to
     * @param message Error message to send
     */
    public static void sendError(CommandSource source, String message) {
        PlayerMessages.sendIfNotEmpty(source, ValidationUtils.createErrorComponent(message));
    }

    /**
     * Sends a localized error message to the command source.
     *
     * @param source   Command source to send message to
     * @param messages Messages for localization
     * @param key      Message key to localize
     */
    public static void sendError(CommandSource source, Messages messages, String key) {
        PlayerMessages.sendIfNotEmpty(source, messages.component(key, NamedTextColor.RED));
    }

    /**
     * Resolves a command status/error message for a specific audience.
     */
    @FunctionalInterface
    private interface MessageResolver {
        net.kyori.adventure.text.Component component(
                String key, NamedTextColor color, Object... args);
    }

    /**
     * Handles async command exceptions (PMD CPD fix - extracted duplicate error handling).
     *
     * @param throwable Exception that occurred
     * @param resolver  Resolver for the target audience
     * @param errorKey  Message key for database errors
     */
    private static void handleAsyncCommandException(
            Throwable throwable, MessageResolver resolver, String errorKey,
            java.util.function.Consumer<net.kyori.adventure.text.Component> messageSender) {
        Throwable cause = unwrapCompletionException(throwable);
        if (cause instanceof java.util.concurrent.RejectedExecutionException) {
            messageSender.accept(resolver.component(MSG_KEY_SERVER_OVERLOADED, NamedTextColor.RED));
        } else {
            messageSender.accept(resolver.component(errorKey, NamedTextColor.RED));
        }
    }

    private static Throwable unwrapCompletionException(Throwable throwable) {
        Throwable current = throwable;
        while (current instanceof java.util.concurrent.CompletionException && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    /**
     * Executes a command asynchronously with standard exception handling.
     *
     * @param task     Command task to execute
     * @param messages Messages for error reporting
     * @param source   Command source for error messages
     * @param errorKey Message key for database errors
     */
    public static void runAsyncCommand(Runnable task, Messages messages,
                                       CommandSource source, String errorKey) {
        runAsyncCommand(task, messages::component, errorKey, message -> PlayerMessages.sendIfNotEmpty(source, message));
    }

    static void runAsyncCommand(
            Runnable task, Player player, Settings settings, Messages messages,
            String errorKey,
            java.util.function.Consumer<net.kyori.adventure.text.Component> messageSender) {
        runAsyncCommand(task,
                (key, color, args) -> playerMessage(player, settings, messages, key, color, args),
                errorKey, messageSender);
    }

    private static void runAsyncCommand(
            Runnable task, MessageResolver resolver, String errorKey,
            java.util.function.Consumer<net.kyori.adventure.text.Component> messageSender) {
        CompletableFuture<Void> future = submitAsyncCommand(task, resolver, messageSender);
        if (future == null) {
            return;
        }
        // skipcq: JAVA-W1087 - Future handled with exceptionally, fire-and-forget operation
        future.exceptionally(throwable -> {
            handleAsyncCommandException(throwable, resolver, errorKey, messageSender);
            return null;
        });
    }

    /**
     * Executes a command asynchronously with timeout and standard exception handling.
     *
     * @param task       Command task to execute
     * @param messages   Messages for error reporting
     * @param source     Command source for error messages
     * @param errorKey   Message key for database errors
     * @param timeoutKey Message key for timeout errors
     */
    // The delegation drops `source` from the middle of the signature and re-adds it as the
    // trailing message consumer; errorKey and timeoutKey keep their relative order, which is
    // what the analyzer's positional-name heuristic misreads as swapped parameters.
    @SuppressWarnings("java:S2234")
    public static void runAsyncCommandWithTimeout(Runnable task, Messages messages,
                                                  CommandSource source, String errorKey, String timeoutKey) {
        runAsyncCommandWithTimeout(
                task, messages::component, errorKey, message -> PlayerMessages.sendIfNotEmpty(source, message),
                () -> PlayerMessages.sendIfNotEmpty(source, messages.component(timeoutKey, NamedTextColor.RED)));
    }

    static void runAsyncCommandWithTimeout(
            Runnable task, Player player, Settings settings, Messages messages,
            String errorKey,
            java.util.function.Consumer<net.kyori.adventure.text.Component> messageSender,
            Runnable timeoutHandler) {
        runAsyncCommandWithTimeout(task,
                (key, color, args) -> playerMessage(player, settings, messages, key, color, args),
                errorKey, messageSender, timeoutHandler);
    }

    private static void runAsyncCommandWithTimeout(
            Runnable task, MessageResolver resolver, String errorKey,
            java.util.function.Consumer<net.kyori.adventure.text.Component> messageSender,
            Runnable timeoutHandler) {
        CompletableFuture<Void> future = submitAsyncCommand(task, resolver, messageSender);
        if (future == null) {
            return;
        }
        // skipcq: JAVA-W1087 - Future handled with exceptionally, fire-and-forget operation
        future.orTimeout(30, java.util.concurrent.TimeUnit.SECONDS)
                .exceptionally(throwable -> {
                    Throwable cause = unwrapCompletionException(throwable);
                    if (cause instanceof java.util.concurrent.TimeoutException) {
                        timeoutHandler.run();
                    } else {
                        handleAsyncCommandException(cause, resolver, errorKey, messageSender);
                    }
                    return null;
                });
    }

    private static CompletableFuture<Void> submitAsyncCommand(
            Runnable task, MessageResolver resolver,
            java.util.function.Consumer<net.kyori.adventure.text.Component> messageSender) {
        if (VirtualThreadExecutorProvider.isShutdown()) {
            messageSender.accept(resolver.component(
                    MSG_KEY_SERVER_SHUTTING_DOWN, NamedTextColor.RED));
            return null;
        }
        try {
            return CompletableFuture.runAsync(
                    task, VirtualThreadExecutorProvider.getVirtualExecutor());
        } catch (java.util.concurrent.RejectedExecutionException _) {
            messageSender.accept(resolver.component(
                    MSG_KEY_SERVER_SHUTTING_DOWN, NamedTextColor.RED));
            return null;
        }
    }
}
