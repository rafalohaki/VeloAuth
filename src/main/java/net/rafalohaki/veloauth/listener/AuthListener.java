package net.rafalohaki.veloauth.listener;

import net.rafalohaki.veloauth.util.PlayerMessages;

import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.mojang.brigadier.tree.CommandNode;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.command.PlayerAvailableCommandsEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.event.player.PlayerChatEvent;
import com.velocitypowered.api.event.player.ServerConnectedEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.crypto.IdentifiedKey;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import static com.velocitypowered.api.event.ResultedEvent.ComponentResult;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.auth.ConflictModeService;
import net.rafalohaki.veloauth.auth.totp.PendingTotpState;
import net.rafalohaki.veloauth.auth.totp.PendingTotpStore;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.connection.ConnectionManager;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.database.DatabaseManager.DbResult;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry.Operation;
import net.rafalohaki.veloauth.util.FloodgateDetector;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import static net.rafalohaki.veloauth.util.PlayerMessages.playerMessage;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.inject.Inject;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Velocity authentication listener: premium detection and routing decisions. Premium,
 * conflict and first-connection work is delegated to package-private collaborators, and every
 * connection-bound outcome is applied only while its lifecycle generation is current.
 */
public class AuthListener {

    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");
    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");
    private static final Duration PENDING_LOGIN_TTL = Duration.ofSeconds(30);
    private static final String MSG_CONNECTION_ERROR_DATABASE = "connection.error.database";
    private static final String MSG_CONNECTION_ERROR_GENERIC = "connection.error.generic";
    private static final Set<String> PRE_AUTH_ALLOWED_COMMANDS =
            Set.of("login", "log", "l", "register", "reg", "logout");
    private static final Set<String> TWO_FACTOR_COMMANDS =
            Set.of("2fa", "totp", "twofa");

    // Guards duplicate concurrent PreLogin events; a reconnect may replace an abandoned attempt.
    private final Cache<String, PendingLoginAttempt> pendingLogins = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterWrite(PENDING_LOGIN_TTL)
            .build();

    /**
     * Hand-off from GameProfileRequestEvent to LoginEvent: {@code false} until the Mojang profile is
     * bound. A login without a {@code true} entry is denied.
     */
    private final Cache<ProfileBinding, Boolean> profileBindings = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterWrite(PENDING_LOGIN_TTL)
            .build();

    private final VeloAuth plugin;
    private final AuthCache authCache;
    private final Settings settings;
    private final Logger logger;
    private final Messages messages;
    private final DatabaseManager databaseManager;
    private final PreLoginHandler preLoginHandler;
    private final PostLoginHandler postLoginHandler;
    private final ConnectionManager connectionManager;
    private final ConnectionLifecycleRegistry connectionLifecycleRegistry;
    private final UuidVerificationHandler uuidVerificationHandler;
    private final ServerRouteGuard serverRouteGuard;
    private final FirstConnectionRouter firstConnectionRouter;
    private final PremiumLoginDecider premiumLoginDecider;

    @Inject
    public AuthListener(VeloAuth plugin,
            AuthCache authCache,
            Settings settings,
            PreLoginHandler preLoginHandler,
            PostLoginHandler postLoginHandler,
            ConnectionManager connectionManager,
            DatabaseManager databaseManager,
            Messages messages) {
        this.plugin = plugin;
        this.authCache = authCache;
        this.settings = settings;
        this.logger = plugin.getLogger();
        this.databaseManager = databaseManager;
        this.messages = messages;
        this.connectionManager = java.util.Objects.requireNonNull(connectionManager, 
            "ConnectionManager cannot be null - initialization failed");
        this.connectionLifecycleRegistry = plugin.getConnectionLifecycleRegistry();
        this.preLoginHandler = java.util.Objects.requireNonNull(preLoginHandler, 
            "PreLoginHandler cannot be null - initialization failed");
        this.postLoginHandler = java.util.Objects.requireNonNull(postLoginHandler, 
            "PostLoginHandler cannot be null - initialization failed");
        this.uuidVerificationHandler = new UuidVerificationHandler(databaseManager, authCache, logger,
                plugin::getAuditLogService,
                new ConflictModeService(databaseManager, settings.getConflictModeTtlHours()));
        this.serverRouteGuard = new ServerRouteGuard(
                connectionLifecycleRegistry, connectionManager, settings, messages, logger);
        this.firstConnectionRouter = new FirstConnectionRouter(
                connectionManager, connectionLifecycleRegistry, serverRouteGuard, logger);
        this.premiumLoginDecider = new PremiumLoginDecider(
                preLoginHandler, databaseManager, messages, logger);

        if (logger.isDebugEnabled()) {
            logger.debug(messages.get("connection.listener.registered"));
        }
    }

    private static String resolveBlockReason(boolean isAuthorized, boolean hasActiveSession) {
        if (!isAuthorized) {
            return "unauthorized";
        }
        if (!hasActiveSession) {
            return "no active session";
        }
        return "UUID mismatch";
    }

    private void refreshPremiumAuthorization(Player player, String playerIp) {
        net.rafalohaki.veloauth.listener.PremiumAuthorizer.authorize(player, playerIp, authCache);
        if (logger.isDebugEnabled()) {
            logger.debug(AUTH_MARKER, "Refreshed premium authorization for {} (expired cache re-created)",
                    player.getUsername());
        }
    }

    private boolean refreshPremiumAuthorizationIfCurrent(
            Player player, String playerIp, Operation operation) {
        return connectionLifecycleRegistry.runIfCurrent(operation,
                () -> refreshPremiumAuthorization(player, playerIp));
    }

    /**
     * Premium is resolved before UUID verification. Fast checks stay synchronous; premium
     * resolution and the DB lookup run as an EventTask, so Netty IO is never blocked.
     */
    @Subscribe(priority = Short.MAX_VALUE)
    public EventTask onPreLogin(PreLoginEvent event) {
        String username = event.getUsername();
        Settings.OperationSettings operationSettings = settings.captureOperationSettings();
        Settings.PremiumSettings premiumSettings = operationSettings.premium();
        Settings.FloodgateSettings floodgateSettings = operationSettings.floodgate();
        String pendingLoginKey = createPendingLoginKey(event, username);
        PendingLoginAttempt pendingLoginAttempt = acquirePendingLogin(pendingLoginKey, event.getConnection());
        if (logger.isDebugEnabled()) {
            logger.debug("PreLogin: {}", username);
        }

        if (pendingLoginAttempt == null) {
            logger.warn(SECURITY_MARKER, "[DUPLICATE PRELOGIN] {} from {} - already connecting, denying",
                    username, pendingLoginKey);
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    messages.component("connection.already_connecting", NamedTextColor.RED)));
            return null;
        }

        if (!validatePreLoginConditions(event, username)) {
            releasePendingLogin(pendingLoginKey, pendingLoginAttempt);
            return null;
        }

        if (floodgateSettings.isEnabled()) {
            return EventTask.resumeWhenComplete(handleFloodgateAwarePreLoginAsync(
                    event, username, premiumSettings, floodgateSettings)
                    .whenComplete((result, throwable) ->
                            releasePendingLogin(pendingLoginKey, pendingLoginAttempt)));
        }

        if (!premiumSettings.isCheckEnabled()) {
            logger.debug("Premium check disabled in config - forcing offline mode for {}", username);
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            releasePendingLogin(pendingLoginKey, pendingLoginAttempt);
            return null;
        }

        return EventTask.resumeWhenComplete(premiumLoginDecider.resolve(event, username, premiumSettings)
                .whenComplete((result, throwable) -> releasePendingLogin(pendingLoginKey, pendingLoginAttempt)));
    }

    private CompletableFuture<Void> handleFloodgateAwarePreLoginAsync(
            PreLoginEvent event,
            String username,
            Settings.PremiumSettings premiumSettings,
            Settings.FloodgateSettings floodgateSettings) {
        return isFloodgatePreLoginAsync(username, floodgateSettings)
                .thenCompose(floodgatePlayer -> {
                    // Floodgate already authenticated this Bedrock connection; the scan is O(n).
                    if (Boolean.TRUE.equals(floodgatePlayer)) {
                        logger.info(AUTH_MARKER,
                                "Floodgate player {} detected during pre-login - skipping Mojang resolution",
                                username);
                        event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
                        return CompletableFuture.completedFuture(null);
                    }
                    if (!premiumSettings.isCheckEnabled()) {
                        logger.debug("Premium check disabled in config - forcing offline mode for {}", username);
                        event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
                        return CompletableFuture.completedFuture(null);
                    }
                    return premiumLoginDecider.resolve(event, username, premiumSettings);
                });
    }

    private CompletableFuture<Boolean> isFloodgatePreLoginAsync(
            String username,
            Settings.FloodgateSettings floodgateSettings) {
        if (!floodgateSettings.isEnabled()) {
            return CompletableFuture.completedFuture(false);
        }
        return CompletableFuture.supplyAsync(
                () -> RoutingPolicy.isFloodgatePreLogin(username, floodgateSettings),
                VirtualThreadExecutorProvider.getVirtualExecutor());
    }

    private PendingLoginAttempt acquirePendingLogin(String key, InboundConnection connection) {
        PendingLoginAttempt candidate = new PendingLoginAttempt(connection);
        AtomicBoolean acquired = new AtomicBoolean();
        pendingLogins.asMap().compute(key, (ignored, existing) -> {
            if (existing == null || !existing.connection().isActive()) {
                acquired.set(true);
                return candidate;
            }
            return existing;
        });
        return acquired.get() ? candidate : null;
    }

    private void releasePendingLogin(String key, PendingLoginAttempt attempt) {
        pendingLogins.asMap().remove(key, attempt);
    }

    private String createPendingLoginKey(PreLoginEvent event, String username) {
        String normalizedUsername = username.toLowerCase(Locale.ROOT);
        InetAddress address = PlayerAddressUtils.getAddressFromPreLogin(event);
        if (address != null) {
            return normalizedUsername + '|' + address.getHostAddress();
        }

        SocketAddress remoteAddress = event.getConnection() != null ? event.getConnection().getRemoteAddress() : null;
        if (remoteAddress != null) {
            return normalizedUsername + '|' + remoteAddress;
        }

        return normalizedUsername + "|connection:" + System.identityHashCode(event.getConnection());
    }

    private boolean validatePreLoginConditions(PreLoginEvent event, String username) {
        if (!validatePluginInitialized(event, username)) {
            return false;
        }
        if (!validateHandlerInitialized(event, username)) {
            return false;
        }
        if (!validateUsername(event, username)) {
            return false;
        }
        return !checkBruteForceBlocked(event);
    }

    private boolean validatePluginInitialized(PreLoginEvent event, String username) {
        if (!plugin.isInitialized()) {
            logger.warn("STARTUP BLOCK: Player {} tried to connect before VeloAuth fully initialized - PreLogin block", username);
            return denyPreLogin(event, "system.starting", "VeloAuth is starting. Please wait.");
        }
        return true;
    }

    private boolean validateHandlerInitialized(PreLoginEvent event, String username) {
        if (preLoginHandler == null) {
            logger.error("CRITICAL: PreLoginHandler is null during event processing for player {}", username);
            return denyPreLogin(event, "system.init_error", "System initialization error.");
        }
        return true;
    }

    private boolean denyPreLogin(PreLoginEvent event, String key, String fallback) {
        event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                localizedOrFallback(key, fallback, NamedTextColor.RED)));
        return false;
    }

    private boolean validateUsername(PreLoginEvent event, String username) {
        if (!preLoginHandler.isValidUsername(username)) {
            logger.warn(SECURITY_MARKER, "[USERNAME VALIDATION FAILED] {} - invalid format", username);
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    messages.component("validation.username.invalid", NamedTextColor.RED)));
            return false;
        }
        return true;
    }

    private boolean checkBruteForceBlocked(PreLoginEvent event) {
        InetAddress playerAddress = PlayerAddressUtils.getAddressFromPreLogin(event);
        if (preLoginHandler.isBruteForceBlocked(playerAddress, event.getUsername())) {
            if (logger.isWarnEnabled()) {
                String playerIp = playerAddress != null ? playerAddress.getHostAddress() : "unknown";
                logger.warn(SECURITY_MARKER, "[BRUTE FORCE BLOCK] IP {} blocked", playerIp);
            }
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    messages.component("security.brute_force.blocked", NamedTextColor.RED)));
            return true;
        }
        return false;
    }

    @Subscribe(priority = Short.MAX_VALUE)
    public EventTask onGameProfileRequest(GameProfileRequestEvent event) {
        Settings.OperationSettings operationSettings = settings.captureOperationSettings();
        Settings.PremiumSettings premiumSettings = operationSettings.premium();
        Settings.FloodgateSettings floodgateSettings = operationSettings.floodgate();
        if (!premiumSettings.isCheckEnabled() || !event.isOnlineMode()) {
            return null;
        }

        ProfileBinding binding = profileBinding(event.getUsername(), event.getConnection());
        profileBindings.put(binding, Boolean.FALSE);
        UUID verifiedPremiumUuid = event.getOriginalProfile().getId();
        if (verifiedPremiumUuid == null) {
            logger.error(PREMIUM_MARKER,
                    "Missing Mojang-verified UUID for {} - login will be denied",
                    event.getUsername());
            return null;
        }
        if (isBedrockProfile(verifiedPremiumUuid, floodgateSettings)) {
            profileBindings.put(binding, Boolean.TRUE);
            return null;
        }

        CompletableFuture<Void> reconciliation = isFloodgatePreLoginAsync(
                event.getUsername(), floodgateSettings)
                .thenCompose(floodgatePlayer -> {
                    if (Boolean.TRUE.equals(floodgatePlayer)) {
                        profileBindings.put(binding, Boolean.TRUE);
                        return CompletableFuture.completedFuture(null);
                    }
                    return reconcileVerifiedProfile(event, verifiedPremiumUuid, binding);
                })
                .exceptionally(throwable -> {
                    profileBindings.put(binding, Boolean.FALSE);
                    logger.error(PREMIUM_MARKER,
                            "Unexpected error reconciling Mojang-verified profile for {} - login will be denied",
                            event.getUsername(), throwable);
                    return null;
                });
        return EventTask.resumeWhenComplete(reconciliation);
    }

    private CompletableFuture<Void> reconcileVerifiedProfile(
            GameProfileRequestEvent event, UUID verifiedPremiumUuid, ProfileBinding profileBinding) {
        return databaseManager.reconcileVerifiedPremiumProfile(event.getUsername(), verifiedPremiumUuid)
                .handle((dbResult, throwable) -> {
                    if (throwable != null || dbResult == null || dbResult.isDatabaseError()
                            || dbResult.getValue() == null) {
                        logger.error(PREMIUM_MARKER,
                                "Unable to bind Mojang-verified profile for {} - login will be denied",
                                event.getUsername(), throwable);
                        return null;
                    }

                    DatabaseManager.PremiumProfileBinding binding = dbResult.getValue();
                    authCache.addPremiumPlayer(event.getUsername(), binding.verifiedPremiumUuid());
                    event.setGameProfile(event.getOriginalProfile().withId(binding.backendUuid()));
                    profileBindings.put(profileBinding, Boolean.TRUE);
                    return null;
                });
    }

    private static boolean isBedrockProfile(
            UUID profileUuid,
            Settings.FloodgateSettings floodgateSettings) {
        return floodgateSettings.isEnabled()
                && FloodgateDetector.isBedrockPlayer(profileUuid);
    }

    private static ProfileBinding profileBinding(String username, InboundConnection connection) {
        SocketAddress remoteAddress = connection != null ? connection.getRemoteAddress() : null;
        return new ProfileBinding(username.toLowerCase(Locale.ROOT), remoteAddress);
    }

    /** Whether this connection's Mojang profile was bound; the result can be used only once. */
    private boolean consumeProfileBinding(Player player) {
        Map<ProfileBinding, Boolean> bindings = profileBindings.asMap();
        ProfileBinding binding = profileBinding(player.getUsername(), player);
        Boolean bound = bindings.remove(binding);
        if (bound != null || binding.address() == null) {
            return Boolean.TRUE.equals(bound);
        }
        // Another plugin may have renamed the player after the Mojang check. The connection is
        // still the same one, so its address identifies the verified profile. A failed check wins
        // over a result that an earlier, interrupted login from this address left behind.
        List<ProfileBinding> sameAddress = bindings.keySet().stream()
                .filter(candidate -> binding.address().equals(candidate.address()))
                .toList();
        return sameAddress.stream().noneMatch(candidate -> Boolean.FALSE.equals(bindings.get(candidate)))
                && sameAddress.stream().anyMatch(candidate -> bindings.remove(candidate, Boolean.TRUE));
    }

    private record ProfileBinding(String username, @javax.annotation.Nullable SocketAddress address) {
    }

    @Subscribe(priority = Short.MAX_VALUE)
    public void onLogin(LoginEvent event) {
        Player player = event.getPlayer();
        String playerName = player.getUsername();
        UUID playerUuid = player.getUniqueId();
        String playerIp = PlayerAddressUtils.getPlayerIp(player);

        if (!plugin.isInitialized()) {
            logger.warn(
                "STARTUP BLOCK: Player {} tried to login before VeloAuth fully initialized - login block",
                playerName);
            event.setResult(ComponentResult.denied(localizedOrFallback(
                    "system.starting", "VeloAuth is starting. Please wait.", NamedTextColor.RED)));
            return;
        }

        Settings.PremiumSettings premiumSettings = settings.captureOperationSettings().premium();
        if (premiumSettings.isCheckEnabled() && player.isOnlineMode()
                && !consumeProfileBinding(player)) {
            logger.warn(SECURITY_MARKER,
                    "Denying {} because the Mojang profile could not be safely bound to AUTH.UUID",
                    playerName);
            event.setResult(ComponentResult.denied(
                    playerMessage(player, settings, messages,
                            MSG_CONNECTION_ERROR_DATABASE, NamedTextColor.RED)));
            return;
        }

        logger.debug("LoginEvent for player {} (UUID: {}) from IP {}",
            playerName, playerUuid, playerIp);

        InetAddress playerAddress = PlayerAddressUtils.getPlayerAddress(player);
        if (preLoginHandler.isBruteForceBlocked(playerAddress, playerName)) {
            String playerAddressText = playerAddress != null ? playerAddress.getHostAddress() : "unknown";
            logger.warn(SECURITY_MARKER,
                    "Blocked connection for player {} from {} - too many failed login attempts",
                    playerName, playerAddressText);

            event.setResult(ComponentResult.denied(
                playerMessage(player, settings, messages,
                        "security.brute_force.blocked", NamedTextColor.RED)));
            return;
        }

        event.setResult(ComponentResult.allowed());
    }

    @Subscribe(priority = 0) // NORMAL priority
    public void onDisconnect(DisconnectEvent event) {
        Player player = event.getPlayer();
        UUID playerUuid = player.getUniqueId();

        profileBindings.invalidate(profileBinding(player.getUsername(), player));

        boolean allowUnownedCleanup = allowsUnownedDisconnectCleanup(event, player);
        if (!connectionLifecycleRegistry.retire(
                player, allowUnownedCleanup,
                () -> plugin.clearConnectionBoundState(player, authCache, connectionManager))) {
            logger.debug(SECURITY_MARKER,
                    "Ignoring {} disconnect cleanup for non-owning connection {} ({})",
                    event.getLoginStatus(), player.getUsername(), playerUuid);
            return;
        }

        if (logger.isDebugEnabled()) {
            logger.debug(SECURITY_MARKER,
                    "Player {} disconnected - authorization and pending authentication state invalidated",
                    player.getUsername());
        }
    }

    @SuppressWarnings("PMD.CompareObjectsWithEquals") // Player identity distinguishes same-UUID connections.
    private boolean allowsUnownedDisconnectCleanup(DisconnectEvent event, Player player) {
        DisconnectEvent.LoginStatus status = event.getLoginStatus();
        if (status != DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN
                && status != DisconnectEvent.LoginStatus.PRE_SERVER_JOIN) {
            return false;
        }

        return plugin.getServer().getPlayer(player.getUniqueId())
                .map(active -> active == player)
                .orElse(true);
    }

    @Subscribe(priority = 0) // NORMAL priority
    public void onPostLogin(PostLoginEvent event) {
        Player player = event.getPlayer();
        UUID playerId = player.getUniqueId();
        String playerName = player.getUsername();
        Operation operation;
        try {
            operation = connectionLifecycleRegistry.activate(player,
                    previousConnection -> publishConnectionGeneration(
                            player, playerId, playerName, previousConnection));
        } catch (RuntimeException publicationFailure) {
            handlePostLoginPublicationFailure(player, playerName, publicationFailure);
            return;
        }
        if (operation == null) {
            logger.debug(SECURITY_MARKER,
                    "Ignoring late PostLoginEvent for {} after lifecycle shutdown",
                    playerName);
            return;
        }
        String playerIp = PlayerAddressUtils.getPlayerIp(player);

        logger.debug("PostLoginEvent for player {} with IP {}",
                player.getUsername(), playerIp);

        if (postLoginHandler == null) {
            logger.error("CRITICAL: PostLoginHandler is null during event processing for player {}", 
                player.getUsername());
            connectionLifecycleRegistry.runIfCurrent(operation, () -> player.disconnect(
                    playerMessage(player, settings, messages,
                            "system.init_error", NamedTextColor.RED)));
            return;
        }

        try {
            checkConflictMessageAsync(player, operation);

            if (player.isOnlineMode()) {
                connectionLifecycleRegistry.runIfCurrent(operation,
                        () -> postLoginHandler.handlePremiumPlayer(player, playerIp));
                return;
            }

            connectionLifecycleRegistry.runIfCurrent(operation,
                    () -> postLoginHandler.handleOfflinePlayer(player, playerIp));

        } catch (RuntimeException e) {
            logger.error("Error handling PostLoginEvent for player: {}", event.getPlayer().getUsername(), e);

            connectionLifecycleRegistry.runIfCurrent(operation,
                    () -> event.getPlayer().disconnect(playerMessage(
                            event.getPlayer(), settings, messages,
                            MSG_CONNECTION_ERROR_GENERIC, NamedTextColor.RED)));
        }
    }

    private void publishConnectionGeneration(
            Player player, UUID playerId, String playerName, Player previousConnection) {
        try {
            connectionManager.beginTransferSession(player);
            if (previousConnection != null) {
                // Generation B is visible before A is invalidated, under the same UUID lifecycle lock.
                plugin.clearConnectionBoundState(
                        previousConnection, playerId, authCache, connectionManager);
                logger.debug(SECURITY_MARKER,
                        "Replaced stale connection owner for {} - previous auth state invalidated",
                        playerName);
            }
        } catch (RuntimeException publicationFailure) {
            // This callback still owns the lifecycle stripe. Clear partial B state here so a C
            // generation cannot publish between failure and UUID-scoped cleanup.
            try {
                plugin.clearConnectionBoundState(player, playerId, authCache, connectionManager);
            } catch (RuntimeException cleanupFailure) {
                publicationFailure.addSuppressed(cleanupFailure);
            }
            throw publicationFailure;
        }
    }

    private void handlePostLoginPublicationFailure(
            Player player, String playerName, RuntimeException publicationFailure) {
        logger.error(SECURITY_MARKER,
                "Failed to publish connection lifecycle for {} - disconnecting fail-secure",
                playerName, publicationFailure);
        try {
            player.disconnect(playerMessage(
                    player, settings, messages, MSG_CONNECTION_ERROR_GENERIC, NamedTextColor.RED));
        } catch (RuntimeException disconnectFailure) {
            logger.error(SECURITY_MARKER,
                    "Failed to disconnect {} after PostLogin publication failure",
                    playerName, disconnectFailure);
        }
    }

    CompletableFuture<Void> checkConflictMessageAsync(Player player, Operation operation) {
        try {
            return CompletableFuture.runAsync(
                    () -> checkConflictMessage(player, operation),
                    VirtualThreadExecutorProvider.getVirtualExecutor());
        } catch (RejectedExecutionException _) {
            logger.debug("Skipping conflict lookup for {} during executor shutdown", player.getUsername());
            return CompletableFuture.completedFuture(null);
        }
    }

    private void checkConflictMessage(Player player, Operation operation) {
        if (!serverRouteGuard.isCurrent(operation)) {
            return;
        }
        try {
            if (postLoginHandler.shouldShowConflictMessage(player)) {
                connectionLifecycleRegistry.runIfCurrent(operation, () -> dispatchConflictMessage(player));
            }
        } catch (CompletionException exception) {
            logger.error("Error checking conflict message for {}", player.getUsername(), exception);
        }
    }

    private void dispatchConflictMessage(Player player) {
        if (player.isOnlineMode()) {
            postLoginHandler.showPremiumNamesakeNotice(player);
        } else {
            postLoginHandler.showConflictResolutionMessage(player);
        }
    }

    /**
     * Blocks proxy commands for unauthenticated players before dispatch (including proxy-level
     * and plugin commands such as {@code /velocity}, {@code /lpv}, {@code /unregister}, and
     * {@code /vauth}) regardless of LuckPerms permissions. Only authentication commands and
     * {@code /2fa verify} during a pending login challenge are permitted pre-auth.
     */
    @Subscribe(priority = Short.MAX_VALUE)
    public void onCommandExecute(CommandExecuteEvent event) {
        if (!(event.getCommandSource() instanceof Player player)) {
            return;
        }
        if (!plugin.isInitialized()) {
            event.setResult(CommandExecuteEvent.CommandResult.denied());
            return;
        }
        Operation operation = connectionLifecycleRegistry.capture(player);
        if (operation == null) {
            event.setResult(CommandExecuteEvent.CommandResult.denied());
            return;
        }
        if (isAllowedToExecuteCommands(player)
                || isAllowedPreAuthCommand(player, event.getCommand())) {
            return;
        }
        event.setResult(CommandExecuteEvent.CommandResult.denied());
        connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            if (logger.isDebugEnabled()) {
                // Never log raw command text — players can mistype passwords as slash commands.
                logger.debug(SECURITY_MARKER,
                        "Blocked unauthenticated command attempt by {}", player.getUsername());
            }
            if (player.isActive()) {
                PlayerMessages.sendIfNotEmpty(player, mustLoginMessage(player));
            }
        });
    }

    private Component mustLoginMessage(Player player) {
        return playerMessage(player, settings, messages, "auth.must_login", NamedTextColor.RED);
    }

    /**
     * Blocks proxy chat for unauthenticated players so external auth servers or expired sessions
     * cannot relay spam or accidentally leak plaintext passwords typed without a leading slash.
     */
    // setResult is deprecated in Velocity for signed-chat warnings, but remains the only API
    // to block unauthenticated proxy chat; authenticated players are never modified.
    @SuppressWarnings("deprecation")
    @Subscribe(priority = Short.MAX_VALUE)
    public void onPlayerChat(PlayerChatEvent event) {
        Player player = event.getPlayer();
        if (!plugin.isInitialized()) {
            event.setResult(PlayerChatEvent.ChatResult.denied());
            return;
        }
        Operation operation = connectionLifecycleRegistry.capture(player);
        if (operation == null) {
            event.setResult(PlayerChatEvent.ChatResult.denied());
            return;
        }
        if (isAllowedToExecuteCommands(player)) {
            return;
        }
        event.setResult(PlayerChatEvent.ChatResult.denied());
        connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            if (logger.isDebugEnabled()) {
                // Never log raw chat text — players can mistype passwords without a slash.
                logger.debug(SECURITY_MARKER,
                        "Blocked unauthenticated chat message by {}", player.getUsername());
            }
            if (!player.isActive()) {
                return;
            }
            Component mustLogin = mustLoginMessage(player);
            if (hasLinkedChatKey(player)) {
                player.disconnect(mustLogin);
            } else {
                PlayerMessages.sendIfNotEmpty(player, mustLogin);
            }
        });
    }

    /**
     * Velocity cannot drop signed chat from 1.19.1/1.19.2 clients: it disconnects the player with an
     * "illegal protocol state" error instead. Letting the message through could leak a password,
     * so such players are disconnected first with a message that tells them what to do.
     */
    private static boolean hasLinkedChatKey(Player player) {
        IdentifiedKey key = player.getIdentifiedKey();
        return key != null && key.getKeyRevision().noLessThan(IdentifiedKey.Revision.LINKED_V2);
    }

    private boolean isAllowedToExecuteCommands(Player player) {
        if (player.isOnlineMode()) {
            return true;
        }
        Settings.FloodgateSettings floodgateSettings = settings.captureOperationSettings().floodgate();
        if (RoutingPolicy.shouldBypassAuthServer(player, floodgateSettings)) {
            return true;
        }
        return isOfflineSessionValid(player, PlayerAddressUtils.getPlayerIp(player));
    }

    private boolean isAllowedPreAuthCommand(Player player, String rawCommand) {
        if (rawCommand == null) {
            return false;
        }
        String trimmed = rawCommand.stripLeading();
        if (!trimmed.isEmpty() && trimmed.charAt(0) == '/') {
            trimmed = trimmed.substring(1).stripLeading();
        }
        if (trimmed.isEmpty()) {
            return false;
        }

        int firstSpace = findWhitespaceIndex(trimmed, 0);
        String label = (firstSpace < 0 ? trimmed : trimmed.substring(0, firstSpace))
                .toLowerCase(Locale.ROOT);
        if (PRE_AUTH_ALLOWED_COMMANDS.contains(label)) {
            return true;
        }
        return TWO_FACTOR_COMMANDS.contains(label)
                && isPendingTwoFactorVerify(player, trimmed, firstSpace);
    }

    private boolean isPendingTwoFactorVerify(Player player, String trimmed, int afterLabel) {
        if (afterLabel < 0) {
            return false;
        }
        int subStart = skipWhitespace(trimmed, afterLabel);
        if (subStart >= trimmed.length()) {
            return false;
        }
        int subEnd = findWhitespaceIndex(trimmed, subStart);
        String subcommand = (subEnd < 0
                ? trimmed.substring(subStart)
                : trimmed.substring(subStart, subEnd)).toLowerCase(Locale.ROOT);
        if (!"verify".equals(subcommand)) {
            return false;
        }
        return hasPendingTotpLogin(player);
    }

    private boolean hasPendingTotpLogin(Player player) {
        PendingTotpStore pendingStore = plugin.getPendingTotpStore();
        return pendingStore != null
                && pendingStore.get(player.getUniqueId())
                        .filter(state -> state.kind() == PendingTotpState.Kind.LOGIN)
                        .isPresent();
    }

    /**
     * Hides non-authentication commands from the client command tree until the player is
     * authorized, complementing {@link #onCommandExecute(CommandExecuteEvent)} with reduced
     * tab-completion reconnaissance. Runs last so commands registered by other plugins are pruned.
     */
    @Subscribe(priority = Short.MIN_VALUE)
    public void onAvailableCommands(PlayerAvailableCommandsEvent event) {
        Player player = event.getPlayer();
        boolean initializedAndCurrent = plugin.isInitialized()
                && connectionLifecycleRegistry.capture(player) != null;
        if (initializedAndCurrent && isAllowedToExecuteCommands(player)) {
            return;
        }
        boolean allowTwoFactor = initializedAndCurrent && hasPendingTotpLogin(player);
        List<String> toRemove = event.getRootNode().getChildren().stream()
                .map(CommandNode::getName)
                .filter(name -> !initializedAndCurrent || !isVisiblePreAuthCommand(name, allowTwoFactor))
                .toList();
        toRemove.forEach(event.getRootNode()::removeChildByName);
    }

    private boolean isVisiblePreAuthCommand(String name, boolean allowTwoFactor) {
        String label = name.toLowerCase(Locale.ROOT);
        return PRE_AUTH_ALLOWED_COMMANDS.contains(label)
                || (allowTwoFactor && TWO_FACTOR_COMMANDS.contains(label));
    }

    private static int findWhitespaceIndex(String text, int start) {
        for (int i = start; i < text.length(); i++) {
            if (Character.isWhitespace(text.charAt(i))) {
                return i;
            }
        }
        return -1;
    }

    private static int skipWhitespace(String text, int start) {
        int i = start;
        while (i < text.length() && Character.isWhitespace(text.charAt(i))) {
            i++;
        }
        return i;
    }

    /**
     * Denies unauthorized backend access and routes first connections. The result is applied
     * only while the connection generation is current; a DB UUID check runs asynchronously.
     */
    @Subscribe(priority = Short.MAX_VALUE)
    public EventTask onServerPreConnect(ServerPreConnectEvent event) {
        try {
            Player player = event.getPlayer();
            Operation operation = connectionLifecycleRegistry.capture(player);
            if (operation == null) {
                event.setResult(ServerPreConnectEvent.ServerResult.denied());
                return null;
            }
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
            RegisteredServer targetServer = event.getOriginalServer();
            String targetServerName = targetServer.getServerInfo().getName();
            RegisteredServer previousServer = event.getPreviousServer();
            Settings.OperationSettings operationSettings = settings.captureOperationSettings();
            Settings.PremiumSettings premiumSettings = operationSettings.premium();
            Settings.FloodgateSettings floodgateSettings = operationSettings.floodgate();

            logger.debug("ServerPreConnectEvent for player {} -> server {}",
                    player.getUsername(), targetServerName);

            if (previousServer == null) {
                return firstConnectionRouter.handle(event, player, targetServer, targetServerName,
                        premiumSettings, floodgateSettings, operation);
            }

            if (handleAuthServerConnection(event, player, targetServer, operation)) {
                return null;
            }

            return EventTask.resumeWhenComplete(verifyBackendConnectionAsync(
                    event, player, targetServerName, floodgateSettings, operation));

        } catch (RuntimeException e) {
            logger.error("Error in ServerPreConnect", e);
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
            return null;
        }
    }

    private boolean handleAuthServerConnection(
            ServerPreConnectEvent event, Player player, RegisteredServer targetServer,
            Operation operation) {
        if (!connectionManager.isAuthServer(targetServer)) {
            return false;
        }
        if (!serverRouteGuard.isCurrent(operation)) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
            return true;
        }
        String playerIp = PlayerAddressUtils.getPlayerIp(player);
        if (isOfflineSessionValid(player, playerIp)) {
            logger.debug("Authorized player {} tried to go to auth server - redirecting to backend",
                    player.getUsername());
            triggerAutoTransfer(player, operation);
            return true;
        }
        if (player.isOnlineMode()) {
            if (!refreshPremiumAuthorizationIfCurrent(player, playerIp, operation)) {
                event.setResult(ServerPreConnectEvent.ServerResult.denied());
                return true;
            }
            logger.debug("Premium player {} re-authorized (expired cache) - redirecting to backend",
                    player.getUsername());
            triggerAutoTransfer(player, operation);
            return true;
        }
        if (serverRouteGuard.prepareAuthServerIfCurrent(event, player, targetServer, operation)) {
            logger.debug("Auth server - allowing unauthenticated player");
        }
        return true;
    }

    private boolean isOfflineSessionValid(Player player, String playerIp) {
        return authCache.isPlayerAuthorized(player.getUniqueId(), playerIp)
                && authCache.hasActiveSession(player.getUniqueId(), player.getUsername(), playerIp);
    }

    private CompletableFuture<Void> verifyBackendConnectionAsync(
            ServerPreConnectEvent event,
            Player player,
            String targetServerName,
            Settings.FloodgateSettings floodgateSettings,
            Operation operation) {
        if (!serverRouteGuard.isCurrent(operation)) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
            return CompletableFuture.completedFuture(null);
        }
        if (RoutingPolicy.shouldBypassAuthServer(player, floodgateSettings)) {
            logger.info("[FLOODGATE] Bedrock player {} -> {} (skipping auth server)",
                    player.getUsername(), targetServerName);
            serverRouteGuard.allowIfCurrent(event, event.getOriginalServer(), operation);
            return CompletableFuture.completedFuture(null);
        }

        if (player.isOnlineMode()) {
            String playerIp = PlayerAddressUtils.getPlayerIp(player);
            boolean authorized = authCache.isPlayerAuthorized(player.getUniqueId(), playerIp);
            boolean refreshed = authorized
                    || refreshPremiumAuthorizationIfCurrent(player, playerIp, operation);
            if (refreshed) {
                serverRouteGuard.allowIfCurrent(event, event.getOriginalServer(), operation);
            } else {
                event.setResult(ServerPreConnectEvent.ServerResult.denied());
            }
            return CompletableFuture.completedFuture(null);
        }

        String playerIp = PlayerAddressUtils.getPlayerIp(player);

        return uuidVerificationHandler.verifyPlayerUuid(player,
                        effect -> connectionLifecycleRegistry.runIfCurrent(operation, effect))
                .thenAccept(uuidMatches -> {
                    boolean decided = connectionLifecycleRegistry.runIfCurrent(operation, () ->
                            decideOfflineBackendConnection(
                                    event, player, targetServerName, playerIp, uuidMatches, operation));
                    if (!decided) {
                        event.setResult(ServerPreConnectEvent.ServerResult.denied());
                    }
                });
    }

    /** Runs inside the lifecycle guard; applies the authorization verdict to the event. */
    private void decideOfflineBackendConnection(
            ServerPreConnectEvent event, Player player, String targetServerName,
            String playerIp, boolean uuidMatches, Operation operation) {
        if (!player.isActive()) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
            return;
        }
        UUID playerUuid = player.getUniqueId();
        boolean isAuthorized = authCache.isPlayerAuthorized(playerUuid, playerIp);
        boolean hasActiveSession =
                authCache.hasActiveSession(playerUuid, player.getUsername(), playerIp);
        if (!isAuthorized || !hasActiveSession || !uuidMatches) {
            handleUnauthorizedConnection(event, player, targetServerName,
                    new AuthorizationChecks(isAuthorized, hasActiveSession, uuidMatches),
                    playerIp, operation);
        } else {
            logger.debug("Authorized player {} heading to {} (session: OK, UUID: OK)",
                    player.getUsername(), targetServerName);
            event.setResult(ServerPreConnectEvent.ServerResult.allowed(
                    event.getOriginalServer()));
        }
    }

    /** The three independent verdicts a backend connection must pass. */
    private record AuthorizationChecks(
            boolean authorized, boolean activeSession, boolean uuidMatches) {
    }

    private void handleUnauthorizedConnection(
            ServerPreConnectEvent event, Player player, String targetServerName,
            AuthorizationChecks checks, String playerIp,
            Operation operation) {
        String reason = resolveBlockReason(checks.authorized(), checks.activeSession());

        if (logger.isDebugEnabled()) {
            logger.debug("Blocked unauthorized backend access for {} -> {} (reason: {}, ip: {})",
                    player.getUsername(), targetServerName, reason, playerIp);
        }

        event.setResult(ServerPreConnectEvent.ServerResult.denied());
        connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            PlayerMessages.sendIfNotEmpty(player, mustLoginMessage(player));

            if (!checks.uuidMatches()) {
                authCache.removeAuthorizedPlayer(player.getUniqueId());
                authCache.endSession(player.getUniqueId());
            }
        });
    }

    @Subscribe(priority = -200) // LAST priority
    public void onServerConnected(ServerConnectedEvent event) {
        try {
            Player player = event.getPlayer();
            Operation operation = connectionLifecycleRegistry.capture(player);
            if (operation == null) {
                logger.debug(SECURITY_MARKER,
                        "Ignoring ServerConnectedEvent for retired connection {}",
                        player.getUsername());
                return;
            }
            String serverName = event.getServer().getServerInfo().getName();

            logger.debug("ServerConnectedEvent for player {} -> server {}",
                    player.getUsername(), serverName);

            if (!connectionManager.isAuthServer(event.getServer())) {
                handleBackendConnection(player, serverName, operation);
            } else {
                handleAuthServerConnection(player, operation);
            }
        } catch (RuntimeException e) {
            logger.error("Error in ServerConnected", e);
        }
    }

    private void handleBackendConnection(Player player, String serverName, Operation operation) {
        connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            if (logger.isDebugEnabled()) {
                logger.debug(AUTH_MARKER, messages.get("player.connected.backend"),
                        player.getUsername(), serverName);
            }
            PlayerMessages.sendIfNotEmpty(player, playerMessage(
                    player, settings, messages, "general.welcome.full", NamedTextColor.GREEN));
        });
    }

    private void handleAuthServerConnection(Player player, Operation operation) {
        if (logger.isDebugEnabled()) {
            logger.debug(AUTH_MARKER, "ServerConnected to auth server: {}", player.getUsername());
        }

        String playerIp = PlayerAddressUtils.getPlayerIp(player);
        if (isOfflineSessionValid(player, playerIp)) {
            triggerAutoTransfer(player, operation);
            return;
        }

        if (player.isOnlineMode()) {
            if (refreshPremiumAuthorizationIfCurrent(player, playerIp, operation)) {
                triggerAutoTransfer(player, operation);
            }
            return;
        }

        sendAuthInstructions(player, operation);
        connectionLifecycleRegistry.runIfCurrent(operation,
                () -> plugin.getAuthTimeoutScheduler().schedule(player));
    }

    private void triggerAutoTransfer(Player player, Operation operation) {
        connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            if (logger.isDebugEnabled()) {
                logger.debug("Player {} is verified in cache - starting auto-transfer to backend",
                        player.getUsername());
            }
            connectionManager.autoTransferFromAuthServerToBackend(player);
        });
    }

    private void sendAuthInstructions(Player player, Operation operation) {
        AtomicReference<String> username = new AtomicReference<>();
        if (!connectionLifecycleRegistry.runIfCurrent(operation, () -> {
            username.set(player.getUsername());
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, "auth.header", NamedTextColor.GOLD));
        })) {
            return;
        }

        databaseManager.findPlayerByNickname(username.get())
                .thenAccept(dbResult -> connectionLifecycleRegistry.runIfCurrent(operation,
                        () -> sendAuthPrompt(player, dbResult)))
                .exceptionally(e -> {
                    logger.error("Error sending auth prompt for {}", username.get(), e);
                    // The player must never sit on the auth server without instructions -
                    // fall back to the generic prompt when the lookup itself failed.
                    connectionLifecycleRegistry.runIfCurrent(operation, () -> PlayerMessages.sendIfNotEmpty(player,
                            playerMessage(player, settings, messages, "auth.prompt.generic", NamedTextColor.YELLOW)));
                    return null;
                });
    }

    private void sendAuthPrompt(Player player, DbResult<RegisteredPlayer> dbResult) {
        if (dbResult.isDatabaseError()) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, "auth.prompt.generic", NamedTextColor.YELLOW));
            return;
        }

        RegisteredPlayer registeredPlayer = dbResult.getValue();
        if (registeredPlayer != null) {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, "auth.account_exists", NamedTextColor.GREEN));
            plugin.getAuthTimeoutScheduler().useReminderPrompt(
                    player.getUniqueId(), "auth.account_exists", NamedTextColor.GREEN);
        } else {
            PlayerMessages.sendIfNotEmpty(player, playerMessage(player, settings, messages, "auth.first_time", NamedTextColor.AQUA));
            plugin.getAuthTimeoutScheduler().useReminderPrompt(
                    player.getUniqueId(), "auth.first_time", NamedTextColor.AQUA);
        }
    }


    private Component localizedOrFallback(String key, String fallback, NamedTextColor fallbackColor) {
        if (messages == null) {
            return Component.text(fallback, fallbackColor);
        }
        return messages.component(key, fallbackColor);
    }

    private record PendingLoginAttempt(InboundConnection connection) {
    }


}
