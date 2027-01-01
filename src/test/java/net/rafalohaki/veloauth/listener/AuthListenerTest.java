package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.event.EventTask;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.tree.RootCommandNode;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.command.PlayerAvailableCommandsEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.event.player.PlayerChatEvent;
import com.velocitypowered.api.event.player.ServerConnectedEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.crypto.IdentifiedKey;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerInfo;
import com.velocitypowered.api.util.GameProfile;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.kyori.adventure.text.format.TextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.auth.totp.PendingTotpState;
import net.rafalohaki.veloauth.auth.totp.PendingTotpStore;
import net.rafalohaki.veloauth.auth.totp.TotpReplayGuard;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.connection.ConnectionManager;
import net.rafalohaki.veloauth.connection.AuthTimeoutScheduler;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.testsupport.PrivateMembers;
import org.bstats.velocity.Metrics;
import org.geysermc.floodgate.api.FloodgateApi;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.slf4j.Logger;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static net.rafalohaki.veloauth.testsupport.EventTaskTestSupport.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@SuppressWarnings({"java:S100", "java:S1450", "deprecation", "unchecked"})
class AuthListenerTest {

    private static final PlainTextComponentSerializer PLAIN_TEXT = PlainTextComponentSerializer.plainText();

    @Mock
    private AuthCache authCache;

    @Mock
    private Settings settings;

    @Mock
    private PreLoginHandler preLoginHandler;

    @Mock
    private PostLoginHandler postLoginHandler;

    @Mock
    private ConnectionManager connectionManager;

    @Mock
    private DatabaseManager databaseManager;

    @Mock
    private ProxyServer proxyServer;

    @Mock
    private Logger logger;

    private VeloAuth plugin;
    private Messages messages;
    private AuthListener authListener;

    @BeforeEach
    void setUp() throws Exception {
        FloodgateApi.clear();
        messages = new Messages();
        messages.setLanguage("en");

        when(logger.isDebugEnabled()).thenReturn(false);
        when(logger.isInfoEnabled()).thenReturn(false);
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(settings.isAllowCrackedOnPremiumNicks()).thenReturn(false);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(false);
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(false);
        when(settings.isFloodgateBypassAuthServerEnabled()).thenReturn(false);
        when(settings.getFloodgateUsernamePrefix()).thenReturn(".");
        when(settings.captureOperationSettings()).thenAnswer(ignored -> new Settings.OperationSettings(
                new Settings.PasswordSettings(10, 3, 8, 72, new Settings.PasswordPolicy()),
                new Settings.BruteForceSettings(5, 5, 168),
                new Settings.PremiumSettings(
                        settings.isPremiumCheckEnabled(),
                        settings.isAllowCrackedOnPremiumNicks(),
                        settings.isPremiumBypassAuthServerEnabled(),
                        new Settings.PremiumResolverSettings()),
                new Settings.FloodgateSettings(
                        settings.isFloodgateIntegrationEnabled(),
                        settings.getFloodgateUsernamePrefix(),
                        settings.isFloodgateBypassAuthServerEnabled()),
                new Settings.TwoFactorSettings(),
                new Settings.ConnectionSettings(30, 3000, 1500, true, false),
                new Settings.ReportSettings(true, false),
                Set.of()));
        when(settings.getAuthServerName()).thenReturn("auth");
        when(connectionManager.getAuthServerName()).thenReturn("auth");
        when(connectionManager.resolveAuthServer()).thenAnswer(ignored -> proxyServer.getServer("auth"));
        when(connectionManager.isAuthServer(any(RegisteredServer.class))).thenAnswer(invocation -> {
            RegisteredServer candidate = invocation.getArgument(0);
            return candidate.getServerInfo() != null
                    && "auth".equals(candidate.getServerInfo().getName());
        });
        when(connectionManager.prepareAuthServerConnection(any(Player.class))).thenReturn(true);
        when(preLoginHandler.isValidUsername(anyString())).thenReturn(true);
        when(preLoginHandler.isBruteForceBlocked(nullable(InetAddress.class), anyString())).thenReturn(false);
        when(databaseManager.findPlayerByNicknameOrPremiumUuidReadOnly(anyString(), nullable(UUID.class)))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));
        when(databaseManager.findOtherUuidOwner(anyString(), any(UUID.class)))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));

        Metrics.Factory metricsFactory = mock(Metrics.Factory.class);
        plugin = new VeloAuth(proxyServer, logger, Path.of("."), metricsFactory);
        setPluginInitialized(true);

        authListener = new AuthListener(
                plugin,
                authCache,
                settings,
                preLoginHandler,
                postLoginHandler,
                connectionManager,
                databaseManager,
                messages
        );
    }

    @AfterEach
    void tearDown() {
        FloodgateApi.clear();
    }

    @Test
    void testOnPreLogin_nullIpShouldBeBlockedFailSecure() {
        String username = "NullIpPlayer";
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(null);
        when(preLoginHandler.isBruteForceBlocked(null, "NullIpPlayer")).thenReturn(true);

        PreLoginEvent event = new PreLoginEvent(connection, username);

        EventTask task = authListener.onPreLogin(event);

        assertNull(task, "Null IP should be denied synchronously");
        assertFalse(event.getResult().isAllowed(), "Null IP must not fail open");
        verify(preLoginHandler).isBruteForceBlocked(null, "NullIpPlayer");
    }

    @Test
    void testOnPreLogin_sameUsernameDifferentIpsShouldNotSharePendingLoginLock() {
        String username = "SharedName";
        CompletableFuture<PreLoginHandler.PremiumResolutionResult> firstResolution = new CompletableFuture<>();
        CompletableFuture<PreLoginHandler.PremiumResolutionResult> secondResolution = new CompletableFuture<>();
        when(preLoginHandler.resolvePremiumStatusAsync(eq(username), any(InetAddress.class)))
                .thenReturn(firstResolution, secondResolution);

        PreLoginEvent firstEvent = new PreLoginEvent(createConnection("192.0.2.10"), username);
        PreLoginEvent secondEvent = new PreLoginEvent(createConnection("192.0.2.11"), username);

        EventTask firstTask = authListener.onPreLogin(firstEvent);
        EventTask secondTask = authListener.onPreLogin(secondEvent);

        assertNotNull(firstTask, "First login should enter async premium resolution");
        assertNotNull(secondTask, "Different IP should not be blocked by another pending username");

        PreLoginHandler.PremiumResolutionResult offlineResult =
                new PreLoginHandler.PremiumResolutionResult(false, null);
        firstResolution.complete(offlineResult);
        secondResolution.complete(offlineResult);

        await(firstTask);
        await(secondTask);
    }

    @Test
    void testOnPreLogin_sameUsernameSameIpShouldDenyDuplicateConnectionUntilFirstCompletes() {
        String username = "DuplicateSource";
        CompletableFuture<PreLoginHandler.PremiumResolutionResult> firstResolution = new CompletableFuture<>();
        when(preLoginHandler.resolvePremiumStatusAsync(eq(username), any(InetAddress.class))).thenReturn(
                firstResolution,
                CompletableFuture.completedFuture(new PreLoginHandler.PremiumResolutionResult(false, null))
        );

        PreLoginEvent firstEvent = new PreLoginEvent(createConnection("192.0.2.20"), username);
        PreLoginEvent secondEvent = new PreLoginEvent(createConnection("192.0.2.20"), username);

        EventTask firstTask = authListener.onPreLogin(firstEvent);
        EventTask secondTask = authListener.onPreLogin(secondEvent);

        assertNotNull(firstTask, "First source should enter async premium resolution");
        assertNull(secondTask, "Duplicate source should be denied synchronously");
        assertFalse(secondEvent.getResult().isAllowed(), "Duplicate source must be denied");
        assertEquals(
                messages.get("connection.already_connecting"),
                secondEvent.getResult().getReasonComponent().map(PLAIN_TEXT::serialize).orElse(null)
        );

        firstResolution.complete(new PreLoginHandler.PremiumResolutionResult(false, null));
        await(firstTask);

        PreLoginEvent thirdEvent = new PreLoginEvent(createConnection("192.0.2.20"), username);
        EventTask thirdTask = authListener.onPreLogin(thirdEvent);

        assertNotNull(thirdTask, "Pending login key should be cleaned after the first attempt finishes");
        await(thirdTask);
        assertTrue(thirdEvent.getResult().isForceOfflineMode(), "Source lock should be released after completion");
    }

    @Test
    void testOnPreLogin_inactiveAttemptShouldYieldLockWithoutOldCompletionClearingReplacement() {
        String username = "ReconnectingPlayer";
        CompletableFuture<PreLoginHandler.PremiumResolutionResult> firstResolution = new CompletableFuture<>();
        CompletableFuture<PreLoginHandler.PremiumResolutionResult> replacementResolution = new CompletableFuture<>();
        when(preLoginHandler.resolvePremiumStatusAsync(eq(username), any(InetAddress.class))).thenReturn(
                firstResolution,
                replacementResolution,
                CompletableFuture.completedFuture(new PreLoginHandler.PremiumResolutionResult(false, null))
        );

        InboundConnection abandonedConnection = createConnection("192.0.2.21");
        when(abandonedConnection.isActive()).thenReturn(false);
        PreLoginEvent abandonedEvent = new PreLoginEvent(abandonedConnection, username);
        PreLoginEvent replacementEvent = new PreLoginEvent(createConnection("192.0.2.21"), username);

        EventTask abandonedTask = authListener.onPreLogin(abandonedEvent);
        EventTask replacementTask = authListener.onPreLogin(replacementEvent);

        assertNotNull(abandonedTask, "First attempt should enter async premium resolution");
        assertNotNull(replacementTask, "A dead connection must not block an immediate reconnect");

        firstResolution.complete(new PreLoginHandler.PremiumResolutionResult(false, null));
        await(abandonedTask);

        PreLoginEvent concurrentEvent = new PreLoginEvent(createConnection("192.0.2.21"), username);
        EventTask concurrentTask = authListener.onPreLogin(concurrentEvent);
        assertNull(concurrentTask, "Completion of the abandoned attempt must not release the replacement lock");
        assertFalse(concurrentEvent.getResult().isAllowed(), "A genuinely concurrent attempt must remain denied");

        replacementResolution.complete(new PreLoginHandler.PremiumResolutionResult(false, null));
        await(replacementTask);

        PreLoginEvent nextEvent = new PreLoginEvent(createConnection("192.0.2.21"), username);
        EventTask nextTask = authListener.onPreLogin(nextEvent);
        assertNotNull(nextTask, "Replacement completion should release its own lock");
        await(nextTask);
        assertTrue(nextEvent.getResult().isForceOfflineMode(), "A later reconnect should proceed normally");
    }

    @Test
    void onPreLogin_linkedFloodgatePlayer_skipsPremiumResolverAndForcesOfflineMode() {
        String linkedUsername = "LinkedJava";
        UUID floodgateUuid = UUID.randomUUID();
        FloodgateApi.install(".", Set.of(floodgateUuid), List.of(
                new FloodgateApi.PlayerView(linkedUsername, ".BedrockUser")));
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);

        PreLoginEvent event = new PreLoginEvent(createConnection("192.0.2.25"), linkedUsername);

        Thread callingThread = Thread.currentThread();
        EventTask task = authListener.onPreLogin(event);

        assertNotNull(task, "Floodgate registry scanning must run outside the Velocity event callback");
        await(task);
        assertTrue(event.getResult().isForceOfflineMode(),
                "Linked Bedrock accounts must not be sent through Mojang's Java handshake");
        assertNotSame(callingThread, FloodgateApi.getLastGetPlayersThread(),
                "Floodgate getPlayers() is O(n) and must not run on the event thread");
        verify(preLoginHandler, never()).resolvePremiumStatusAsync(anyString(), nullable(InetAddress.class));
        verify(databaseManager, never())
                .findPlayerByNicknameOrPremiumUuidReadOnly(anyString(), nullable(UUID.class));
    }

    @Test
    void testOnServerPreConnect_firstConnectionShouldUsePreviousServerInsteadOfCurrentServer() {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "RoutingPlayer");
        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);

        when(player.isOnlineMode()).thenReturn(true);
        when(proxyServer.getServer("auth")).thenReturn(Optional.of(authServer));

        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task, "First-connection redirect should be resolved synchronously");
        assertSame(authServer, event.getResult().getServer().orElse(null),
                "Previous server semantics should redirect first connections to auth server");
        verify(connectionManager).setForcedHostTarget(player, "backend");
    }

    @Test
    void onServerPreConnect_premiumBypassEnabled_allowsOriginalBackendWithoutTransferState() {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "VerifiedPremium");
        RegisteredServer backendServer = server("backend", 25566);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(true);
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task, "Direct premium backend routing should remain a synchronous fast path");
        assertSame(backendServer, event.getResult().getServer().orElse(null));
        verify(connectionManager, never()).setForcedHostTarget(any(Player.class), anyString());
        verify(connectionManager, never()).findAvailableBackendServerForInitialConnectionAsync(any(Player.class));
        verify(postLoginHandler, never()).handlePremiumPlayer(eq(player), anyString());
    }

    @Test
    void onServerPreConnect_premiumBypassEnabled_offlinePlayerStillUsesAuthServer() {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "OfflinePlayer");
        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(false);
        when(proxyServer.getServer("auth")).thenReturn(Optional.of(authServer));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task);
        assertSame(authServer, event.getResult().getServer().orElse(null));
        verify(connectionManager).setForcedHostTarget(player, "backend");
    }

    @Test
    void onServerPreConnect_premiumBypassEnabled_initialAuthTargetSelectsBackendAsync() {
        Player player = activePlayer(UUID.randomUUID(), "PremiumAuthTarget");
        RegisteredServer authServer = server("auth", 25565);
        RegisteredServer backendServer = server("backend", 25566);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(true);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(backendServer)));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task, "Selecting a backend may ping servers and must suspend the event asynchronously");
        await(task);
        assertSame(backendServer, event.getResult().getServer().orElse(null));
        verify(connectionManager, never()).setForcedHostTarget(any(Player.class), anyString());
        verify(postLoginHandler, never()).handlePremiumPlayer(eq(player), anyString());
    }

    @Test
    void onServerPreConnect_premiumBypassEnabled_withoutAvailableBackendDisconnectsWithLocalizedReason() {
        Player player = activePlayer(UUID.randomUUID(), "PremiumWithoutBackend");
        RegisteredServer authServer = server("auth", 25565);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(true);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(CompletableFuture.completedFuture(Optional.empty()));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task);
        await(task);
        assertFalse(event.getResult().isAllowed(), "Missing backend must never fall through to limbo as a fake bypass");
        assertDisconnectedWith(player, "No game servers available. Please try again.");
    }

    @Test
    void onServerPreConnect_premiumBypassEnabled_nullOptionalCompletionDisconnectsLikeEmpty() {
        Player player = activePlayer(UUID.randomUUID(), "PremiumNullBackend");
        RegisteredServer authServer = server("auth", 25565);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(true);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(CompletableFuture.completedFuture(null));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task);
        await(task);
        assertFalse(event.getResult().isAllowed(),
                "A null Optional completion must be treated as no backend, not as a crash");
        assertDisconnectedWith(player, "No game servers available. Please try again.");
    }

    @Test
    void onServerPreConnect_premiumBypassRevokedWhileSelectingBackend_disconnectsInsteadOfParking() {
        Player player = activePlayer(UUID.randomUUID(), "PremiumBypassRevokedWhileSelecting");
        RegisteredServer authServer = server("auth", 25565);
        RegisteredServer backendServer = server("backend", 25566);
        CompletableFuture<Optional<RegisteredServer>> pendingBackend = new CompletableFuture<>();
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        // Verified when the bypass starts, no longer verified when the selection completes.
        when(player.isOnlineMode()).thenReturn(true, false);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(pendingBackend);
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);
        pendingBackend.complete(Optional.of(backendServer));

        assertNotNull(task);
        await(task);
        assertFalse(event.getResult().isAllowed(), "A revoked bypass must never reach the backend");
        assertDisconnectedWith(player, "An error occurred while connecting. Please try again.");
    }

    @Test
    void onServerPreConnect_premiumBypassEnabled_backendSelectionFailureDeniesFailSecure() {
        Player player = activePlayer(UUID.randomUUID(), "PremiumSelectionFailure");
        RegisteredServer authServer = server("auth", 25565);
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(true);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("selection failed")));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task);
        await(task);
        assertFalse(event.getResult().isAllowed(), "Selection errors must deny the connection fail-secure");
        assertDisconnectedWith(player, "An error occurred while connecting. Please try again.");
    }

    @Test
    void onServerPreConnect_premiumBypassReloadedWhileSelectingBackendUsesCapturedGeneration() {
        Player player = activePlayer(UUID.randomUUID(), "PremiumBypassRevoked");
        RegisteredServer authServer = server("auth", 25565);
        RegisteredServer backendServer = server("backend", 25566);
        CompletableFuture<Optional<RegisteredServer>> pendingBackend = new CompletableFuture<>();
        when(settings.isPremiumBypassAuthServerEnabled()).thenReturn(true, false);
        when(player.isOnlineMode()).thenReturn(true);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(pendingBackend);
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);
        pendingBackend.complete(Optional.of(backendServer));

        assertNotNull(task);
        await(task);
        assertSame(backendServer, event.getResult().getServer().orElse(null),
                "One connection decision must use one captured settings generation");
    }

    @Test
    void testOnServerPreConnect_firstConnectionToAuthServerShouldBeAllowedWithoutForcedHostTarget() {
        Player player = player(UUID.randomUUID(), "AuthRoutingPlayer");
        RegisteredServer authServer = server("auth", 25565);

        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task, "First connection to auth server should stay synchronous");
        assertTrue(event.getResult().isAllowed(), "Initial auth-server target should be allowed");
        assertSame(authServer, event.getResult().getServer().orElse(null));
        verify(connectionManager, never()).setForcedHostTarget(any(Player.class), anyString());
    }

    @Test
    void onServerPreConnect_embeddedPreparationFailure_ShouldDenyFailSecure() {
        Player player = player(UUID.randomUUID(), "RejectedEmbeddedPlayer");
        RegisteredServer authServer = server("auth", 25565);
        when(connectionManager.prepareAuthServerConnection(player)).thenReturn(false);
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task);
        assertFalse(event.getResult().isAllowed(),
                "Missing protocol support, capacity or forwarding trust must fail closed");
        verify(connectionManager, never()).setForcedHostTarget(any(Player.class), anyString());
    }

    @Test
    void onServerPreConnect_floodgateConfirmedUuid_bypassesAuthServer() {
        UUID bedrockUuid = installFloodgateBypass();

        Player player = player(bedrockUuid, ".BedrockUser");
        RegisteredServer backendServer = server("backend", 25566);
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task);
        assertSame(backendServer, event.getResult().getServer().orElse(null));
        verify(connectionManager, never()).setForcedHostTarget(any(Player.class), anyString());
    }

    @Test
    void onServerPreConnect_floodgateConfirmedUuid_initialAuthTargetSelectsBackendAsync() {
        UUID bedrockUuid = installFloodgateBypass();

        Player player = activePlayer(bedrockUuid, ".BedrockAuthTarget");
        RegisteredServer authServer = server("auth", 25565);
        RegisteredServer backendServer = server("backend", 25566);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(CompletableFuture.completedFuture(Optional.of(backendServer)));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task, "Floodgate bypass must not leave a trusted player parked on auth");
        await(task);
        assertSame(backendServer, event.getResult().getServer().orElse(null));
        verify(connectionManager, never()).setForcedHostTarget(any(Player.class), anyString());
    }

    @Test
    void onServerPreConnect_floodgateConfirmedUuid_withoutAvailableBackendDisconnectsWithLocalizedReason() {
        UUID bedrockUuid = installFloodgateBypass();

        Player player = activePlayer(bedrockUuid, ".BedrockWithoutBackend");
        RegisteredServer authServer = server("auth", 25565);
        when(connectionManager.findAvailableBackendServerForInitialConnectionAsync(player))
                .thenReturn(CompletableFuture.completedFuture(Optional.empty()));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, authServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task, "Floodgate bypass must not leave a trusted player parked on auth");
        await(task);
        assertFalse(event.getResult().isAllowed(), "Missing backend must never fall through to limbo as a fake bypass");
        assertDisconnectedWith(player, "No game servers available. Please try again.");
    }

    @Test
    void onServerPreConnect_prefixOnlyWithoutFloodgateUuid_doesNotBypassAuthServer() {
        UUID unverifiedUuid = UUID.randomUUID();
        FloodgateApi.install(".", Set.of(), List.of());
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);
        when(settings.isFloodgateBypassAuthServerEnabled()).thenReturn(true);

        Player player = player(unverifiedUuid, ".Pretender");
        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        when(proxyServer.getServer("auth")).thenReturn(Optional.of(authServer));
        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNull(task);
        assertSame(authServer, event.getResult().getServer().orElse(null),
                "A username prefix alone must never grant Bedrock auth bypass");
        verify(connectionManager).setForcedHostTarget(player, "backend");
    }

    @Test
    void testOnServerPreConnect_uuidMismatchShouldDenyAndClearCachedState() {
        String username = "MismatchPlayer";
        UUID playerUuid = UUID.randomUUID();
        String playerIp = "192.0.2.42";

        Player player = activePlayer(playerUuid, username, playerIp);
        when(player.isOnlineMode()).thenReturn(false);

        RegisteredPlayer storedPlayer = new RegisteredPlayer();
        storedPlayer.setNickname(username);
        storedPlayer.setUuid(UUID.randomUUID().toString());
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(storedPlayer)));
        when(authCache.isPlayerAuthorized(playerUuid, playerIp)).thenReturn(true);
        when(authCache.hasActiveSession(playerUuid, username, playerIp)).thenReturn(true);

        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer previousServer = server("auth", 25565);

        activateConnection(player);
        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer, previousServer);

        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task, "Backend UUID verification should be asynchronous");
        await(task);
        assertFalse(event.getResult().isAllowed(), "UUID mismatch must deny backend access");
        verify(authCache, atLeastOnce()).removeAuthorizedPlayer(playerUuid);
        verify(authCache, atLeastOnce()).endSession(playerUuid);
    }

    @ParameterizedTest
    @EnumSource(PendingTotpState.Kind.class)
    void onDisconnect_CurrentLogoutOwner_InvalidatesSessionAndPendingTwoFactor(
            PendingTotpState.Kind pendingKind) throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "DisconnectedPlayer");
        PendingTotpStore pendingTotpStore = new PendingTotpStore(Duration.ofMinutes(5), null);
        PendingTotpState pendingState = pendingKind == PendingTotpState.Kind.LOGIN
                ? PendingTotpState.forLogin(
                        playerUuid, mock(RegisteredPlayer.class), "192.0.2.50")
                : PendingTotpState.forSetup(playerUuid, "JBSWY3DPEHPK3PXP", "192.0.2.50");
        pendingTotpStore.put(pendingState);
        TotpReplayGuard replayGuard = new TotpReplayGuard();
        assertTrue(replayGuard.consume(playerUuid, 100L));
        AuthTimeoutScheduler timeoutScheduler = mock(AuthTimeoutScheduler.class);
        setPluginField("pendingTotpStore", pendingTotpStore);
        setPluginField("totpReplayGuard", replayGuard);
        setPluginField("authTimeoutScheduler", timeoutScheduler);

        authListener.onDisconnect(new DisconnectEvent(
                player, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN));

        verify(authCache).removeAuthorizedPlayer(playerUuid);
        verify(authCache).endSession(playerUuid);
        verify(connectionManager).clearTransferState(player);
        verify(timeoutScheduler).cancel(playerUuid);
        assertTrue(pendingTotpStore.get(playerUuid).isEmpty(),
                "A disconnected connection must not leave a reusable 2FA continuation");
        assertFalse(replayGuard.consume(playerUuid, 100L),
                "Logout must not reset the one-time TOTP replay window");
    }

    @Test
    void onDisconnect_TransferCleanupFailure_StillCancelsTimeoutAndRetiresOwner()
            throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "CleanupFailurePlayer");
        AuthTimeoutScheduler timeoutScheduler = mock(AuthTimeoutScheduler.class);
        setPluginField("authTimeoutScheduler", timeoutScheduler);
        activateConnection(player);
        doThrow(new IllegalStateException("controlled transfer cleanup failure"))
                .when(connectionManager).clearTransferState(player);

        authListener.onDisconnect(new DisconnectEvent(
                player, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN));

        verify(authCache).removeAuthorizedPlayer(playerUuid);
        verify(authCache).endSession(playerUuid);
        verify(timeoutScheduler).cancel(playerUuid);
        assertNull(plugin.getConnectionLifecycleRegistry().capture(player),
                "Cleanup failure must not preserve a current lifecycle owner");
    }

    @Test
    void onDisconnect_conflictingLogin_doesNotClearActivePlayersUuidState() {
        UUID sharedOfflineUuid = UUID.randomUUID();
        Player activePlayer = player(sharedOfflineUuid);
        Player conflictingConnection = player(sharedOfflineUuid, "DuplicateName");
        when(proxyServer.getPlayer(sharedOfflineUuid)).thenReturn(Optional.of(activePlayer));

        authListener.onDisconnect(new DisconnectEvent(
                conflictingConnection, DisconnectEvent.LoginStatus.CONFLICTING_LOGIN));

        verify(authCache, never()).removeAuthorizedPlayer(sharedOfflineUuid);
        verify(authCache, never()).endSession(sharedOfflineUuid);
        verify(connectionManager, never()).clearTransferState(any(Player.class));
    }

    @Test
    void onPostLogin_replacementConnection_publishesNewOwnerBeforeClearingOldOwnerAndRouting() {
        UUID sharedOfflineUuid = UUID.randomUUID();
        Player oldConnection = player(sharedOfflineUuid, "ReconnectPlayer", "192.0.2.70");
        Player replacementConnection = player(sharedOfflineUuid, "ReconnectPlayer", "192.0.2.70");

        AtomicBoolean delayedDisconnectObservedNewOwner = new AtomicBoolean();
        doAnswer(ignored -> {
            authListener.onDisconnect(new DisconnectEvent(
                    oldConnection, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN));
            delayedDisconnectObservedNewOwner.set(true);
            return null;
        }).when(connectionManager).beginTransferSession(replacementConnection);

        authListener.onPostLogin(new PostLoginEvent(oldConnection));
        org.mockito.Mockito.clearInvocations(connectionManager, postLoginHandler, authCache);
        authListener.onPostLogin(new PostLoginEvent(replacementConnection));

        assertTrue(delayedDisconnectObservedNewOwner.get(),
                "Replacement publication hook must observe B as the active listener owner");
        verify(authCache).removeAuthorizedPlayer(sharedOfflineUuid);
        verify(authCache).endSession(sharedOfflineUuid);
        var routingOrder = inOrder(connectionManager, postLoginHandler);
        routingOrder.verify(connectionManager).beginTransferSession(replacementConnection);
        routingOrder.verify(connectionManager).clearTransferState(oldConnection);
        routingOrder.verify(postLoginHandler).handleOfflinePlayer(replacementConnection, "192.0.2.70");
    }

    @Test
    void onPostLogin_TransferPublicationFailureRetiresAndDisconnectsReplacement() {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "FailedPublicationPlayer", "192.0.2.76");
        doThrow(new IllegalStateException("controlled task cancellation failure"))
                .when(connectionManager).beginTransferSession(player);

        authListener.onPostLogin(new PostLoginEvent(player));

        assertNull(plugin.getConnectionLifecycleRegistry().capture(player),
                "A failed transfer publication must not leave a current lifecycle owner");
        verify(authCache).removeAuthorizedPlayer(playerUuid);
        verify(authCache).endSession(playerUuid);
        verify(connectionManager).clearTransferState(player);
        verify(player).disconnect(any(Component.class));
        verify(postLoginHandler, never()).handleOfflinePlayer(any(Player.class), anyString());
        verify(postLoginHandler, never()).handlePremiumPlayer(any(Player.class), anyString());
    }

    @Test
    void onPostLogin_PremiumConnectionRetiredAfterActivation_DoesNotAuthorizeAfterLogout()
            throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "RetiredPremiumPlayer");
        when(player.isOnlineMode()).thenReturn(true);
        CountDownLatch addressLookupEntered = new CountDownLatch(1);
        CountDownLatch releaseAddressLookup = new CountDownLatch(1);
        doAnswer(ignored -> {
            if (addressLookupEntered.getCount() != 0L) {
                addressLookupEntered.countDown();
                assertTrue(releaseAddressLookup.await(2, TimeUnit.SECONDS));
            }
            return new InetSocketAddress("192.0.2.75", 25565);
        }).when(player).getRemoteAddress();

        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<?> postLogin = executor.submit(
                    () -> authListener.onPostLogin(new PostLoginEvent(player)));
            assertTrue(addressLookupEntered.await(2, TimeUnit.SECONDS),
                    "PostLogin must publish the lifecycle generation before logout");

            authListener.onDisconnect(new DisconnectEvent(
                    player, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN));
            releaseAddressLookup.countDown();
            postLogin.get(2, TimeUnit.SECONDS);
        }

        verify(postLoginHandler, never()).handlePremiumPlayer(player, "192.0.2.75");
        verify(authCache, never()).authorize(eq(playerUuid), any(), anyString(), anyString());
    }

    @Test
    void conflictMessageLookup_CompletesAfterLogout_DoesNotMessageRetiredConnection()
            throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "RetiredConflictPlayer");
        CountDownLatch conflictLookupEntered = new CountDownLatch(1);
        CountDownLatch releaseConflictLookup = new CountDownLatch(1);
        doAnswer(ignored -> {
            conflictLookupEntered.countDown();
            assertTrue(releaseConflictLookup.await(2, TimeUnit.SECONDS));
            return true;
        }).when(postLoginHandler).shouldShowConflictMessage(player);
        var operation = plugin.getConnectionLifecycleRegistry().activate(player, ignored -> { });
        assertNotNull(operation);

        CompletableFuture<Void> lookup = authListener.checkConflictMessageAsync(player, operation);
        assertTrue(conflictLookupEntered.await(2, TimeUnit.SECONDS));
        authListener.onDisconnect(new DisconnectEvent(
                player, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN));
        releaseConflictLookup.countDown();
        lookup.get(2, TimeUnit.SECONDS);

        verify(postLoginHandler, never()).showConflictResolutionMessage(player);
    }

    @Test
    void onServerPreConnect_StaleUuidMismatchCompletion_DoesNotClearReplacementAuthorization() {
        UUID sharedUuid = UUID.randomUUID();
        Player staleConnection = mock(Player.class);
        Player replacementConnection = mock(Player.class);
        for (Player connection : List.of(staleConnection, replacementConnection)) {
            stubPlayerIdentity(connection, sharedUuid, "UuidCheckReplacement", "192.0.2.78");
            when(connection.isOnlineMode()).thenReturn(false);
            when(connection.isActive()).thenReturn(true);
        }
        CompletableFuture<DatabaseManager.DbResult<RegisteredPlayer>> pendingLookup =
                new CompletableFuture<>();
        when(databaseManager.findPlayerByNickname("UuidCheckReplacement"))
                .thenReturn(pendingLookup);
        when(authCache.isPlayerAuthorized(sharedUuid, "192.0.2.78")).thenReturn(true);
        when(authCache.hasActiveSession(sharedUuid, "UuidCheckReplacement", "192.0.2.78"))
                .thenReturn(true);
        RegisteredServer backendServer = mock(RegisteredServer.class);
        RegisteredServer authServer = mock(RegisteredServer.class);
        when(backendServer.getServerInfo()).thenReturn(
                new ServerInfo("backend", InetSocketAddress.createUnresolved("127.0.0.1", 25566)));
        when(authServer.getServerInfo()).thenReturn(
                new ServerInfo("auth", InetSocketAddress.createUnresolved("127.0.0.1", 25565)));
        activateConnection(staleConnection);
        ServerPreConnectEvent staleEvent =
                new ServerPreConnectEvent(staleConnection, backendServer, authServer);
        EventTask staleVerification = authListener.onServerPreConnect(staleEvent);
        assertNotNull(staleVerification);

        authListener.onPostLogin(new PostLoginEvent(replacementConnection));
        org.mockito.Mockito.clearInvocations(authCache);
        RegisteredPlayer mismatchedOwner = new RegisteredPlayer();
        mismatchedOwner.setNickname("UuidCheckReplacement");
        mismatchedOwner.setUuid(UUID.randomUUID().toString());
        pendingLookup.complete(DatabaseManager.DbResult.success(mismatchedOwner));
        await(staleVerification);

        assertFalse(staleEvent.getResult().isAllowed(),
                "A stale verification completion must remain fail-closed");
        verify(authCache, never()).removeAuthorizedPlayer(sharedUuid);
        verify(authCache, never()).endSession(sharedUuid);
    }

    @Test
    void onServerPreConnect_PremiumGenerationReplacedDuringCacheRead_DeniesStaleEvent() {
        UUID sharedUuid = UUID.randomUUID();
        Player staleConnection = player(sharedUuid, "PremiumReplacement", "192.0.2.79");
        when(staleConnection.isOnlineMode()).thenReturn(true);
        Player replacementConnection = player(sharedUuid);
        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        activateConnection(staleConnection);
        when(authCache.isPlayerAuthorized(sharedUuid, "192.0.2.79")).thenAnswer(ignored -> {
            assertNotNull(plugin.getConnectionLifecycleRegistry().activate(
                    replacementConnection, previous -> { }));
            return false;
        });
        ServerPreConnectEvent staleEvent =
                new ServerPreConnectEvent(staleConnection, backendServer, authServer);

        EventTask task = authListener.onServerPreConnect(staleEvent);
        if (task != null) {
            await(task);
        }

        assertFalse(staleEvent.getResult().isAllowed(),
                "A premium event replaced during its cache read must stay fail-closed");
        verify(postLoginHandler, never()).handlePremiumPlayer(staleConnection, "192.0.2.79");
    }

    @Test
    void onServerPreConnect_OfflineUuidCompletionForInactiveOwner_DeniesEvent() {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "InactiveUuidOwner", "192.0.2.80");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.isActive()).thenReturn(false);
        RegisteredPlayer storedPlayer = new RegisteredPlayer();
        storedPlayer.setNickname("InactiveUuidOwner");
        storedPlayer.setUuid(playerUuid.toString());
        when(databaseManager.findPlayerByNickname("InactiveUuidOwner"))
                .thenReturn(CompletableFuture.completedFuture(
                        DatabaseManager.DbResult.success(storedPlayer)));
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.80")).thenReturn(true);
        when(authCache.hasActiveSession(
                playerUuid, "InactiveUuidOwner", "192.0.2.80")).thenReturn(true);
        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        activateConnection(player);
        ServerPreConnectEvent event =
                new ServerPreConnectEvent(player, backendServer, authServer);

        EventTask task = authListener.onServerPreConnect(event);
        assertNotNull(task);
        await(task);

        assertFalse(event.getResult().isAllowed(),
                "An inactive concrete connection must never inherit the default allow result");
    }

    @Test
    void onServerConnected_ReplacedConnectionCannotReplaceCurrentOwnersAuthTimeout()
            throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Player staleConnection = mock(Player.class);
        Player currentConnection = mock(Player.class);
        for (Player connection : List.of(staleConnection, currentConnection)) {
            stubPlayerIdentity(connection, playerUuid, "TimeoutOwnerPlayer", "192.0.2.77");
            when(connection.isOnlineMode()).thenReturn(false);
        }
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.77")).thenReturn(false);
        when(databaseManager.findPlayerByNickname("TimeoutOwnerPlayer"))
                .thenReturn(new CompletableFuture<>());
        AuthTimeoutScheduler timeoutScheduler = mock(AuthTimeoutScheduler.class);
        setPluginField("authTimeoutScheduler", timeoutScheduler);
        RegisteredServer authServer = mock(RegisteredServer.class);
        ServerInfo authServerInfo = mock(ServerInfo.class);
        when(authServer.getServerInfo()).thenReturn(authServerInfo);
        when(authServerInfo.getName()).thenReturn("auth");

        authListener.onPostLogin(new PostLoginEvent(staleConnection));
        authListener.onPostLogin(new PostLoginEvent(currentConnection));
        authListener.onServerConnected(new ServerConnectedEvent(currentConnection, authServer, null));
        authListener.onServerConnected(new ServerConnectedEvent(staleConnection, authServer, null));

        verify(timeoutScheduler).schedule(currentConnection);
        verify(timeoutScheduler, never()).schedule(staleConnection);
        verify(staleConnection, never()).sendMessage(any(Component.class));
    }

    @Test
    void onDisconnect_LogoutFromReplacedConnection_DoesNotClearReplacementState() throws Exception {
        UUID sharedOfflineUuid = UUID.randomUUID();
        Player oldConnection = player(sharedOfflineUuid, "LogoutReplacementPlayer", "192.0.2.71");
        Player replacementConnection = player(sharedOfflineUuid, "LogoutReplacementPlayer", "192.0.2.72");

        authListener.onPostLogin(new PostLoginEvent(oldConnection));
        authListener.onPostLogin(new PostLoginEvent(replacementConnection));

        PendingTotpStore replacementPending = new PendingTotpStore(Duration.ofMinutes(5), null);
        replacementPending.put(PendingTotpState.forSetup(
                sharedOfflineUuid, "JBSWY3DPEHPK3PXP", "192.0.2.72"));
        AuthTimeoutScheduler timeoutScheduler = mock(AuthTimeoutScheduler.class);
        setPluginField("pendingTotpStore", replacementPending);
        setPluginField("authTimeoutScheduler", timeoutScheduler);
        org.mockito.Mockito.clearInvocations(authCache, connectionManager, timeoutScheduler);

        authListener.onDisconnect(new DisconnectEvent(
                oldConnection, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN));

        verify(authCache, never()).removeAuthorizedPlayer(sharedOfflineUuid);
        verify(authCache, never()).endSession(sharedOfflineUuid);
        verify(connectionManager, never()).clearTransferState(any(Player.class));
        verify(timeoutScheduler, never()).cancel(sharedOfflineUuid);
        assertTrue(replacementPending.get(sharedOfflineUuid).isPresent(),
                "A stale logout disconnect must not invalidate B's pending 2FA state");
    }

    @Test
    void onDisconnect_OwnerCleanupInterleavesWithReplacementPublication_DoesNotClearReplacement()
            throws Exception {
        UUID sharedOfflineUuid = UUID.randomUUID();
        Player oldConnection = player(sharedOfflineUuid, "InterleavedReplacementPlayer", "192.0.2.73");
        Player replacementConnection = player(sharedOfflineUuid, "InterleavedReplacementPlayer", "192.0.2.74");

        PendingTotpStore replacementPending = new PendingTotpStore(Duration.ofMinutes(5), null);
        AuthTimeoutScheduler timeoutScheduler = mock(AuthTimeoutScheduler.class);
        setPluginField("pendingTotpStore", replacementPending);
        setPluginField("authTimeoutScheduler", timeoutScheduler);

        authListener.onPostLogin(new PostLoginEvent(oldConnection));
        org.mockito.Mockito.clearInvocations(authCache, connectionManager, timeoutScheduler);

        CountDownLatch oldCleanupEntered = new CountDownLatch(1);
        CountDownLatch releaseOldCleanup = new CountDownLatch(1);
        CountDownLatch replacementAttempted = new CountDownLatch(1);
        doAnswer(ignored -> {
            oldCleanupEntered.countDown();
            assertTrue(releaseOldCleanup.await(2, TimeUnit.SECONDS));
            return null;
        }).when(authCache).removeAuthorizedPlayer(sharedOfflineUuid);
        doAnswer(ignored -> {
            replacementPending.put(PendingTotpState.forSetup(
                    sharedOfflineUuid, "JBSWY3DPEHPK3PXP", "192.0.2.74"));
            timeoutScheduler.schedule(replacementConnection);
            return null;
        }).when(connectionManager).beginTransferSession(replacementConnection);

        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<?> oldDisconnect = executor.submit(() -> authListener.onDisconnect(
                    new DisconnectEvent(oldConnection, DisconnectEvent.LoginStatus.SUCCESSFUL_LOGIN)));
            assertTrue(oldCleanupEntered.await(1, TimeUnit.SECONDS),
                    "The old owner must enter cleanup before B is published");
            Future<?> replacementLogin = executor.submit(() -> {
                replacementAttempted.countDown();
                authListener.onPostLogin(new PostLoginEvent(replacementConnection));
            });
            assertTrue(replacementAttempted.await(2, TimeUnit.SECONDS));
            releaseOldCleanup.countDown();

            oldDisconnect.get(3, TimeUnit.SECONDS);
            replacementLogin.get(3, TimeUnit.SECONDS);
        }

        assertTrue(replacementPending.get(sharedOfflineUuid).isPresent(),
                "A cleanup that already claimed A must not erase B published concurrently");
        var timeoutOrder = inOrder(timeoutScheduler);
        timeoutOrder.verify(timeoutScheduler).cancel(sharedOfflineUuid);
        timeoutOrder.verify(timeoutScheduler).schedule(replacementConnection);
    }

    @Test
    void onServerPreConnect_unauthorizedBackendAccess_sendsMustLoginWithoutDuplicateMarker() {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "UnauthPlayer", "192.0.2.82");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.isActive()).thenReturn(true);
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.82")).thenReturn(false);

        RegisteredServer authServer = server("auth", 25565);
        RegisteredServer backendServer = server("backend", 25566);
        activateConnection(player);

        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer, authServer);
        EventTask task = authListener.onServerPreConnect(event);

        assertNotNull(task);
        await(task);
        assertFalse(event.getResult().isAllowed(), "Unauthorized backend connection must be denied");

        ArgumentCaptor<Component> messageCaptor = ArgumentCaptor.forClass(Component.class);
        verify(player).sendMessage(messageCaptor.capture());
        assertEquals("❌ You must log in to auth!", PLAIN_TEXT.serialize(messageCaptor.getValue()));
    }

    @Test
    void onServerConnected_databaseLookupFails_sendsGenericPromptFallback() throws Exception {
        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "FallbackPlayer", "192.0.2.81");
        when(player.isOnlineMode()).thenReturn(false);
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.81")).thenReturn(false);
        when(databaseManager.findPlayerByNickname("FallbackPlayer"))
                .thenReturn(CompletableFuture.failedFuture(new RuntimeException("db down")));

        RegisteredServer authServer = namedAuthServer();
        injectAuthTimeoutScheduler();

        activateConnection(player);
        authListener.onServerConnected(new ServerConnectedEvent(player, authServer, null));

        ArgumentCaptor<Component> componentCaptor = ArgumentCaptor.forClass(Component.class);
        verify(player, times(2)).sendMessage(componentCaptor.capture());
        String fallback = PLAIN_TEXT.serialize(componentCaptor.getAllValues().get(1));
        assertTrue(fallback.contains("/login") && fallback.contains("/register"),
                "A failed DB lookup must still leave the player with usable instructions, got: "
                        + fallback);
    }

    @Test
    void onServerConnected_authHeaderWithHexFormatting_parsesColors() throws Exception {
        messages = new Messages() {
            @Override
            public String get(String key, Object... args) {
                if ("auth.header".equals(key)) {
                    return "<#FF6700>&lSecurity";
                }
                return super.get(key, args);
            }
        };
        authListener = new AuthListener(
                plugin,
                authCache,
                settings,
                preLoginHandler,
                postLoginHandler,
                connectionManager,
                databaseManager,
                messages
        );

        UUID playerUuid = UUID.randomUUID();
        Player player = player(playerUuid, "GradientPlayer", "192.0.2.80");
        when(player.isOnlineMode()).thenReturn(false);
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.80")).thenReturn(false);
        when(databaseManager.findPlayerByNickname("GradientPlayer"))
                .thenReturn(new CompletableFuture<>());

        RegisteredServer authServer = namedAuthServer();
        injectAuthTimeoutScheduler();

        activateConnection(player);
        authListener.onServerConnected(new ServerConnectedEvent(player, authServer, null));

        ArgumentCaptor<net.kyori.adventure.text.Component> componentCaptor =
                ArgumentCaptor.forClass(net.kyori.adventure.text.Component.class);
        verify(player).sendMessage(componentCaptor.capture());
        net.kyori.adventure.text.Component header = componentCaptor.getValue();
        assertEquals("Security", PLAIN_TEXT.serialize(header));
        assertEquals(TextColor.color(0xFF6700), header.color());
        assertEquals(TextDecoration.State.TRUE, header.decoration(TextDecoration.BOLD));
    }

    @Test
    void onPreLogin_premiumNickWithoutDbRecord_andFlagEnabled_forcesOfflineMode() {
        String username = "CrackedOnPremium";
        UUID premiumUuid = UUID.randomUUID();
        when(settings.isAllowCrackedOnPremiumNicks()).thenReturn(true);
        stubPremiumResolutionWithoutRecord(username, premiumUuid);

        PreLoginEvent event = new PreLoginEvent(createConnection("192.0.2.30"), username);

        EventTask task = authListener.onPreLogin(event);

        assertNotNull(task, "Premium resolution path must run asynchronously");
        await(task);
        assertTrue(event.getResult().isForceOfflineMode(),
                "Flag-enabled bypass must force offline mode so cracked clients can register the nick");
    }

    @Test
    void onPreLogin_signedKeyClientOnPasswordAccountWithPremiumNamesake_forcesOnlineMode() {
        String username = "SharedNick";
        UUID namesakeUuid = UUID.randomUUID();
        when(preLoginHandler.resolvePremiumStatusForSignedKeyClientAsync(
                eq(username), any(InetAddress.class)))
                .thenReturn(CompletableFuture.completedFuture(
                        new PreLoginHandler.PremiumResolutionResult(true, namesakeUuid)));
        RegisteredPlayer passwordAccount = new RegisteredPlayer();
        passwordAccount.setNickname(username);
        passwordAccount.setUuid(UUID.randomUUID().toString());
        passwordAccount.setHash("$2a$10$offlinehashvalueofflinehashvalueofflinehashval");
        when(databaseManager.findPlayerByNicknameOrPremiumUuidReadOnly(username, namesakeUuid))
                .thenReturn(CompletableFuture.completedFuture(
                        DatabaseManager.DbResult.success(passwordAccount)));
        when(databaseManager.isPlayerPremiumRuntime(passwordAccount)).thenReturn(false);

        com.velocitypowered.api.proxy.LoginPhaseConnection keyedConnection =
                mock(com.velocitypowered.api.proxy.LoginPhaseConnection.class);
        when(keyedConnection.getRemoteAddress()).thenReturn(new InetSocketAddress("192.0.2.33", 25565));
        when(keyedConnection.getIdentifiedKey()).thenReturn(
                mock(com.velocitypowered.api.proxy.crypto.IdentifiedKey.class));
        PreLoginEvent event = new PreLoginEvent(keyedConnection, username);

        EventTask task = authListener.onPreLogin(event);

        assertNotNull(task);
        await(task);
        assertTrue(event.getResult().isOnlineModeAllowed(),
                "A signed-key client must go through the Mojang handshake instead of the password flow");
        verify(preLoginHandler).markNicknameConflict(passwordAccount, username);
        verify(preLoginHandler, never()).resolvePremiumStatusAsync(eq(username), any(InetAddress.class));
    }

    @Test
    void onPreLogin_premiumNickWithoutDbRecord_andFlagDisabled_forcesOnlineMode() {
        String username = "DefaultPremiumNick";
        UUID premiumUuid = UUID.randomUUID();
        when(settings.isAllowCrackedOnPremiumNicks()).thenReturn(false);
        stubPremiumResolutionWithoutRecord(username, premiumUuid);

        PreLoginEvent event = new PreLoginEvent(createConnection("192.0.2.31"), username);

        EventTask task = authListener.onPreLogin(event);

        assertNotNull(task);
        await(task);
        assertTrue(event.getResult().isOnlineModeAllowed(),
                "Default (flag off) must keep nickname-theft protection: Mojang handshake forced");
    }

    @Test
    void onPreLogin_premiumNickWithExistingPremiumRecord_andFlagEnabled_stillForcesOnlineMode() {
        String username = "LegitPremiumOwner";
        UUID premiumUuid = UUID.randomUUID();
        when(settings.isAllowCrackedOnPremiumNicks()).thenReturn(true);
        when(preLoginHandler.resolvePremiumStatusAsync(eq(username), any(InetAddress.class)))
                .thenReturn(CompletableFuture.completedFuture(
                        new PreLoginHandler.PremiumResolutionResult(true, premiumUuid)));

        RegisteredPlayer storedPlayer = new RegisteredPlayer();
        storedPlayer.setNickname(username);
        storedPlayer.setUuid(premiumUuid.toString());
        storedPlayer.setPremiumUuid(premiumUuid.toString());
        when(databaseManager.findPlayerByNicknameOrPremiumUuidReadOnly(username, premiumUuid))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(storedPlayer)));
        when(databaseManager.isPlayerPremiumRuntime(storedPlayer)).thenReturn(true);
        when(preLoginHandler.isNicknameConflict(storedPlayer, true, true, premiumUuid)).thenReturn(false);

        PreLoginEvent event = new PreLoginEvent(createConnection("192.0.2.32"), username);

        EventTask task = authListener.onPreLogin(event);

        assertNotNull(task);
        await(task);
        assertTrue(event.getResult().isOnlineModeAllowed(),
                "SECURITY: returning premium owner with matching DB record must NEVER skip Mojang handshake even when the bypass flag is on");
    }

    @Test
    void onGameProfileRequest_legacyBindingShouldExposeHistoricalUuidAndCacheVerifiedUuid() {
        String username = "LegacyPremium";
        UUID verifiedPremiumUuid = UUID.randomUUID();
        UUID historicalBackendUuid = UUID.randomUUID();
        InboundConnection connection = createConnection("192.0.2.40");
        GameProfile originalProfile = new GameProfile(verifiedPremiumUuid, username, java.util.List.of());
        when(databaseManager.reconcileVerifiedPremiumProfile(username, verifiedPremiumUuid))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(
                        new DatabaseManager.PremiumProfileBinding(
                                historicalBackendUuid, verifiedPremiumUuid, true))));
        GameProfileRequestEvent event = new GameProfileRequestEvent(connection, originalProfile, true);

        EventTask task = authListener.onGameProfileRequest(event);

        assertNotNull(task);
        await(task);
        assertEquals(historicalBackendUuid, event.getGameProfile().getId());
        assertEquals(originalProfile.getProperties(), event.getGameProfile().getProperties(),
                "UUID rewrite must retain Mojang-signed profile properties");
        verify(authCache).addPremiumPlayer(username, verifiedPremiumUuid);
    }

    @Test
    void onGameProfileRequest_databaseFailureShouldDenyAtLoginEvent() {
        String username = "UnsafeBinding";
        UUID verifiedPremiumUuid = UUID.randomUUID();
        InetSocketAddress address = new InetSocketAddress("192.0.2.41", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfile originalProfile = new GameProfile(verifiedPremiumUuid, username, java.util.List.of());
        when(databaseManager.reconcileVerifiedPremiumProfile(username, verifiedPremiumUuid))
                .thenReturn(CompletableFuture.completedFuture(
                        DatabaseManager.DbResult.databaseError("database.error")));
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(connection, originalProfile, true);
        await(authListener.onGameProfileRequest(profileEvent));

        Player player = mock(Player.class);
        when(player.getUsername()).thenReturn(username);
        when(player.getUniqueId()).thenReturn(verifiedPremiumUuid);
        when(player.getRemoteAddress()).thenReturn(address);
        when(player.isOnlineMode()).thenReturn(true);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");

        authListener.onLogin(loginEvent);

        assertFalse(loginEvent.getResult().isAllowed(),
                "A failed UUID binding must never reach PostLogin/backend routing");
    }

    @Test
    void onLogin_verifiedPlayerRenamedByAnotherPlugin_isAllowedOnce() {
        UUID premiumUuid = UUID.randomUUID();
        InetSocketAddress address = new InetSocketAddress("192.0.2.46", 25565);
        requestProfile("RealName", premiumUuid, address, DatabaseManager.DbResult.success(
                DatabaseManager.PremiumProfileBinding.standard(premiumUuid)));

        assertTrue(loginAs("FancyNick", address), "1.6.5 accepted players renamed by another plugin");
        assertFalse(loginAs("FancyNick", address), "A binding must not be reusable");
    }

    @Test
    void onLogin_renamedPlayerWithFailedBinding_isDenied() {
        InetSocketAddress address = new InetSocketAddress("192.0.2.47", 25565);
        requestProfile("RealName", UUID.randomUUID(), address,
                DatabaseManager.DbResult.databaseError("database.error"));

        assertFalse(loginAs("FancyNick", address));
    }

    @Test
    void onLogin_renamedPlayerWithFailedBinding_cannotUseResultOfInterruptedLogin() {
        UUID interruptedUuid = UUID.randomUUID();
        InetSocketAddress address = new InetSocketAddress("192.0.2.48", 25565);
        requestProfile("Interrupted", interruptedUuid, address, DatabaseManager.DbResult.success(
                DatabaseManager.PremiumProfileBinding.standard(interruptedUuid)));
        requestProfile("RealName", UUID.randomUUID(), address,
                DatabaseManager.DbResult.databaseError("database.error"));

        assertFalse(loginAs("FancyNick", address));
    }

    private void requestProfile(String username, UUID premiumUuid, InetSocketAddress address,
                                DatabaseManager.DbResult<DatabaseManager.PremiumProfileBinding> result) {
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        when(databaseManager.reconcileVerifiedPremiumProfile(username, premiumUuid))
                .thenReturn(CompletableFuture.completedFuture(result));
        await(authListener.onGameProfileRequest(new GameProfileRequestEvent(
                connection, new GameProfile(premiumUuid, username, List.of()), true)));
    }

    private boolean loginAs(String username, InetSocketAddress address) {
        Player player = createTestPlayer(username, true, address.getAddress().getHostAddress());
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent event = new LoginEvent(player, "test-server-id");
        authListener.onLogin(event);
        return event.getResult().isAllowed();
    }

    @Test
    void onLogin_onlineModeWithoutAllowlistEntry_deniedFailClosed() {
        String username = "EvictedBinding";
        Player player = createTestPlayer(username, true, "192.0.2.44");
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");

        authListener.onLogin(loginEvent);

        assertFalse(loginEvent.getResult().isAllowed(),
                "Online-mode login without verified binding in allowlist must be denied fail-closed");
    }

    @Test
    void onGameProfileRequest_floodgateAsyncFailure_deniedAtLoginEvent() {
        String username = "AsyncFailure";
        UUID verifiedPremiumUuid = UUID.randomUUID();
        InetSocketAddress address = new InetSocketAddress("192.0.2.45", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);
        GameProfile originalProfile = new GameProfile(verifiedPremiumUuid, username, List.of());
        when(databaseManager.reconcileVerifiedPremiumProfile(username, verifiedPremiumUuid))
                .thenReturn(CompletableFuture.failedFuture(new RuntimeException("boom")));
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(connection, originalProfile, true);

        await(authListener.onGameProfileRequest(profileEvent));

        Player player = createTestPlayer(username, true, "192.0.2.45");
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);

        assertFalse(loginEvent.getResult().isAllowed());
    }

    @Test
    void onGameProfileRequest_offlineMixedCaseAccount_bindsToStoredAuthUuidAndAllowsLogin() {
        String storedNickname = "BENIXpolon";
        String loginNickname = "Benixpolon";
        UUID canonicalAuthUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + storedNickname).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        UUID variantOfflineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + loginNickname).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertNotEquals(canonicalAuthUuid, variantOfflineUuid);

        RegisteredPlayer stored = new RegisteredPlayer();
        stored.setNickname(storedNickname);
        stored.setUuid(canonicalAuthUuid.toString());
        stored.setHash("$2a$10$validhashedpassword");
        when(databaseManager.findPlayerByNickname(loginNickname))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(stored)));

        InetSocketAddress address = new InetSocketAddress("192.0.2.60", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        List<GameProfile.Property> properties = List.of(new GameProfile.Property("textures", "val", "sig"));
        GameProfile originalProfile = new GameProfile(variantOfflineUuid, loginNickname, properties);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(connection, originalProfile, false);

        await(authListener.onGameProfileRequest(profileEvent));

        assertEquals(canonicalAuthUuid, profileEvent.getGameProfile().getId(),
                "Case-variant offline login must bind to stored AUTH.UUID");
        assertEquals(properties, profileEvent.getGameProfile().getProperties(),
                "Offline UUID binding must preserve profile properties");

        Player player = activePlayer(canonicalAuthUuid, loginNickname, "192.0.2.60");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);

        assertTrue(loginEvent.getResult().isAllowed());
    }

    @Test
    void onGameProfileRequest_offlineLegacyV4UuidPasswordAccount_bindsToStoredAuthUuidAndAllowsLogin() {
        String username = "Franek2207";
        UUID legacyV4Uuid = UUID.fromString("250a468e-9545-4691-a05b-da34b4e1c840");
        UUID offlineV3Uuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertNotEquals(legacyV4Uuid, offlineV3Uuid);

        RegisteredPlayer stored = new RegisteredPlayer();
        stored.setNickname(username);
        stored.setUuid(legacyV4Uuid.toString());
        stored.setHash("$2a$10$legacyhashedpassword");
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(stored)));

        InetSocketAddress address = new InetSocketAddress("192.0.2.61", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(
                connection, new GameProfile(offlineV3Uuid, username, List.of()), false);

        await(authListener.onGameProfileRequest(profileEvent));

        assertEquals(legacyV4Uuid, profileEvent.getGameProfile().getId(),
                "Legacy v4 password account must bind to stored AUTH.UUID");

        Player player = activePlayer(legacyV4Uuid, username, "192.0.2.61");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);

        assertTrue(loginEvent.getResult().isAllowed());
    }

    @Test
    void onGameProfileRequest_storedUuidBelongsToPremiumPlayer_keepsProfileAndDeniesLogin() {
        String username = "Franek2207";
        UUID premiumOwnerUuid = UUID.fromString("250a468e-9545-4691-a05b-da34b4e1c840");
        UUID offlineUuid = offlineUuid(username);
        stubPasswordAccount(username, premiumOwnerUuid);
        when(databaseManager.findOtherUuidOwner(username, premiumOwnerUuid))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success("toja_Hyperox")));

        OfflineLogin login = loginOffline(username, offlineUuid, "192.0.2.70");

        assertEquals(offlineUuid, login.profileUuid(),
                "An unauthenticated connection must never carry the UUID of another player");
        assertDenied(login, "connection.error.uuid_mismatch");
    }

    @Test
    void onGameProfileRequest_ownerLookupFails_keepsProfileAndDeniesLogin() {
        String username = "OwnerLookupFail";
        UUID offlineUuid = offlineUuid(username);
        UUID storedUuid = UUID.randomUUID();
        stubPasswordAccount(username, storedUuid);
        when(databaseManager.findOtherUuidOwner(username, storedUuid))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.databaseError("db down")));

        OfflineLogin login = loginOffline(username, offlineUuid, "192.0.2.71");

        assertEquals(offlineUuid, login.profileUuid());
        assertDenied(login, "connection.error.database");
    }

    @Test
    void onGameProfileRequest_unregisteredNicknameOfRenamedAccount_deniesLogin() {
        String username = "OldPremiumNick";
        UUID offlineUuid = offlineUuid(username);
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));
        when(databaseManager.findOtherUuidOwner(username, offlineUuid))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success("newpremiumnick")));

        assertDenied(loginOffline(username, offlineUuid, "192.0.2.72"), "connection.error.uuid_mismatch");
    }

    @Test
    void onGameProfileRequest_accountAlreadyUsesConnectionUuid_skipsOwnerLookup() {
        String username = "RegularCracked";
        UUID offlineUuid = offlineUuid(username);
        stubPasswordAccount(username, offlineUuid);

        OfflineLogin login = loginOffline(username, offlineUuid, "192.0.2.73");

        assertEquals(offlineUuid, login.profileUuid());
        assertTrue(login.result().isAllowed());
        verify(databaseManager, never()).findOtherUuidOwner(anyString(), any(UUID.class));
    }

    private record OfflineLogin(UUID profileUuid, ResultedEvent.ComponentResult result) {
    }

    private void stubPasswordAccount(String username, UUID storedUuid) {
        RegisteredPlayer stored = new RegisteredPlayer();
        stored.setNickname(username);
        stored.setUuid(storedUuid.toString());
        stored.setHash("$2a$10$validhashedpassword");
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(stored)));
    }

    private OfflineLogin loginOffline(String username, UUID connectionUuid, String ip) {
        InetSocketAddress address = new InetSocketAddress(ip, 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(
                connection, new GameProfile(connectionUuid, username, List.of()), false);
        await(authListener.onGameProfileRequest(profileEvent));

        UUID profileUuid = profileEvent.getGameProfile().getId();
        Player player = activePlayer(profileUuid, username, ip);
        when(player.isOnlineMode()).thenReturn(false);
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);
        return new OfflineLogin(profileUuid, loginEvent.getResult());
    }

    private void assertDenied(OfflineLogin login, String messageKey) {
        assertFalse(login.result().isAllowed());
        assertEquals(messages.component(messageKey, NamedTextColor.RED),
                login.result().getReasonComponent().orElseThrow());
    }

    private static UUID offlineUuid(String username) {
        return UUID.nameUUIDFromBytes(
                ("OfflinePlayer:" + username).getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    @Test
    void onGameProfileRequest_offlinePasswordlessPremiumRow_doesNotBindStoredUuid() {
        String username = "PremiumOnlyRow";
        UUID storedPremiumUuid = UUID.randomUUID();
        UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(java.nio.charset.StandardCharsets.UTF_8));

        RegisteredPlayer stored = new RegisteredPlayer();
        stored.setNickname(username);
        stored.setUuid(storedPremiumUuid.toString());
        stored.setPremiumUuid(storedPremiumUuid.toString());
        stored.setHash(null);
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(stored)));

        InetSocketAddress address = new InetSocketAddress("192.0.2.62", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(
                connection, new GameProfile(offlineUuid, username, List.of()), false);

        await(authListener.onGameProfileRequest(profileEvent));

        assertEquals(offlineUuid, profileEvent.getGameProfile().getId(),
                "Offline connection must never inherit UUID from a passwordless premium row");
    }

    @Test
    void onGameProfileRequest_offlineRowWithPremiumUuid_respectsPremiumCheckSetting() {
        String username = "HybridAccount";
        UUID storedUuid = UUID.randomUUID();
        UUID premiumUuid = UUID.randomUUID();
        UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(java.nio.charset.StandardCharsets.UTF_8));

        RegisteredPlayer stored = new RegisteredPlayer();
        stored.setNickname(username);
        stored.setUuid(storedUuid.toString());
        stored.setPremiumUuid(premiumUuid.toString());
        stored.setHash("$2a$10$hybridpasswordhash");
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(stored)));

        // When premium-check-enabled=true, offline connection must not bind a Mojang-verified row.
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        InboundConnection checkedConn = mock(InboundConnection.class);
        when(checkedConn.getRemoteAddress()).thenReturn(new InetSocketAddress("192.0.2.63", 25565));
        GameProfileRequestEvent checkedEvent = new GameProfileRequestEvent(
                checkedConn, new GameProfile(offlineUuid, username, List.of()), false);
        await(authListener.onGameProfileRequest(checkedEvent));
        assertEquals(offlineUuid, checkedEvent.getGameProfile().getId(),
                "When premium-check is enabled, offline connection must not inherit PREMIUMUUID row");

        // When premium-check-enabled=false, password accounts bind to AUTH.UUID even if PREMIUMUUID is set.
        when(settings.isPremiumCheckEnabled()).thenReturn(false);
        InboundConnection uncheckedConn = mock(InboundConnection.class);
        when(uncheckedConn.getRemoteAddress()).thenReturn(new InetSocketAddress("192.0.2.64", 25565));
        GameProfileRequestEvent uncheckedEvent = new GameProfileRequestEvent(
                uncheckedConn, new GameProfile(offlineUuid, username, List.of()), false);
        await(authListener.onGameProfileRequest(uncheckedEvent));
        assertEquals(storedUuid, uncheckedEvent.getGameProfile().getId(),
                "When premium-check is disabled, password accounts must bind to AUTH.UUID");
    }

    @Test
    void onGameProfileRequest_offlineUnregisteredPlayer_preservesUuidAndAllowsLogin() {
        String username = "BrandNewCracked";
        UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));

        InetSocketAddress address = new InetSocketAddress("192.0.2.65", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(
                connection, new GameProfile(offlineUuid, username, List.of()), false);

        await(authListener.onGameProfileRequest(profileEvent));

        assertEquals(offlineUuid, profileEvent.getGameProfile().getId());

        Player player = activePlayer(offlineUuid, username, "192.0.2.65");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);

        assertTrue(loginEvent.getResult().isAllowed());
    }

    @Test
    void onGameProfileRequest_offlineFloodgateBedrockPlayer_preservesUuidAndAllowsLogin() {
        UUID bedrockUuid = UUID.randomUUID();
        FloodgateApi.install(".", Set.of(bedrockUuid), List.of());
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);

        InetSocketAddress address = new InetSocketAddress("192.0.2.68", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(
                connection, new GameProfile(bedrockUuid, ".BedrockOffline", List.of()), false);

        EventTask task = authListener.onGameProfileRequest(profileEvent);
        if (task != null) {
            await(task);
        }

        assertEquals(bedrockUuid, profileEvent.getGameProfile().getId(),
                "Bedrock Floodgate UUID must never be overwritten by offline binding");
        verify(databaseManager, never()).findPlayerByNickname(".BedrockOffline");

        Player player = activePlayer(bedrockUuid, ".BedrockOffline", "192.0.2.68");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);

        assertTrue(loginEvent.getResult().isAllowed());
    }

    @Test
    void onGameProfileRequest_offlineDatabaseFailure_deniedFailClosedAtLogin() {
        String username = "OfflineDbFail";
        UUID offlineUuid = UUID.randomUUID();
        when(databaseManager.findPlayerByNickname(username))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.databaseError("db down")));

        InetSocketAddress address = new InetSocketAddress("192.0.2.66", 25565);
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(address);
        GameProfileRequestEvent profileEvent = new GameProfileRequestEvent(
                connection, new GameProfile(offlineUuid, username, List.of()), false);

        await(authListener.onGameProfileRequest(profileEvent));

        Player player = activePlayer(offlineUuid, username, "192.0.2.66");
        when(player.isOnlineMode()).thenReturn(false);
        when(player.getRemoteAddress()).thenReturn(address);
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");
        authListener.onLogin(loginEvent);

        assertFalse(loginEvent.getResult().isAllowed(),
                "Database error during offline GameProfile binding must deny fail-closed at LoginEvent");
    }

    @Test
    void onLogin_offlineWithoutGameProfileBinding_deniedFailClosed() {
        Player player = createTestPlayer("UnboundOffline", false, "192.0.2.67");
        LoginEvent loginEvent = new LoginEvent(player, "test-server-id");

        authListener.onLogin(loginEvent);

        assertFalse(loginEvent.getResult().isAllowed(),
                "Offline login without prior GameProfile binding must be denied fail-closed");
    }

    @Test
    void onServerPreConnect_unauthenticatedOfflinePlayer_deniesWithoutDatabaseLookup() {
        UUID playerUuid = UUID.randomUUID();
        Player player = activePlayer(playerUuid, "UnauthBackendProbe", "192.0.2.70");
        when(player.isOnlineMode()).thenReturn(false);
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.70")).thenReturn(false);
        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        activateConnection(player);

        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer, authServer);
        await(authListener.onServerPreConnect(event));

        assertFalse(event.getResult().isAllowed());
        verify(databaseManager, never()).findPlayerByNickname(anyString());
        verify(player).sendMessage(argThat((Component c) ->
                PLAIN_TEXT.serialize(c).contains(messages.get("auth.must_login"))));
    }

    @Test
    void onServerPreConnect_authenticatedOfflineUuidMismatch_sendsUuidMismatchAndRevokesSession() {
        UUID playerUuid = UUID.randomUUID();
        Player player = activePlayer(playerUuid, "UuidMismatchPlayer", "192.0.2.71");
        when(player.isOnlineMode()).thenReturn(false);
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.71")).thenReturn(true);
        when(authCache.hasActiveSession(playerUuid, "UuidMismatchPlayer", "192.0.2.71")).thenReturn(true);

        RegisteredPlayer stored = new RegisteredPlayer();
        stored.setNickname("UuidMismatchPlayer");
        stored.setUuid(UUID.randomUUID().toString());
        when(databaseManager.findPlayerByNickname("UuidMismatchPlayer"))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(stored)));

        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        activateConnection(player);

        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer, authServer);
        await(authListener.onServerPreConnect(event));

        assertFalse(event.getResult().isAllowed());
        verify(player).sendMessage(argThat((Component c) ->
                PLAIN_TEXT.serialize(c).contains(messages.get("connection.error.uuid_mismatch"))));
        verify(authCache, org.mockito.Mockito.atLeastOnce()).removeAuthorizedPlayer(playerUuid);
        verify(authCache, org.mockito.Mockito.atLeastOnce()).endSession(playerUuid);
    }

    @Test
    void onServerPreConnect_authenticatedOfflineDatabaseError_sendsDatabaseErrorAndRevokesSession() {
        UUID playerUuid = UUID.randomUUID();
        Player player = activePlayer(playerUuid, "DbErrorPlayer", "192.0.2.72");
        when(player.isOnlineMode()).thenReturn(false);
        when(authCache.isPlayerAuthorized(playerUuid, "192.0.2.72")).thenReturn(true);
        when(authCache.hasActiveSession(playerUuid, "DbErrorPlayer", "192.0.2.72")).thenReturn(true);
        when(databaseManager.findPlayerByNickname("DbErrorPlayer"))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.databaseError("timeout")));

        RegisteredServer backendServer = server("backend", 25566);
        RegisteredServer authServer = server("auth", 25565);
        activateConnection(player);

        ServerPreConnectEvent event = new ServerPreConnectEvent(player, backendServer, authServer);
        await(authListener.onServerPreConnect(event));

        assertFalse(event.getResult().isAllowed());
        verify(player).sendMessage(argThat((Component c) ->
                PLAIN_TEXT.serialize(c).contains(messages.get("connection.error.database"))));
        verify(authCache, org.mockito.Mockito.atLeastOnce()).removeAuthorizedPlayer(playerUuid);
        verify(authCache, org.mockito.Mockito.atLeastOnce()).endSession(playerUuid);
    }

    @Test
    void onPlayerChat_UnauthenticatedDenied_AuthenticatedAndOnlineModeAllowed() {
        Player unauth = createTestPlayer("UnauthChatter", false, "127.0.0.1");
        activateConnection(unauth);
        PlayerChatEvent unauthEvent = new PlayerChatEvent(unauth, "secretPasswordWithoutSlash");
        authListener.onPlayerChat(unauthEvent);
        assertFalse(unauthEvent.getResult().isAllowed());
        verify(unauth).sendMessage(argThat((Component c) ->
                PLAIN_TEXT.serialize(c).contains(messages.get("auth.must_login"))));

        Player auth = createTestPlayer("AuthChatter", false, "127.0.0.2");
        activateConnection(auth);
        when(authCache.isPlayerAuthorized(auth.getUniqueId(), "127.0.0.2")).thenReturn(true);
        when(authCache.hasActiveSession(auth.getUniqueId(), "AuthChatter", "127.0.0.2")).thenReturn(true);
        PlayerChatEvent authEvent = new PlayerChatEvent(auth, "hello world");
        authListener.onPlayerChat(authEvent);
        assertTrue(authEvent.getResult().isAllowed());

        Player online = createTestPlayer("PremiumChatter", true, "127.0.0.3");
        activateConnection(online);
        PlayerChatEvent onlineEvent = new PlayerChatEvent(online, "hello premium");
        authListener.onPlayerChat(onlineEvent);
        assertTrue(onlineEvent.getResult().isAllowed());
    }

    @Test
    void onPlayerChat_signedLegacyClientIsDisconnectedWithLoginMessage() {
        Player player = createTestPlayer("SignedChatter", false, "127.0.0.4");
        activateConnection(player);
        IdentifiedKey key = mock(IdentifiedKey.class);
        when(key.getKeyRevision()).thenReturn(IdentifiedKey.Revision.LINKED_V2);
        when(player.getIdentifiedKey()).thenReturn(key);
        PlayerChatEvent event = new PlayerChatEvent(player, "secretPasswordWithoutSlash");

        authListener.onPlayerChat(event);

        assertFalse(event.getResult().isAllowed());
        verify(player).disconnect(argThat((Component c) ->
                PLAIN_TEXT.serialize(c).contains(messages.get("auth.must_login"))));
    }

    @Test
    void onGameProfileRequest_linkedFloodgateUsernameWithBypassDisabled_stillSkipsMojangBinding() {
        String username = "LinkedJava";
        UUID floodgateUuid = UUID.randomUUID();
        UUID originalProfileUuid = UUID.randomUUID();
        FloodgateApi.install(".", Set.of(floodgateUuid), List.of(
                new FloodgateApi.PlayerView(username, ".BedrockUser")));
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);
        when(settings.isFloodgateBypassAuthServerEnabled()).thenReturn(false);
        GameProfile originalProfile = new GameProfile(originalProfileUuid, username, List.of());
        GameProfileRequestEvent event = new GameProfileRequestEvent(
                createConnection("192.0.2.43"), originalProfile, true);

        Thread callingThread = Thread.currentThread();
        EventTask task = authListener.onGameProfileRequest(event);

        assertNotNull(task, "Live Floodgate username lookup must suspend the event asynchronously");
        await(task);
        assertNotSame(callingThread, FloodgateApi.getLastGetPlayersThread(),
                "GameProfile fallback must not scan Floodgate players on the event thread");
        verify(databaseManager, never()).reconcileVerifiedPremiumProfile(anyString(), any(UUID.class));
    }

    private static Player player(UUID uuid) {
        Player player = mock(Player.class);
        when(player.getUniqueId()).thenReturn(uuid);
        return player;
    }

    private static Player player(UUID uuid, String username) {
        Player player = player(uuid);
        when(player.getUsername()).thenReturn(username);
        return player;
    }

    private static Player player(UUID uuid, String username, String address) {
        Player player = player(uuid, username);
        when(player.getRemoteAddress()).thenReturn(new InetSocketAddress(address, 25565));
        return player;
    }

    private static Player activePlayer(UUID uuid, String username) {
        Player player = player(uuid, username);
        when(player.isActive()).thenReturn(true);
        return player;
    }

    private static Player activePlayer(UUID uuid, String username, String address) {
        Player player = activePlayer(uuid, username);
        when(player.getRemoteAddress()).thenReturn(new InetSocketAddress(address, 25565));
        return player;
    }

    private static void stubPlayerIdentity(Player player, UUID uuid, String username, String address) {
        when(player.getUniqueId()).thenReturn(uuid);
        when(player.getUsername()).thenReturn(username);
        when(player.getRemoteAddress()).thenReturn(new InetSocketAddress(address, 25565));
    }

    private static RegisteredServer server(String name, int port) {
        RegisteredServer server = mock(RegisteredServer.class);
        when(server.getServerInfo()).thenReturn(
                new ServerInfo(name, InetSocketAddress.createUnresolved("127.0.0.1", port)));
        return server;
    }

    private RegisteredServer namedAuthServer() {
        RegisteredServer authServer = mock(RegisteredServer.class);
        ServerInfo serverInfo = mock(ServerInfo.class);
        when(authServer.getServerInfo()).thenReturn(serverInfo);
        when(serverInfo.getName()).thenReturn("auth");
        return authServer;
    }

    private void injectAuthTimeoutScheduler() throws Exception {
        setPluginField("authTimeoutScheduler", mock(AuthTimeoutScheduler.class));
    }

    private void stubPremiumResolutionWithoutRecord(String username, UUID premiumUuid) {
        when(preLoginHandler.resolvePremiumStatusAsync(eq(username), any(InetAddress.class)))
                .thenReturn(CompletableFuture.completedFuture(
                        new PreLoginHandler.PremiumResolutionResult(true, premiumUuid)));
        when(databaseManager.findPlayerByNicknameOrPremiumUuidReadOnly(username, premiumUuid))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));
    }

    private UUID installFloodgateBypass() {
        UUID bedrockUuid = UUID.randomUUID();
        FloodgateApi.install(".", Set.of(bedrockUuid), List.of());
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);
        when(settings.isFloodgateBypassAuthServerEnabled()).thenReturn(true);
        return bedrockUuid;
    }

    private InboundConnection createConnection(String address) {
        InboundConnection connection = mock(InboundConnection.class);
        when(connection.getRemoteAddress()).thenReturn(
                new InetSocketAddress(address, 25565));
        when(connection.isActive()).thenReturn(true);
        return connection;
    }

    private void activateConnection(Player player) {
        assertNotNull(plugin.getConnectionLifecycleRegistry().activate(player,
                ignored -> connectionManager.beginTransferSession(player)));
    }

    private void assertDisconnectedWith(Player player, String expectedText) {
        verify(player).disconnect(argThat(component ->
                expectedText.equals(PLAIN_TEXT.serialize(component))));
    }

    private void setPluginInitialized(boolean value) throws Exception {
        PrivateMembers.write(VeloAuth.class, plugin, "initialized", value);
    }

    @Test
    void onCommandExecute_UnauthenticatedPlayer_DeniesProxyAndAdminCommands() throws Exception {
        Player player = createTestPlayer("Attacker", false, "127.0.0.1");
        activateConnection(player);

        List<String> blockedCommands = List.of(
                "unregister Admin",
                "vauth 2fa-remove Admin",
                "vauth reload",
                "lpv editor",
                "luckperms:lpv editor",
                "velocity plugins",
                "server lobby",
                "changepassword old new",
                "2fa",
                "2fa setup",
                "2fa disable 123456",
                "2fa status",
                "2fa verify 123456",
                "   /lpv editor"
        );

        for (String command : blockedCommands) {
            CommandExecuteEvent event = new CommandExecuteEvent(player, command);
            authListener.onCommandExecute(event);
            assertFalse(event.getResult().isAllowed(), "Expected denied for command: " + command);
        }
        verify(player, times(blockedCommands.size())).sendMessage(argThat((Component component) ->
                PLAIN_TEXT.serialize(component).contains(messages.get("auth.must_login"))));
    }

    @Test
    void onCommandExecute_UnauthenticatedPlayer_AllowsAuthCommands() throws Exception {
        Player player = createTestPlayer("Newbie", false, "127.0.0.1");
        activateConnection(player);

        for (String command : List.of(
                "login secret", "LOG secret", "l secret",
                "register secret secret", "reg secret secret", "logout",
                "   /login secret")) {
            CommandExecuteEvent event = new CommandExecuteEvent(player, command);
            authListener.onCommandExecute(event);
            assertTrue(event.getResult().isAllowed(), "Expected allowed for command: " + command);
        }
        verify(player, never()).sendMessage(any(Component.class));
    }

    @Test
    void onCommandExecute_PendingTotpLogin_AllowsOnlyVerifySubcommand() throws Exception {
        Player player = createTestPlayer("TwoFactorUser", false, "127.0.0.1");
        activateConnection(player);
        PendingTotpStore pendingStore = new PendingTotpStore(Duration.ofSeconds(60), null);
        setPluginField("pendingTotpStore", pendingStore);
        RegisteredPlayer row = new RegisteredPlayer();
        row.setNickname("TwoFactorUser");
        row.setUuid(player.getUniqueId().toString());
        pendingStore.put(PendingTotpState.forLogin(player.getUniqueId(), row, "127.0.0.1"));

        for (String allowed : List.of("2fa verify 123456", "totp VERIFY 123456", "twofa	verify 123456")) {
            CommandExecuteEvent event = new CommandExecuteEvent(player, allowed);
            authListener.onCommandExecute(event);
            assertTrue(event.getResult().isAllowed(), "Expected allowed for: " + allowed);
        }
        for (String denied : List.of("2fa", "2fa setup", "2fa disable 123456", "2fa status", "lpv editor")) {
            CommandExecuteEvent event = new CommandExecuteEvent(player, denied);
            authListener.onCommandExecute(event);
            assertFalse(event.getResult().isAllowed(), "Expected denied for: " + denied);
        }
    }

    @Test
    void onCommandExecute_PendingTotpSetupWithoutSession_DeniesVerify() throws Exception {
        Player player = createTestPlayer("SetupUser", false, "127.0.0.1");
        activateConnection(player);
        PendingTotpStore pendingStore = new PendingTotpStore(Duration.ofSeconds(60), null);
        setPluginField("pendingTotpStore", pendingStore);
        pendingStore.put(PendingTotpState.forSetup(player.getUniqueId(), "JBSWY3DPEHPK3PXP", "127.0.0.1"));

        CommandExecuteEvent event = new CommandExecuteEvent(player, "2fa verify 123456");
        authListener.onCommandExecute(event);
        assertFalse(event.getResult().isAllowed());
    }

    @Test
    void onCommandExecute_AuthorizedWithoutActiveSession_DeniesNonAuthCommands() throws Exception {
        Player player = createTestPlayer("ExpiredSession", false, "127.0.0.1");
        activateConnection(player);
        when(authCache.isPlayerAuthorized(player.getUniqueId(), "127.0.0.1")).thenReturn(true);
        when(authCache.hasActiveSession(player.getUniqueId(), "ExpiredSession", "127.0.0.1")).thenReturn(false);

        CommandExecuteEvent denied = new CommandExecuteEvent(player, "unregister Admin");
        authListener.onCommandExecute(denied);
        assertFalse(denied.getResult().isAllowed());

        CommandExecuteEvent loginAllowed = new CommandExecuteEvent(player, "login password");
        authListener.onCommandExecute(loginAllowed);
        assertTrue(loginAllowed.getResult().isAllowed());
    }

    @Test
    void onCommandExecute_FullyAuthorizedOrOnlineModeOrConsole_AllowsCommands() throws Exception {
        Player offlineAuth = createTestPlayer("LoggedIn", false, "127.0.0.1");
        activateConnection(offlineAuth);
        when(authCache.isPlayerAuthorized(offlineAuth.getUniqueId(), "127.0.0.1")).thenReturn(true);
        when(authCache.hasActiveSession(offlineAuth.getUniqueId(), "LoggedIn", "127.0.0.1")).thenReturn(true);
        CommandExecuteEvent offlineEvent = new CommandExecuteEvent(offlineAuth, "velocity plugins");
        authListener.onCommandExecute(offlineEvent);
        assertTrue(offlineEvent.getResult().isAllowed());

        Player onlinePlayer = createTestPlayer("PremiumUser", true, "127.0.0.2");
        activateConnection(onlinePlayer);
        CommandExecuteEvent onlineEvent = new CommandExecuteEvent(onlinePlayer, "velocity plugins");
        authListener.onCommandExecute(onlineEvent);
        assertTrue(onlineEvent.getResult().isAllowed());

        com.velocitypowered.api.command.CommandSource console =
                mock(com.velocitypowered.api.command.CommandSource.class);
        CommandExecuteEvent consoleEvent = new CommandExecuteEvent(console, "unregister Someone");
        authListener.onCommandExecute(consoleEvent);
        assertTrue(consoleEvent.getResult().isAllowed());
    }

    @Test
    void onCommandExecute_UninitializedOrRetiredConnection_DeniesEvenLogin() throws Exception {
        Player player = createTestPlayer("Retired", false, "127.0.0.1");
        CommandExecuteEvent retiredEvent = new CommandExecuteEvent(player, "login secret");
        authListener.onCommandExecute(retiredEvent);
        assertFalse(retiredEvent.getResult().isAllowed());

        activateConnection(player);
        setPluginInitialized(false);
        CommandExecuteEvent uninitEvent = new CommandExecuteEvent(player, "login secret");
        authListener.onCommandExecute(uninitEvent);
        assertFalse(uninitEvent.getResult().isAllowed());
    }

    @Test
    void onAvailableCommands_UnauthenticatedPlayer_PrunesNonAuthCommands() throws Exception {
        Player player = createTestPlayer("Attacker", false, "127.0.0.1");
        activateConnection(player);
        RootCommandNode<CommandSource> root = sampleCommandTree();

        authListener.onAvailableCommands(new PlayerAvailableCommandsEvent(player, root));

        List<String> visible = root.getChildren().stream().map(com.mojang.brigadier.tree.CommandNode::getName).toList();
        assertTrue(visible.containsAll(List.of("login", "log", "l", "register", "reg", "logout")));
        for (String hidden : List.of("lpv", "velocity", "server", "unregister", "vauth", "changepassword", "2fa")) {
            assertFalse(visible.contains(hidden), "Expected hidden command: " + hidden);
        }
    }

    @Test
    void onAvailableCommands_PendingTotpLogin_KeepsTwoFactorCommands() throws Exception {
        Player player = createTestPlayer("TwoFactorUser", false, "127.0.0.1");
        activateConnection(player);
        PendingTotpStore pendingStore = new PendingTotpStore(Duration.ofSeconds(60), null);
        setPluginField("pendingTotpStore", pendingStore);
        RegisteredPlayer row = new RegisteredPlayer();
        row.setNickname("TwoFactorUser");
        row.setUuid(player.getUniqueId().toString());
        pendingStore.put(PendingTotpState.forLogin(player.getUniqueId(), row, "127.0.0.1"));
        RootCommandNode<CommandSource> root = sampleCommandTree();

        authListener.onAvailableCommands(new PlayerAvailableCommandsEvent(player, root));

        List<String> visible = root.getChildren().stream().map(com.mojang.brigadier.tree.CommandNode::getName).toList();
        assertTrue(visible.containsAll(List.of("login", "register", "logout", "2fa", "totp", "twofa")));
        assertFalse(visible.contains("lpv"));
        assertFalse(visible.contains("unregister"));
    }

    @Test
    void onAvailableCommands_AuthorizedAndOnlineMode_KeepsAllCommands() throws Exception {
        Player offlineAuth = createTestPlayer("LoggedIn", false, "127.0.0.1");
        activateConnection(offlineAuth);
        when(authCache.isPlayerAuthorized(offlineAuth.getUniqueId(), "127.0.0.1")).thenReturn(true);
        when(authCache.hasActiveSession(offlineAuth.getUniqueId(), "LoggedIn", "127.0.0.1")).thenReturn(true);
        RootCommandNode<CommandSource> offlineRoot = sampleCommandTree();
        authListener.onAvailableCommands(new PlayerAvailableCommandsEvent(offlineAuth, offlineRoot));
        assertNotNull(offlineRoot.getChild("lpv"));
        assertNotNull(offlineRoot.getChild("unregister"));

        Player onlinePlayer = createTestPlayer("PremiumAdmin", true, "127.0.0.2");
        activateConnection(onlinePlayer);
        RootCommandNode<CommandSource> onlineRoot = sampleCommandTree();
        authListener.onAvailableCommands(new PlayerAvailableCommandsEvent(onlinePlayer, onlineRoot));
        assertNotNull(onlineRoot.getChild("velocity"));
        assertNotNull(onlineRoot.getChild("vauth"));
    }

    private static RootCommandNode<CommandSource> sampleCommandTree() {
        RootCommandNode<CommandSource> root = new RootCommandNode<>();
        for (String name : List.of(
                "login", "log", "l", "register", "reg", "logout",
                "2fa", "totp", "twofa",
                "lpv", "velocity", "server", "unregister", "vauth", "changepassword")) {
            root.addChild(LiteralArgumentBuilder.<CommandSource>literal(name).build());
        }
        return root;
    }

    private static Player createTestPlayer(String username, boolean onlineMode, String address) {
        Player player = activePlayer(UUID.randomUUID(), username, address);
        when(player.isOnlineMode()).thenReturn(onlineMode);
        return player;
    }

    private void setPluginField(String fieldName, Object value) throws Exception {
        PrivateMembers.write(VeloAuth.class, plugin, fieldName, value);
    }

}
