package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.config.ProxyConfig;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerInfo;
import com.velocitypowered.api.proxy.server.ServerPing;
import net.rafalohaki.veloauth.authserver.AuthServerProvider;
import net.rafalohaki.veloauth.config.Settings;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentMatcher;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BackendSelectorTest {

    private static final String AUTH = "auth";
    private static final String FORCED_HOST = "forced.localhost";
    private static final String OTHER_HOST = "other.localhost";
    private static final String PLAYER_NAME = "ForcedHostPlayer";
    private static final String TRY_LIST_FALLBACK_WARNING =
            "No reachable server from the Velocity try list; attempting fallback";
    private static final String FORCED_HOST_OFFLINE_WARNING =
            "Forced host target '{}' for {} is offline - falling back to try list"
                    + " (will retry forced host on next attempt)";

    private ProxyServer proxyServer;
    private ProxyConfig proxyConfig;
    private Settings settings;
    private Logger logger;
    private ConnectionManager lifecycle;
    private Player player;
    private PlayerTransferState state;
    private BackendSelector selector;
    private final List<RegisteredServer> allServers = new ArrayList<>();
    private final Map<String, List<String>> forcedHosts = new LinkedHashMap<>();

    /** Every place VeloAuth picks a backend for an authenticated or bypassing player. */
    enum SelectionPath {
        /** {@code /login}, {@code /register} and auto-transfer: stored target first, then the lists. */
        TRANSFER,
        /** Background backend-wait loop while the player stays on the auth server. */
        RETRY,
        /** Premium/Floodgate bypass when Velocity's initial target is the auth server. */
        INITIAL
    }

    @BeforeEach
    void setUp() {
        proxyServer = mock(ProxyServer.class);
        proxyConfig = mock(ProxyConfig.class);
        settings = mock(Settings.class);
        logger = mock(Logger.class);
        player = mock(Player.class);
        lifecycle = mock(ConnectionManager.class);

        when(proxyServer.getConfiguration()).thenReturn(proxyConfig);
        when(proxyServer.getAllServers()).thenReturn(allServers);
        when(proxyConfig.getForcedHosts()).thenReturn(forcedHosts);
        when(proxyConfig.getAttemptConnectionOrder()).thenReturn(List.of());
        when(lifecycle.startPingIfAllowed(any(), any())).thenAnswer(invocation ->
                invocation.<RegisteredServer>getArgument(1).ping());
        when(player.getUsername()).thenReturn(PLAYER_NAME);
        joinsThrough(FORCED_HOST);
        legacyRouting();

        state = new PlayerTransferState(UUID.randomUUID(), player, 1L);
        selector = newSelector();
    }

    @Test
    void legacy_StoredTargetOnline_UsesItWithoutPingingTryList() {
        RegisteredServer storedTarget = server("forced", true);
        RegisteredServer tryBackend = server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertSame(storedTarget, select(SelectionPath.TRANSFER).orElseThrow());
        assertSame(storedTarget, select(SelectionPath.RETRY).orElseThrow());
        verify(tryBackend, never()).ping();
    }

    @Test
    void legacy_StoredTargetOffline_FallsBackToTryList() {
        server("forced", false);
        RegisteredServer tryBackend = server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertSame(tryBackend, select(SelectionPath.TRANSFER).orElseThrow());
        assertSame(tryBackend, select(SelectionPath.RETRY).orElseThrow());
    }

    @Test
    void legacy_EmptyTryList_UsesAnyOtherRegisteredServer() {
        server(AUTH, true);
        RegisteredServer otherBackend = server("other", true);
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        state.forcedHostTarget().set("forced");

        assertSame(otherBackend, select(SelectionPath.TRANSFER).orElseThrow());
        assertSame(otherBackend, select(SelectionPath.RETRY).orElseThrow());
        assertSame(otherBackend, select(SelectionPath.INITIAL).orElseThrow(),
                "The bypass path never consults the stored target");
        verify(logger).warn(TRY_LIST_FALLBACK_WARNING);
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void globalFallbackDisabled_EmptyTryList_SelectsNothing(SelectionPath path) {
        disableGlobalFallback();
        server(AUTH, true);
        RegisteredServer otherBackend = server("other", true);
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        state.forcedHostTarget().set("forced");

        assertTrue(select(path).isEmpty());
        verify(otherBackend, never()).ping();
        verify(logger, never()).warn(TRY_LIST_FALLBACK_WARNING);
        verify(logger).warn(startsWith("No reachable server from the Velocity try list {}"),
                logArguments(List.of()));
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void globalFallbackDisabled_ReachableTryList_StaysInsideIt(SelectionPath path) {
        disableGlobalFallback();
        RegisteredServer otherBackend = server("other", true);
        server("offline", false);
        RegisteredServer tryBackend = server("backend", true);
        joinsThrough(OTHER_HOST);
        tryList("offline", "backend");

        assertSame(tryBackend, select(path).orElseThrow());
        verify(otherBackend, never()).ping();
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void globalFallbackDisabled_UnreachableTryList_SelectsNothing(SelectionPath path) {
        disableGlobalFallback();
        RegisteredServer otherBackend = server("other", true);
        joinsThrough(OTHER_HOST);
        tryList("offline");

        assertTrue(select(path).isEmpty());
        verify(otherBackend, never()).ping();
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void strictForcedHosts_OfflineHost_SelectsNothingWhileOthersAreOnline(SelectionPath path) {
        enableStrictForcedHosts();
        server("forced", false);
        RegisteredServer tryBackend = server("backend", true);
        RegisteredServer otherBackend = server("other", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertTrue(select(path).isEmpty());
        verify(tryBackend, never()).ping();
        verify(otherBackend, never()).ping();
        verify(logger).warn(startsWith("No reachable server in forced host"),
                logArguments(FORCED_HOST, List.of("forced"), PLAYER_NAME));
        verify(logger, never()).warn(TRY_LIST_FALLBACK_WARNING);
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void strictForcedHosts_SeveralServers_PicksTheFirstReachableInConfiguredOrder(SelectionPath path) {
        enableStrictForcedHosts();
        RegisteredServer tryBackend = server("backend", true);
        server("forced", false);
        RegisteredServer second = server("forced-second", true);
        server("forced-third", true);
        forcedHosts.put(FORCED_HOST, List.of("forced", "forced-second", "forced-third"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertSame(second, select(path).orElseThrow());
        verify(tryBackend, never()).ping();
    }

    @Test
    void strictForcedHosts_HostnameMatchIgnoresCase() {
        enableStrictForcedHosts();
        server("forced", false);
        server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        joinsThrough("Forced.LocalHOST");

        assertTrue(select(SelectionPath.RETRY).isEmpty());
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void strictForcedHosts_UnmatchedHostname_KeepsLegacyFlow(SelectionPath path) {
        enableStrictForcedHosts();
        RegisteredServer otherBackend = server("other", true);
        server("forced", true);
        server("offline", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        joinsThrough(OTHER_HOST);
        tryList("offline");
        state.forcedHostTarget().set("offline");

        assertSame(otherBackend, select(path).orElseThrow());
        verify(logger).warn(TRY_LIST_FALLBACK_WARNING);
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void authServer_IsNeverSelected_FromTryListOrGlobalFallback(SelectionPath path) {
        RegisteredServer auth = server(AUTH, true);
        RegisteredServer otherBackend = server("other", true);
        joinsThrough(OTHER_HOST);
        tryList(AUTH);
        state.forcedHostTarget().set(AUTH);

        assertSame(otherBackend, select(path).orElseThrow());
        verify(auth, never()).ping();
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void authServer_IsNeverSelected_FromStrictForcedHost(SelectionPath path) {
        enableStrictForcedHosts();
        RegisteredServer auth = server(AUTH, true);
        RegisteredServer tryBackend = server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of(AUTH));
        tryList("backend");

        assertTrue(select(path).isEmpty());
        verify(auth, never()).ping();
        verify(tryBackend, never()).ping();
        verify(logger).warn(startsWith("Forced host '{}' {} lists only the auth server"),
                logArguments(FORCED_HOST, List.of(AUTH), PLAYER_NAME));
    }

    @Test
    void strictForcedHosts_AuthAndGameServerInOneEntry_SkipsTheAuthServer() {
        enableStrictForcedHosts();
        RegisteredServer auth = server(AUTH, true);
        RegisteredServer game = server("forced", true);
        forcedHosts.put(FORCED_HOST, List.of(AUTH, "forced"));

        assertSame(game, select(SelectionPath.RETRY).orElseThrow());
        verify(auth, never()).ping();
    }

    @Test
    void strictForcedHosts_RepeatedOutage_WarnsOncePerInterval() {
        enableStrictForcedHosts();
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));

        select(SelectionPath.RETRY);
        select(SelectionPath.RETRY);

        verify(logger, times(1)).warn(startsWith("No reachable server in forced host"),
                logArguments(FORCED_HOST, List.of("forced"), PLAYER_NAME));
    }

    @Test
    void globalFallbackDisabled_RepeatedOutage_WarnsOncePerInterval() {
        disableGlobalFallback();
        server("offline", false);
        tryList("offline");

        select(SelectionPath.RETRY);
        select(SelectionPath.RETRY);

        verify(logger, times(1)).warn(startsWith("No reachable server from the Velocity try list {}"),
                logArguments(List.of("offline")));
    }

    @Test
    void legacy_StoredTargetOfflineInWaitLoop_WarnsOncePerInterval() {
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        state.forcedHostTarget().set("forced");

        select(SelectionPath.RETRY);
        select(SelectionPath.RETRY);

        verify(logger, times(1)).warn(startsWith("Forced host target '{}' for {} is offline"),
                logArguments("forced", PLAYER_NAME));
    }

    @Test
    void legacy_StoredTargetOfflineOnTransfer_WarnsEveryTime() {
        server("forced", false);
        server("backend", true);
        tryList("backend");
        state.forcedHostTarget().set("forced");

        select(SelectionPath.TRANSFER);
        select(SelectionPath.TRANSFER);

        verify(logger, times(2)).warn(FORCED_HOST_OFFLINE_WARNING, "forced", PLAYER_NAME);
    }

    @Test
    void strictForcedHosts_EntryWithoutGameBackend_IsReportedWhenRoutingStarts() {
        enableStrictForcedHosts();
        forcedHosts.put(FORCED_HOST, List.of(AUTH));
        forcedHosts.put(OTHER_HOST, List.of(AUTH, "backend"));

        newSelector();

        verify(logger).warn(startsWith("Velocity forced host '{}' lists only the auth server"),
                logArguments(FORCED_HOST, AUTH, FORCED_HOST));
        verify(logger, never()).warn(startsWith("Velocity forced host '{}' lists only the auth server"),
                logArguments(OTHER_HOST, AUTH, OTHER_HOST));
    }

    @Test
    void legacy_EntryWithoutGameBackend_IsNotReported() {
        forcedHosts.put(FORCED_HOST, List.of(AUTH));

        newSelector();

        verify(logger, never()).warn(startsWith("Velocity forced host"),
                logArguments(FORCED_HOST, AUTH, FORCED_HOST));
    }

    @Test
    void startup_LogsEffectiveRoutingIncludingDefaults() {
        verify(logger).info("Backend routing: strict forced hosts {}, global fallback {}", false, true);
    }

    @Test
    void strictForcedHosts_NoForcedHostsAtAll_IsReportedWhenRoutingStarts() {
        enableStrictForcedHosts();

        newSelector();

        verify(logger).warn(startsWith("connection.strict-forced-hosts is true but Velocity has no [forced-hosts]"));
    }

    @Test
    void legacy_NoForcedHostsAtAll_IsNotReported() {
        newSelector();

        verify(logger, never()).warn(startsWith("connection.strict-forced-hosts is true"));
    }

    @Test
    void strictForcedHosts_AuthOnlyEntry_IgnoresCaseOfAuthServerName() {
        enableStrictForcedHosts();
        RegisteredServer auth = server("AUTH", true);
        forcedHosts.put(FORCED_HOST, List.of("AUTH"));

        assertTrue(select(SelectionPath.RETRY).isEmpty());
        verify(auth, never()).ping();
        verify(logger).warn(startsWith("Forced host '{}' {} lists only the auth server"),
                logArguments(FORCED_HOST, List.of("AUTH"), PLAYER_NAME));
    }

    private void legacyRouting() {
        when(settings.isGlobalFallbackEnabled()).thenReturn(true);
        when(settings.isStrictForcedHostsEnabled()).thenReturn(false);
    }

    private void disableGlobalFallback() {
        when(settings.isGlobalFallbackEnabled()).thenReturn(false);
    }

    private void enableStrictForcedHosts() {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
    }

    private BackendSelector newSelector() {
        return new BackendSelector(
                proxyServer, AuthServerProvider.forExternal(proxyServer, AUTH, logger),
                settings, logger, lifecycle);
    }

    private Optional<RegisteredServer> select(SelectionPath path) {
        return switch (path) {
            case TRANSFER -> selector.resolveForcedHostTarget(player, state)
                    .or(() -> selector.findAvailableBackendServer(state));
            case RETRY -> selector.findAvailableBackendServerForRetryAsync(player, state).join();
            case INITIAL -> selector.findAvailableBackendServerForInitialConnectionAsync(player).join();
        };
    }

    /** Matches the complete SLF4J varargs array, whatever overload the arity would select. */
    private static Object[] logArguments(Object... expected) {
        return argThat(new ArgumentMatcher<Object[]>() {
            @Override
            public boolean matches(Object[] actual) {
                return Arrays.equals(expected, actual);
            }

            @Override
            public Class<?> type() {
                return Object[].class;
            }
        });
    }

    private void joinsThrough(String host) {
        when(player.getVirtualHost()).thenReturn(
                Optional.of(InetSocketAddress.createUnresolved(host, 25565)));
    }

    private void tryList(String... servers) {
        when(proxyConfig.getAttemptConnectionOrder()).thenReturn(List.of(servers));
    }

    private RegisteredServer server(String name, boolean online) {
        RegisteredServer server = mock(RegisteredServer.class);
        when(server.getServerInfo()).thenReturn(
                new ServerInfo(name, InetSocketAddress.createUnresolved("127.0.0.1", 25565)));
        when(server.ping()).thenReturn(online
                ? CompletableFuture.completedFuture(mock(ServerPing.class))
                : CompletableFuture.failedFuture(new IllegalStateException(name + " offline")));
        when(proxyServer.getServer(name)).thenReturn(Optional.of(server));
        allServers.add(server);
        return server;
    }
}
