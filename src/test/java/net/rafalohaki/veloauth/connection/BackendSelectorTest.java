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
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BackendSelectorTest {

    private static final String AUTH = "auth";
    private static final String FORCED_HOST = "forced.example.com";
    private static final String OTHER_HOST = "other.example.com";
    private static final String PLAYER_NAME = "ForcedHostPlayer";
    private static final String GLOBAL_FALLBACK_WARNING =
            "No reachable server from the Velocity try list; attempting fallback";

    private ProxyServer proxyServer;
    private ProxyConfig proxyConfig;
    private Settings settings;
    private Logger logger;
    private Player player;
    private PlayerTransferState state;
    private BackendSelector selector;
    private final List<RegisteredServer> allServers = new ArrayList<>();
    private final Map<String, List<String>> forcedHosts = new LinkedHashMap<>();

    /** Every VeloAuth entry point that picks a backend for an authenticated or bypassing player. */
    enum SelectionPath {
        /** {@code /login}, {@code /register} and auto-transfer: forced target, then try/fallback. */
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
        ConnectionManager lifecycle = mock(ConnectionManager.class);

        when(proxyServer.getConfiguration()).thenReturn(proxyConfig);
        when(proxyServer.getAllServers()).thenReturn(allServers);
        when(proxyConfig.getForcedHosts()).thenReturn(forcedHosts);
        when(proxyConfig.getAttemptConnectionOrder()).thenReturn(List.of());
        when(lifecycle.startPingIfAllowed(any(), any())).thenAnswer(invocation ->
                invocation.<RegisteredServer>getArgument(1).ping());
        when(player.getUsername()).thenReturn(PLAYER_NAME);
        joinThrough(FORCED_HOST);
        useDefaults();

        state = new PlayerTransferState(UUID.randomUUID(), player, 1L);
        selector = new BackendSelector(
                proxyServer, AuthServerProvider.forExternal(proxyServer, AUTH, logger),
                settings, logger, lifecycle);
    }

    @Test
    void defaults_ForcedHostOnline_UsesForcedHostTarget() {
        RegisteredServer forcedBackend = server("forced", true);
        RegisteredServer tryBackend = server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertSame(forcedBackend, select(SelectionPath.TRANSFER).orElseThrow());
        assertSame(forcedBackend, select(SelectionPath.RETRY).orElseThrow());
        verify(tryBackend, never()).ping();
    }

    @Test
    void defaults_ForcedHostOffline_FallsBackToTryList() {
        server("forced", false);
        RegisteredServer tryBackend = server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertSame(tryBackend, select(SelectionPath.TRANSFER).orElseThrow());
        assertSame(tryBackend, select(SelectionPath.RETRY).orElseThrow());
    }

    @Test
    void defaults_ForcedHostOfflineAndEmptyTryList_UsesGlobalFallback() {
        server(AUTH, true);
        RegisteredServer fallbackBackend = server("fallback", true);
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        state.forcedHostTarget().set("forced");

        assertSame(fallbackBackend, select(SelectionPath.TRANSFER).orElseThrow(),
                "Legacy default: an empty try list still reaches every other registered server");
        assertSame(fallbackBackend, select(SelectionPath.RETRY).orElseThrow());
        assertSame(fallbackBackend, select(SelectionPath.INITIAL).orElseThrow(),
                "Legacy default: the bypass path ignores the forced host");
        verify(logger).warn(GLOBAL_FALLBACK_WARNING);
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void globalFallbackDisabled_EmptyTryList_SelectsNothing(SelectionPath path) {
        when(settings.isGlobalFallbackEnabled()).thenReturn(false);
        server(AUTH, true);
        RegisteredServer fallbackBackend = server("fallback", true);
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        state.forcedHostTarget().set("forced");

        assertTrue(select(path).isEmpty());
        verify(fallbackBackend, never()).ping();
        verify(logger, never()).warn(GLOBAL_FALLBACK_WARNING);
        verify(logger).warn(startsWith("No reachable server from the Velocity try list {}"),
                logArguments(List.of()));
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void globalFallbackDisabled_TryListWithServers_OnlySelectsTryServers(SelectionPath path) {
        when(settings.isGlobalFallbackEnabled()).thenReturn(false);
        RegisteredServer fallbackBackend = server("fallback", true);
        server("offline", false);
        RegisteredServer tryBackend = server("backend", true);
        joinThrough(OTHER_HOST);
        tryList("offline", "backend");

        assertSame(tryBackend, select(path).orElseThrow());
        verify(fallbackBackend, never()).ping();
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void globalFallbackDisabled_TryListOffline_SelectsNothing(SelectionPath path) {
        when(settings.isGlobalFallbackEnabled()).thenReturn(false);
        RegisteredServer fallbackBackend = server("fallback", true);
        server("offline", false);
        joinThrough(OTHER_HOST);
        tryList("offline");

        assertTrue(select(path).isEmpty());
        verify(fallbackBackend, never()).ping();
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void strictForcedHosts_ForcedHostOffline_SelectsNothingEvenWithOtherServersOnline(
            SelectionPath path) {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
        server("forced", false);
        RegisteredServer tryBackend = server("backend", true);
        RegisteredServer fallbackBackend = server("fallback", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertTrue(select(path).isEmpty());
        verify(tryBackend, never()).ping();
        verify(fallbackBackend, never()).ping();
        verify(logger).warn(startsWith("No reachable server in forced host"),
                logArguments(FORCED_HOST, List.of("forced"), PLAYER_NAME));
        verify(logger, never()).warn(GLOBAL_FALLBACK_WARNING);
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void strictForcedHosts_MultipleServers_SelectsFirstAvailableInConfiguredOrder(
            SelectionPath path) {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
        RegisteredServer tryBackend = server("backend", true);
        server("forced", false);
        RegisteredServer secondForced = server("forced-second", true);
        server("forced-third", true);
        forcedHosts.put(FORCED_HOST, List.of("forced", "forced-second", "forced-third"));
        tryList("backend");
        state.forcedHostTarget().set("forced");

        assertSame(secondForced, select(path).orElseThrow());
        verify(tryBackend, never()).ping();
    }

    @Test
    void strictForcedHosts_VirtualHostMatchIgnoresCase() {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
        server("forced", false);
        server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        tryList("backend");
        joinThrough("Forced.Example.COM");

        assertTrue(select(SelectionPath.RETRY).isEmpty());
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void strictForcedHosts_PlayerWithoutForcedHost_FollowsNormalFlow(SelectionPath path) {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
        RegisteredServer fallbackBackend = server("fallback", true);
        server("forced", true);
        server("offline", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        joinThrough(OTHER_HOST);
        tryList("offline");
        state.forcedHostTarget().set("offline");

        assertSame(fallbackBackend, select(path).orElseThrow(),
                "Unmatched hosts keep the try list and the global fallback");
        verify(logger).warn(GLOBAL_FALLBACK_WARNING);
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void authServer_IsNeverSelected_FromTryListOrGlobalFallback(SelectionPath path) {
        RegisteredServer auth = server(AUTH, true);
        RegisteredServer fallbackBackend = server("fallback", true);
        joinThrough(OTHER_HOST);
        tryList(AUTH);
        state.forcedHostTarget().set(AUTH);

        assertSame(fallbackBackend, select(path).orElseThrow());
        verify(auth, never()).ping();
    }

    @ParameterizedTest
    @EnumSource(SelectionPath.class)
    void authServer_IsNeverSelected_FromStrictForcedHost(SelectionPath path) {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
        RegisteredServer auth = server(AUTH, true);
        server("backend", true);
        forcedHosts.put(FORCED_HOST, List.of(AUTH));
        tryList("backend");
        state.forcedHostTarget().set(AUTH);

        assertTrue(select(path).isEmpty());
        verify(auth, never()).ping();
    }

    @Test
    void strictForcedHosts_RepeatedOutage_ThrottlesWarning() {
        when(settings.isStrictForcedHostsEnabled()).thenReturn(true);
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));

        select(SelectionPath.RETRY);
        select(SelectionPath.RETRY);

        verify(logger, times(1)).warn(startsWith("No reachable server in forced host"),
                logArguments(FORCED_HOST, List.of("forced"), PLAYER_NAME));
    }

    @Test
    void globalFallbackDisabled_RepeatedOutage_ThrottlesWarning() {
        when(settings.isGlobalFallbackEnabled()).thenReturn(false);
        server("offline", false);
        tryList("offline");

        select(SelectionPath.RETRY);
        select(SelectionPath.RETRY);

        verify(logger, times(1)).warn(startsWith("No reachable server from the Velocity try list {}"),
                logArguments(List.of("offline")));
    }

    @Test
    void forcedHostOfflineDuringBackendWait_ThrottlesWarning() {
        when(settings.isGlobalFallbackEnabled()).thenReturn(false);
        server("forced", false);
        forcedHosts.put(FORCED_HOST, List.of("forced"));
        state.forcedHostTarget().set("forced");

        select(SelectionPath.RETRY);
        select(SelectionPath.RETRY);

        verify(logger, times(1)).warn(startsWith("Forced host target '{}' for {} is offline"),
                logArguments("forced", PLAYER_NAME));
    }

    @Test
    void forcedHostOfflineOnTransfer_AlwaysWarns() {
        server("forced", false);
        server("backend", true);
        tryList("backend");
        state.forcedHostTarget().set("forced");

        select(SelectionPath.TRANSFER);
        select(SelectionPath.TRANSFER);

        verify(logger, times(2)).warn(startsWith("Forced host target '{}' for {} is offline"),
                eq("forced"), eq(PLAYER_NAME));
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

    private void useDefaults() {
        when(settings.isGlobalFallbackEnabled()).thenReturn(true);
        when(settings.isStrictForcedHostsEnabled()).thenReturn(false);
    }

    private void joinThrough(String host) {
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
