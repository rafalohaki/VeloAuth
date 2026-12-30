package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.scheduler.ScheduledTask;
import com.velocitypowered.api.scheduler.Scheduler;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.cache.AuthCache;
import org.bstats.velocity.Metrics;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class SessionKeepAliveTest {

    private static final String IP = "192.0.2.10";

    private final ProxyServer proxyServer = mock(ProxyServer.class);
    private final AuthCache authCache = mock(AuthCache.class);
    private final ConnectionManager connectionManager = mock(ConnectionManager.class);
    private final Scheduler scheduler = mock(Scheduler.class);
    private final Scheduler.TaskBuilder taskBuilder = mock(Scheduler.TaskBuilder.class);
    private final ScheduledTask task = mock(ScheduledTask.class);
    private SessionKeepAlive keepAlive;

    @BeforeEach
    void setUp() {
        VeloAuth plugin = new VeloAuth(
                proxyServer, mock(Logger.class), Path.of("."), mock(Metrics.Factory.class));
        keepAlive = new SessionKeepAlive(plugin, authCache, connectionManager);
        when(proxyServer.getScheduler()).thenReturn(scheduler);
        when(scheduler.buildTask(any(), any(Runnable.class))).thenReturn(taskBuilder);
        when(taskBuilder.delay(anyLong(), any())).thenReturn(taskBuilder);
        when(taskBuilder.repeat(anyLong(), any())).thenReturn(taskBuilder);
        when(taskBuilder.schedule()).thenReturn(task);
    }

    @ParameterizedTest
    @CsvSource({"60, 60, 300", "60, 5, 100", "3, 60, 60", "1, 1, 20", "0, 0, 20", "10, 0, 200"})
    void intervalSeconds_StaysBelowShortestTimeout(int ttl, int session, long expected) {
        assertEquals(expected, SessionKeepAlive.intervalSeconds(ttl, session));
    }

    @Test
    void refresh_IdlePlayerOnGameServer_ExtendsLogin() {
        Player idle = player("Idle", false);
        when(proxyServer.getAllPlayers()).thenReturn(List.of(idle));
        when(authCache.isPlayerAuthorized(idle.getUniqueId(), IP)).thenReturn(true);

        keepAlive.refreshConnectedPlayers();

        verify(authCache).hasActiveSession(idle.getUniqueId(), "Idle", IP);
    }

    @Test
    void refresh_RevokedPlayer_IsNotAuthorizedAgain() {
        Player revoked = player("Revoked", false);
        when(proxyServer.getAllPlayers()).thenReturn(List.of(revoked));

        keepAlive.refreshConnectedPlayers();

        verify(authCache, never()).hasActiveSession(any(), any(), any());
        verify(authCache, never()).authorize(any(), any(), any(), any());
        verify(authCache, never()).startSession(any(), any(), any());
    }

    @Test
    void refresh_PremiumAndAuthServerPlayers_AreSkipped() {
        Player premium = player("Premium", true);
        Player waiting = player("Waiting", false);
        when(connectionManager.isPlayerOnAuthServer(waiting)).thenReturn(true);
        when(proxyServer.getAllPlayers()).thenReturn(List.of(premium, waiting));

        keepAlive.refreshConnectedPlayers();

        verifyNoInteractions(authCache);
    }

    @Test
    void refresh_FailureForOnePlayer_DoesNotStopTheOthers() {
        Player broken = player("Broken", false);
        when(broken.getRemoteAddress()).thenThrow(new IllegalStateException("closing"));
        Player idle = player("Idle", false);
        when(proxyServer.getAllPlayers()).thenReturn(List.of(broken, idle));
        when(authCache.isPlayerAuthorized(idle.getUniqueId(), IP)).thenReturn(true);

        keepAlive.refreshConnectedPlayers();

        verify(authCache).hasActiveSession(idle.getUniqueId(), "Idle", IP);
    }

    @Test
    void startAndShutdown_ScheduleOnceAndNeverAfterClose() {
        keepAlive.start(60, 60);
        keepAlive.start(60, 60);
        verify(taskBuilder, times(1)).repeat(300, TimeUnit.SECONDS);

        keepAlive.shutdown();
        verify(task).cancel();

        keepAlive.start(60, 60);
        verify(taskBuilder, times(1)).schedule();
    }

    private static Player player(String name, boolean onlineMode) {
        Player player = mock(Player.class);
        when(player.getUniqueId()).thenReturn(UUID.randomUUID());
        when(player.getUsername()).thenReturn(name);
        when(player.isActive()).thenReturn(true);
        when(player.isOnlineMode()).thenReturn(onlineMode);
        when(player.getRemoteAddress()).thenReturn(new InetSocketAddress(IP, 25565));
        return player;
    }
}
