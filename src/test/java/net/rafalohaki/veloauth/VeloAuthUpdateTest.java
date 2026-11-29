package net.rafalohaki.veloauth;

import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.update.ModrinthVersionClient;
import net.rafalohaki.veloauth.update.UpdateCheckService;
import org.bstats.velocity.Metrics;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;

import java.nio.file.Path;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The join notice is a read-only projection of an already-fetched release: no request, no
 * scheduling, no retained player, and only for active administrators.
 */
class VeloAuthUpdateTest {

    private static final String ADMIN_PERMISSION = "veloauth.admin";
    private static final String LATEST_VERSION = "9.9.9";

    private VeloAuth plugin;
    private Settings settings;
    private Messages messages;
    private Player player;

    @BeforeEach
    void setUp() {
        plugin = new VeloAuth(mock(ProxyServer.class), mock(Logger.class),
                Path.of("."), mock(Metrics.Factory.class));
        settings = mock(Settings.class);
        messages = mock(Messages.class);
        player = mock(Player.class);
        plugin.settings = settings;
        plugin.messages = messages;
        when(settings.isDetectClientLanguage()).thenReturn(false);
    }

    @Test
    void startUpdateCheckerIfEnabled_disabled_createsNoCheckerOrTraffic() {
        when(settings.getUpdateSettings())
                .thenReturn(new Settings.UpdateSettings(false, 24));

        plugin.startUpdateCheckerIfEnabled();

        assertNull(plugin.updateCheckService);
        assertTrue(plugin.getLatestPluginRelease().isEmpty());
    }

    @Test
    void startUpdateCheckerIfEnabled_enabled_publishesOwnedChecker() {
        when(settings.getUpdateSettings())
                .thenReturn(new Settings.UpdateSettings(true, 0));

        plugin.startUpdateCheckerIfEnabled();

        UpdateCheckService checker = plugin.updateCheckService;
        assertNotNull(checker);
        checker.shutdown();
        plugin.updateCheckService = null;
    }

    @Test
    void getLatestPluginRelease_tracksSuccessfulPublicationOnly() {
        assertTrue(plugin.getLatestPluginRelease().isEmpty());
        ModrinthVersionClient.Release release =
                new ModrinthVersionClient.Release(LATEST_VERSION, true);

        plugin.publishPluginRelease(release);

        assertEquals(Optional.of(release), plugin.getLatestPluginRelease());
    }

    @Test
    void onPostLogin_permittedActiveAdmin_receivesOneLocalizedNotice() {
        plugin.publishPluginRelease(new ModrinthVersionClient.Release(LATEST_VERSION, true));
        when(player.isActive()).thenReturn(true);
        when(player.hasPermission(ADMIN_PERMISSION)).thenReturn(true);
        Component notice = Component.text("VeloAuth " + LATEST_VERSION + " is available");
        when(messages.component("update.available", NamedTextColor.YELLOW,
                LATEST_VERSION, plugin.getVersion(), ModrinthVersionClient.PROJECT_URL))
                .thenReturn(notice);

        plugin.onPostLogin(new PostLoginEvent(player));

        verify(player).sendMessage(notice);
    }

    @Test
    void onPostLogin_withoutPermission_receivesNothing() {
        plugin.publishPluginRelease(new ModrinthVersionClient.Release(LATEST_VERSION, true));
        when(player.isActive()).thenReturn(true);
        when(player.hasPermission(ADMIN_PERMISSION)).thenReturn(false);

        plugin.onPostLogin(new PostLoginEvent(player));

        verify(player, never()).sendMessage(any(Component.class));
    }

    @Test
    void onPostLogin_inactivePlayer_receivesNothingEvenWithPermission() {
        plugin.publishPluginRelease(new ModrinthVersionClient.Release(LATEST_VERSION, true));
        when(player.isActive()).thenReturn(false);
        when(player.hasPermission(ADMIN_PERMISSION)).thenReturn(true);

        plugin.onPostLogin(new PostLoginEvent(player));

        verify(player, never()).sendMessage(any(Component.class));
    }

    @Test
    void onPostLogin_noNewerRelease_receivesNothing() {
        plugin.publishPluginRelease(new ModrinthVersionClient.Release(LATEST_VERSION, false));
        when(player.isActive()).thenReturn(true);
        when(player.hasPermission(ADMIN_PERMISSION)).thenReturn(true);

        plugin.onPostLogin(new PostLoginEvent(player));

        verify(player, never()).sendMessage(any(Component.class));
    }

    @Test
    void onPostLogin_noSuccessfulComparison_receivesNothing() {
        when(player.isActive()).thenReturn(true);
        when(player.hasPermission(ADMIN_PERMISSION)).thenReturn(true);

        plugin.onPostLogin(new PostLoginEvent(player));

        verify(player, never()).sendMessage(any(Component.class));
    }

    @Test
    void shutdownFence_rejectsLateReleasePublication() {
        assertTrue(plugin.beginShutdown());

        plugin.publishPluginRelease(new ModrinthVersionClient.Release(LATEST_VERSION, true));

        assertTrue(plugin.getLatestPluginRelease().isEmpty());
    }
}
