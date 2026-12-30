package net.rafalohaki.veloauth.command;

import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.rafalohaki.veloauth.auth.totp.PendingTotpState;
import net.rafalohaki.veloauth.auth.totp.PendingTotpStore;
import net.rafalohaki.veloauth.auth.totp.TotpService;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.Logger;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TwoFactorCommandSecurityTest {

    private static final PlainTextComponentSerializer PLAIN_TEXT =
            PlainTextComponentSerializer.plainText();

    @Test
    void qr_existingEnrollment_neverRedisplaysStoredSecret() {
        String storedSecret = "JBSWY3DPEHPK3PXP";
        UUID uuid = UUID.randomUUID();
        Player player = player(uuid, "ProtectedPlayer", "192.0.2.60");

        RegisteredPlayer registeredPlayer = totpRow("ProtectedPlayer", uuid, storedSecret);

        Messages messages = englishMessages();
        Settings settings = twoFactorSettings();
        AuthCache authCache = authorizedCache(uuid, "192.0.2.60");
        CommandContext context = baseContext(messages, settings, authCache);
        when(context.playerComponent(
                any(Player.class), anyString(), any(NamedTextColor.class)))
                .thenAnswer(invocation -> messages.component(
                        invocation.getArgument(1, String.class),
                        invocation.getArgument(2, NamedTextColor.class)));
        ConnectionLifecycleRegistry.Operation operation = allowConnection(context, player);
        runAsyncInline(context);
        java.net.InetAddress playerAddress = player.getRemoteAddress().getAddress();
        when(context.validateAndAuthenticatePlayer(player, "2fa qr", operation))
                .thenReturn(new AuthenticationContext(
                        player, "ProtectedPlayer", playerAddress, registeredPlayer, operation));

        SimpleCommand.Invocation invocation = mock(SimpleCommand.Invocation.class);
        when(invocation.source()).thenReturn(player);
        when(invocation.arguments()).thenReturn(new String[]{"qr"});

        new TwoFactorCommand(context).execute(invocation);

        ArgumentCaptor<Component> captor = ArgumentCaptor.forClass(Component.class);
        verify(player, atLeastOnce()).sendMessage(captor.capture());
        List<String> output = captor.getAllValues().stream().map(PLAIN_TEXT::serialize).toList();
        assertFalse(output.stream().anyMatch(line -> line.contains(storedSecret)),
                "An enrolled TOTP secret must never be recoverable through chat");
        assertFalse(output.stream().anyMatch(line -> line.contains("otpauth://")));
        assertTrue(output.stream().anyMatch(line -> line.contains("cannot be shown again")));
    }

    @Test
    void disable_wrongCode_countsAgainstSharedBruteForceBudget() {
        String nickname = "ProtectedPlayer";
        String storedSecret = "JBSWY3DPEHPK3PXP";
        UUID uuid = UUID.randomUUID();
        Player player = player(uuid, nickname, "192.0.2.61");

        RegisteredPlayer registeredPlayer = totpRow(nickname, uuid, storedSecret);
        Messages messages = englishMessages();
        Settings settings = twoFactorSettings();
        AuthCache authCache = authorizedCache(uuid, "192.0.2.61");
        TotpService totpService = mock(TotpService.class);
        when(totpService.matchedWindow(storedSecret, "000000"))
                .thenReturn(TotpService.NO_WINDOW_MATCH);

        CommandContext context = baseContext(messages, settings, authCache);
        when(context.totpService()).thenReturn(totpService);
        ConnectionLifecycleRegistry.Operation operation = allowConnection(context, player);
        runAsyncInline(context);
        InetAddress playerAddress = player.getRemoteAddress().getAddress();
        when(context.validateAndAuthenticatePlayer(player, "2fa disable", operation))
                .thenReturn(new AuthenticationContext(
                        player, nickname, playerAddress, registeredPlayer, operation));
        SimpleCommand.Invocation invocation = mock(SimpleCommand.Invocation.class);
        when(invocation.source()).thenReturn(player);
        when(invocation.arguments()).thenReturn(new String[]{"disable", "000000"});

        new TwoFactorCommand(context).execute(invocation);

        verify(authCache).registerFailedLogin(player.getRemoteAddress().getAddress(), nickname);
    }

    @Test
    void verify_ipMismatch_invalidatesPendingAndDenies() {
        String nickname = "TotpPlayer";
        UUID uuid = UUID.randomUUID();
        Player player = player(uuid, nickname, "198.51.100.20");
        RegisteredPlayer row = totpRow(nickname, uuid, "JBSWY3DPEHPK3PXP");

        Messages messages = englishMessages();
        Settings settings = twoFactorSettings();
        AuthCache authCache = mock(AuthCache.class);
        PendingTotpStore pendingTotpStore = mock(PendingTotpStore.class);
        when(pendingTotpStore.get(uuid)).thenReturn(java.util.Optional.of(
                PendingTotpState.forLogin(uuid, row, "192.0.2.10")));
        TotpService totpService = mock(TotpService.class);

        CommandContext context = baseContext(messages, settings, authCache);
        when(context.pendingTotpStore()).thenReturn(pendingTotpStore);
        when(context.totpService()).thenReturn(totpService);
        when(context.playerComponent(any(Player.class), anyString(), any(NamedTextColor.class)))
                .thenAnswer(inv -> messages.component(inv.getArgument(1, String.class), inv.getArgument(2, NamedTextColor.class)));
        allowConnection(context, player);
        runAsyncInline(context);

        new TwoFactorCommand(context).execute(invocation(player, "verify", "123456"));

        verify(pendingTotpStore).invalidate(uuid);
        verify(totpService, never()).matchedWindow(anyString(), anyString());
    }

    @Test
    void disable_wrongCodeAfterDisconnect_stillCountsAgainstBruteForceAndIpRateLimit() {
        String nickname = "ProtectedPlayer";
        String storedSecret = "JBSWY3DPEHPK3PXP";
        UUID uuid = UUID.randomUUID();
        Player player = player(uuid, nickname, "192.0.2.62");
        RegisteredPlayer registeredPlayer = totpRow(nickname, uuid, storedSecret);

        Messages messages = englishMessages();
        Settings settings = twoFactorSettings();
        AuthCache authCache = authorizedCache(uuid, "192.0.2.62");
        IPRateLimiter ipRateLimiter = mock(IPRateLimiter.class);
        TotpService totpService = mock(TotpService.class);
        when(totpService.matchedWindow(storedSecret, "000000"))
                .thenReturn(TotpService.NO_WINDOW_MATCH);

        CommandContext context = baseContext(messages, settings, authCache);
        when(context.ipRateLimiter()).thenReturn(ipRateLimiter);
        when(context.totpService()).thenReturn(totpService);
        ConnectionLifecycleRegistry.Operation operation = mock(ConnectionLifecycleRegistry.Operation.class);
        when(context.captureConnectionOperation(player)).thenReturn(operation);
        when(context.beginConnectionCommand(player, operation)).thenReturn(true);
        when(context.runIfConnectionCurrent(eq(operation), any(Runnable.class))).thenReturn(false);
        runAsyncInline(context);
        InetAddress playerAddress = player.getRemoteAddress().getAddress();
        when(context.validateAndAuthenticatePlayer(player, "2fa disable", operation))
                .thenReturn(new AuthenticationContext(
                        player, nickname, playerAddress, registeredPlayer, operation));

        new TwoFactorCommand(context).execute(invocation(player, "disable", "000000"));

        verify(authCache).registerFailedLogin(player.getRemoteAddress().getAddress(), nickname);
        verify(ipRateLimiter).incrementAttempts(player.getRemoteAddress().getAddress());
        verify(player, never()).sendMessage(any(Component.class));
    }

    @Test
    void passwordOwnerWithMatchingRowUuid_canStartSetup() {
        String nickname = "OwnedName";
        UUID connectionUuid = UUID.randomUUID();
        Player player = player(connectionUuid, nickname, "192.0.2.71");
        RegisteredPlayer ownerRow = passwordRow(nickname, connectionUuid);
        assertTrue(DatabaseManager.isPasswordAccountWithoutPremiumIdentity(ownerRow));

        AuthCache authCache = mock(AuthCache.class);
        when(authCache.isPlayerAuthorized(connectionUuid, "192.0.2.71")).thenReturn(true);
        when(authCache.hasActiveSession(connectionUuid, nickname, "192.0.2.71")).thenReturn(true);
        Settings settings = mock(Settings.class);
        when(settings.getTwoFactorSettings()).thenReturn(new Settings.TwoFactorSettings());
        TotpService totpService = mock(TotpService.class);
        when(totpService.generateSecret()).thenReturn("JBSWY3DPEHPK3PXP");
        when(totpService.otpAuthUri(anyString(), anyString(), anyString()))
                .thenReturn("otpauth://totp/test");
        PendingTotpStore pendingTotpStore = mock(PendingTotpStore.class);
        DatabaseManager databaseManager = mock(DatabaseManager.class);
        CommandContext context = twoFactorContext(
                player, ownerRow, authCache, settings, totpService, pendingTotpStore, databaseManager);

        new TwoFactorCommand(context).execute(invocation(player, "setup"));

        ArgumentCaptor<PendingTotpState> pending = ArgumentCaptor.forClass(PendingTotpState.class);
        verify(pendingTotpStore).put(pending.capture());
        assertEquals("JBSWY3DPEHPK3PXP", pending.getValue().newSecret());
        assertTrue(sentText(player).stream().anyMatch(line -> line.contains("2FA Setup")));
        verify(databaseManager, never()).savePlayerKeepingSession(any());
    }

    @Test
    void premiumOwnerWithMatchingRowPremiumUuid_canStartSetup() {
        String nickname = "PremiumName";
        UUID connectionUuid = UUID.randomUUID();
        Player player = player(connectionUuid, nickname, "192.0.2.72");
        RegisteredPlayer premiumRow = passwordRow(nickname, UUID.randomUUID());
        premiumRow.setPremiumUuid(connectionUuid.toString());
        assertFalse(DatabaseManager.isPasswordAccountWithoutPremiumIdentity(premiumRow),
                "A stored premium UUID makes the row a premium account");

        AuthCache authCache = mock(AuthCache.class);
        when(authCache.isPlayerAuthorized(connectionUuid, "192.0.2.72")).thenReturn(true);
        when(authCache.hasActiveSession(connectionUuid, nickname, "192.0.2.72")).thenReturn(true);
        Settings settings = mock(Settings.class);
        when(settings.getTwoFactorSettings()).thenReturn(new Settings.TwoFactorSettings());
        TotpService totpService = mock(TotpService.class);
        when(totpService.generateSecret()).thenReturn("KRSXG5CTMVRXEZLU");
        when(totpService.otpAuthUri(anyString(), anyString(), anyString()))
                .thenReturn("otpauth://totp/test");
        PendingTotpStore pendingTotpStore = mock(PendingTotpStore.class);
        DatabaseManager databaseManager = mock(DatabaseManager.class);
        CommandContext context = twoFactorContext(
                player, premiumRow, authCache, settings, totpService, pendingTotpStore, databaseManager);

        new TwoFactorCommand(context).execute(invocation(player, "setup"));

        ArgumentCaptor<PendingTotpState> pending = ArgumentCaptor.forClass(PendingTotpState.class);
        verify(pendingTotpStore).put(pending.capture());
        assertEquals("KRSXG5CTMVRXEZLU", pending.getValue().newSecret());
        assertTrue(sentText(player).stream().anyMatch(line -> line.contains("2FA Setup")));
        verify(databaseManager, never()).savePlayerKeepingSession(any());
    }

    @Test
    void verify_unicodeDigits_rejectedBeforeTotpVerification() {
        UUID uuid = UUID.randomUUID();
        Player player = player(uuid, "UnicodeTotp", "192.0.2.65");
        Messages messages = englishMessages();
        Settings settings = twoFactorSettings();
        AuthCache authCache = authorizedCache(uuid, "192.0.2.65");
        TotpService totpService = mock(TotpService.class);
        PendingTotpStore pendingTotpStore = mock(PendingTotpStore.class);
        CommandContext context = baseContext(messages, settings, authCache);
        when(context.totpService()).thenReturn(totpService);
        when(context.pendingTotpStore()).thenReturn(pendingTotpStore);
        stubPlayerComponents(context, messages);
        allowConnection(context, player);
        runAsyncInline(context);

        new TwoFactorCommand(context).execute(
                invocation(player, "verify", "\u0661\u0662\u0663\u0664\u0665\u0666"));

        verify(totpService, never()).matchedWindow(anyString(), anyString());
        verify(pendingTotpStore, never()).get(any());
    }

    @Test
    void verify_whenPerPlayerCommandLockBusy_doesNotRunVerification() {
        UUID uuid = UUID.randomUUID();
        Player player = player(uuid, "LockedTotp", "192.0.2.66");
        Messages messages = englishMessages();
        Settings settings = twoFactorSettings();
        AuthCache authCache = authorizedCache(uuid, "192.0.2.66");
        TotpService totpService = mock(TotpService.class);
        PendingTotpStore pendingTotpStore = mock(PendingTotpStore.class);
        CommandContext context = baseContext(messages, settings, authCache);
        when(context.totpService()).thenReturn(totpService);
        when(context.pendingTotpStore()).thenReturn(pendingTotpStore);
        ConnectionLifecycleRegistry.Operation operation = allowConnection(context, player);
        when(context.beginConnectionCommand(player, operation)).thenReturn(false);
        runAsyncInline(context);

        new TwoFactorCommand(context).execute(invocation(player, "verify", "123456"));

        verify(pendingTotpStore, never()).get(any());
        verify(totpService, never()).matchedWindow(anyString(), anyString());
    }

    private static Messages englishMessages() {
        Messages messages = new Messages();
        messages.setLanguage("en");
        return messages;
    }

    private static Settings twoFactorSettings() {
        Settings settings = mock(Settings.class);
        when(settings.getTwoFactorSettings()).thenReturn(new Settings.TwoFactorSettings());
        return settings;
    }

    private static AuthCache authorizedCache(UUID uuid, String ip) {
        AuthCache authCache = mock(AuthCache.class);
        when(authCache.isPlayerAuthorized(uuid, ip)).thenReturn(true);
        when(authCache.hasActiveSession(any(UUID.class), anyString(), eq(ip))).thenReturn(true);
        return authCache;
    }

    private static CommandContext baseContext(Messages messages, Settings settings, AuthCache authCache) {
        CommandContext context = mock(CommandContext.class);
        when(context.messages()).thenReturn(messages);
        when(context.settings()).thenReturn(settings);
        when(context.authCache()).thenReturn(authCache);
        return context;
    }

    private static RegisteredPlayer totpRow(String nickname, UUID uuid, String secret) {
        RegisteredPlayer row = new RegisteredPlayer();
        row.setNickname(nickname);
        row.setUuid(uuid.toString());
        row.setTotpToken(secret);
        return row;
    }

    private static void runAsyncInline(CommandContext context) {
        org.mockito.Mockito.doAnswer(invocation -> {
            invocation.getArgument(2, Runnable.class).run();
            return null;
        }).when(context).runAsyncCommand(
                any(Player.class),
                any(ConnectionLifecycleRegistry.Operation.class),
                any(Runnable.class),
                anyString());
    }

    private ConnectionLifecycleRegistry.Operation allowConnection(
            CommandContext context, Player player) {
        ConnectionLifecycleRegistry.Operation operation = mock(ConnectionLifecycleRegistry.Operation.class);
        when(context.captureConnectionOperation(player)).thenReturn(operation);
        when(context.beginConnectionCommand(player, operation)).thenReturn(true);
        when(context.isConnectionCurrent(operation)).thenReturn(true);
        when(context.runIfConnectionCurrent(
                org.mockito.ArgumentMatchers.eq(operation),
                org.mockito.ArgumentMatchers.any(Runnable.class)))
                .thenAnswer(invocation -> {
                    invocation.<Runnable>getArgument(1).run();
                    return true;
                });
        return operation;
    }

    private CommandContext twoFactorContext(
            Player player, RegisteredPlayer row, AuthCache authCache, Settings settings,
            TotpService totpService, PendingTotpStore pendingTotpStore,
            DatabaseManager databaseManager) {
        Messages messages = new Messages();
        messages.setLanguage("en");
        ConnectionLifecycleRegistry.Operation operation =
                mock(ConnectionLifecycleRegistry.Operation.class);
        InetAddress playerAddress = player.getRemoteAddress().getAddress();
        CommandContext context = mock(CommandContext.class);
        when(context.messages()).thenReturn(messages);
        when(context.settings()).thenReturn(settings);
        when(context.authCache()).thenReturn(authCache);
        when(context.totpService()).thenReturn(totpService);
        when(context.pendingTotpStore()).thenReturn(pendingTotpStore);
        when(context.databaseManager()).thenReturn(databaseManager);
        Logger logger = mock(Logger.class);
        when(context.logger()).thenReturn(logger);
        when(context.captureConnectionOperation(player)).thenReturn(operation);
        when(context.beginConnectionCommand(player, operation)).thenReturn(true);
        when(context.isConnectionCurrent(operation)).thenReturn(true);
        when(context.runIfConnectionCurrent(eq(operation), any(Runnable.class)))
                .thenAnswer(invocation -> {
                    invocation.<Runnable>getArgument(1).run();
                    return true;
                });
        stubPlayerComponents(context, messages);
        AuthenticationContext authenticated = new AuthenticationContext(
                player, row.getNickname(), playerAddress, row, operation);
        when(context.validateAndAuthenticatePlayer(player, "2fa setup", operation))
                .thenReturn(authenticated);
        when(context.validateAndAuthenticatePlayer(player, "2fa verify (setup)", operation))
                .thenReturn(authenticated);
        org.mockito.Mockito.doAnswer(invocation -> {
            invocation.getArgument(2, Runnable.class).run();
            return null;
        }).when(context).runAsyncCommand(
                any(Player.class),
                any(ConnectionLifecycleRegistry.Operation.class),
                any(Runnable.class),
                anyString());
        return context;
    }

    private void stubPlayerComponents(CommandContext context, Messages messages) {
        when(context.playerComponent(any(Player.class), anyString(), any(NamedTextColor.class)))
                .thenAnswer(invocation -> messages.component(
                        invocation.getArgument(1, String.class),
                        invocation.getArgument(2, NamedTextColor.class)));
        when(context.playerComponent(
                any(Player.class), anyString(), any(NamedTextColor.class), any(Object[].class)))
                .thenAnswer(invocation -> {
                    Object[] callArguments = invocation.getArguments();
                    Object[] formatArguments = java.util.Arrays.copyOfRange(
                            callArguments, 3, callArguments.length);
                    return messages.component(
                            invocation.getArgument(1, String.class),
                            invocation.getArgument(2, NamedTextColor.class),
                            formatArguments);
                });
    }

    private Player player(UUID uuid, String username, String ip) {
        Player player = mock(Player.class);
        when(player.getUniqueId()).thenReturn(uuid);
        when(player.getUsername()).thenReturn(username);
        when(player.getRemoteAddress()).thenReturn(new InetSocketAddress(ip, 25565));
        return player;
    }

    private RegisteredPlayer passwordRow(String nickname, UUID uuid) {
        RegisteredPlayer row = new RegisteredPlayer();
        row.setNickname(nickname);
        row.setUuid(uuid.toString());
        row.setHash("$2a$10$offlinehashvalueofflinehashvalueofflinehashval");
        return row;
    }

    private SimpleCommand.Invocation invocation(Player player, String... args) {
        SimpleCommand.Invocation invocation = mock(SimpleCommand.Invocation.class);
        when(invocation.source()).thenReturn(player);
        when(invocation.arguments()).thenReturn(args);
        return invocation;
    }

    private List<String> sentText(Player player) {
        ArgumentCaptor<Component> captor = ArgumentCaptor.forClass(Component.class);
        verify(player, atLeastOnce()).sendMessage(captor.capture());
        return captor.getAllValues().stream().map(PLAIN_TEXT::serialize).toList();
    }
}
