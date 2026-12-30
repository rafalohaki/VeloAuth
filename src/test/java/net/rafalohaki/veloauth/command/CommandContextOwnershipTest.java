package net.rafalohaki.veloauth.command;

import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.audit.AuditLogService;
import net.rafalohaki.veloauth.auth.totp.PendingTotpStore;
import net.rafalohaki.veloauth.auth.totp.TotpService;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.bstats.velocity.Metrics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.slf4j.Logger;

import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@SuppressWarnings({"java:S100", "java:S2068", "java:S1192"})
class CommandContextOwnershipTest {

    private static final String TEST_IP = "127.0.0.1";
    private static final PlainTextComponentSerializer PLAIN_TEXT = PlainTextComponentSerializer.plainText();

    @Mock
    private ProxyServer proxyServer;
    @Mock
    private Player player;
    @Mock
    private Logger logger;

    private VeloAuth plugin;
    private Messages messages;
    private AuthCache authCache;
    private DatabaseManager databaseManager;
    private PendingTotpStore pendingTotpStore;
    private CommandContext context;

    @BeforeEach
    void setUp() {
        when(logger.isDebugEnabled()).thenReturn(false);
        when(logger.isInfoEnabled()).thenReturn(false);
        when(logger.isWarnEnabled()).thenReturn(true);
        when(logger.isErrorEnabled()).thenReturn(false);

        Path dataDirectory = Path.of("target", "command-context-ownership");
        plugin = new VeloAuth(proxyServer, logger, dataDirectory, mock(Metrics.Factory.class));
        messages = new Messages();
        messages.setLanguage("en");
        TestValidationSettings settings = new TestValidationSettings(dataDirectory, 6, 32);
        authCache = mock(AuthCache.class);
        databaseManager = mock(DatabaseManager.class);
        when(databaseManager.findPlayerForAuthentication(anyString()))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));
        pendingTotpStore = new PendingTotpStore(
                Duration.ofSeconds(300), mock(AuditLogService.class));
        setPluginField("totpService", new TotpService());
        setPluginField("pendingTotpStore", pendingTotpStore);
        context = new InlineCommandContext(
                plugin, databaseManager, authCache, settings, messages);
    }

    @AfterEach
    void tearDown() {
        context.shutdown();
        plugin.getConnectionLifecycleRegistry().close();
    }

    @Test
    void onlineModeNamesake_isRefusedForTwoFactorSetup() throws Exception {
        UUID connectionUuid = UUID.randomUUID();
        activate(connectionUuid, "SharedName", true);
        RegisteredPlayer ownerRow = passwordRow("SharedName", offlineUuid("SharedName"));
        when(databaseManager.findPlayerForAuthentication("SharedName")).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(ownerRow)));
        when(authCache.isPlayerAuthorized(connectionUuid, TEST_IP)).thenReturn(true);
        when(authCache.hasActiveSession(connectionUuid, "SharedName", TEST_IP)).thenReturn(true);

        new TwoFactorCommand(context).execute(invocation(player, "setup"));

        List<String> sent = sentText();
        assertEquals(1, sent.size(), "The refusal must be sent exactly once");
        assertEquals(messages.get("security.name_snipe.denied"), sent.get(0));
        assertTrue(pendingTotpStore.get(connectionUuid).isEmpty(),
                "No TOTP enrollment may be started for the namesake");
        verify(databaseManager, never()).savePlayerKeepingSession(any());
    }

    @Test
    void onlineModeNamesake_isRefusedForChangePasswordWithoutPasswordCheck() throws Exception {
        UUID connectionUuid = UUID.randomUUID();
        activate(connectionUuid, "SharedName", true);
        RegisteredPlayer ownerRow = passwordRow("SharedName", offlineUuid("SharedName"));
        when(databaseManager.findPlayerForAuthentication("SharedName")).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(ownerRow)));
        when(authCache.isPlayerAuthorized(connectionUuid, TEST_IP)).thenReturn(true);
        when(authCache.hasActiveSession(connectionUuid, "SharedName", TEST_IP)).thenReturn(true);

        new ChangePasswordCommand(context).execute(
                invocation(player, "wrongOldPassword", "newPassword123"));

        List<String> sent = sentText();
        assertEquals(1, sent.size(), "The refusal must be sent exactly once");
        assertEquals(messages.get("security.name_snipe.denied"), sent.get(0));
        assertFalse(sent.contains(messages.get("auth.changepassword.incorrect_old_password")),
                "The owner's password hash must never be checked for the namesake");
        verify(databaseManager, never()).savePlayer(any());
        verify(databaseManager, never()).savePlayerKeepingSession(any());
    }

    @Test
    void offlineModeSessionWithCaseChangedUuid_isNotRefused() throws Exception {
        UUID rowUuid = offlineUuid("CaseOwner");
        UUID connectionUuid = offlineUuid("caseowner");
        assertNotEquals(rowUuid, connectionUuid);
        activate(connectionUuid, "caseowner", false);
        RegisteredPlayer ownerRow = passwordRow("CaseOwner", rowUuid);
        when(databaseManager.findPlayerForAuthentication("caseowner")).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(ownerRow)));
        ConnectionLifecycleRegistry.Operation operation = context.captureConnectionOperation(player);
        assertNotNull(operation);

        AuthenticationContext auth = context.validateAndAuthenticatePlayer(
                player, "2fa setup", operation);

        assertNotNull(auth, "An offline-mode owner must not be locked out by a re-cased nickname");
        assertEquals(ownerRow, auth.registeredPlayer());
    }

    @Test
    void onlineModePremiumOwnerWithStoredPremiumUuid_isNotRefused() throws Exception {
        UUID connectionUuid = UUID.randomUUID();
        activate(connectionUuid, "PremiumOwner", true);
        RegisteredPlayer premiumRow = passwordRow("PremiumOwner", UUID.randomUUID());
        premiumRow.setPremiumUuid(connectionUuid.toString());
        when(databaseManager.findPlayerForAuthentication("PremiumOwner")).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(premiumRow)));
        ConnectionLifecycleRegistry.Operation operation = context.captureConnectionOperation(player);
        assertNotNull(operation);

        AuthenticationContext auth = context.validateAndAuthenticatePlayer(
                player, "changepassword", operation);

        assertNotNull(auth, "A premium account manages its own row");
        assertEquals(premiumRow, auth.registeredPlayer());
    }

    @Test
    void preserveUuidRow_isNotRefused() throws Exception {
        UUID connectionUuid = UUID.randomUUID();
        activate(connectionUuid, "MigratedOwner", true);
        RegisteredPlayer migratedRow = passwordRow("MigratedOwner", UUID.randomUUID());
        migratedRow.setPreserveUuid(true);
        when(databaseManager.findPlayerForAuthentication("MigratedOwner")).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(migratedRow)));
        ConnectionLifecycleRegistry.Operation operation = context.captureConnectionOperation(player);
        assertNotNull(operation);

        AuthenticationContext auth = context.validateAndAuthenticatePlayer(
                player, "changepassword", operation);

        assertNotNull(auth, "A migrated row with a preserved UUID is not a bare password account");
        assertEquals(migratedRow, auth.registeredPlayer());
    }

    private void activate(UUID uuid, String username, boolean onlineMode) throws Exception {
        when(player.getUniqueId()).thenReturn(uuid);
        when(player.getUsername()).thenReturn(username);
        when(player.isOnlineMode()).thenReturn(onlineMode);
        when(player.getRemoteAddress()).thenReturn(
                new InetSocketAddress(
                        InetAddress.getByAddress(TEST_IP, new byte[]{127, 0, 0, 1}), 25565));
        plugin.getConnectionLifecycleRegistry().activate(player, ignored -> { });
    }

    private RegisteredPlayer passwordRow(String nickname, UUID uuid) {
        return new RegisteredPlayer(
                nickname,
                "$2a$10$offlinehashvalueofflinehashvalueofflinehashval",
                TEST_IP,
                uuid.toString());
    }

    private static UUID offlineUuid(String name) {
        return UUID.nameUUIDFromBytes(
                ("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }

    private SimpleCommand.Invocation invocation(Player source, String... args) {
        SimpleCommand.Invocation invocation = mock(SimpleCommand.Invocation.class);
        when(invocation.source()).thenReturn(source);
        when(invocation.arguments()).thenReturn(args);
        return invocation;
    }

    private List<String> sentText() {
        ArgumentCaptor<Component> captor = ArgumentCaptor.forClass(Component.class);
        verify(player, atLeastOnce()).sendMessage(captor.capture());
        return captor.getAllValues().stream().map(PLAIN_TEXT::serialize).toList();
    }

    private void setPluginField(String fieldName, Object value) {
        try {
            Field field = VeloAuth.class.getDeclaredField(fieldName);
            field.setAccessible(true); // NOPMD - test injects doubles into private plugin fields
            field.set(plugin, value);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Cannot set plugin field " + fieldName, e);
        }
    }

    private static final class InlineCommandContext extends CommandContext {

        private InlineCommandContext(VeloAuth plugin, DatabaseManager databaseManager,
                                     AuthCache authCache, Settings settings, Messages messages) {
            super(plugin, databaseManager, authCache, settings, messages);
        }

        @Override
        void runAsyncCommand(
                Player player, ConnectionLifecycleRegistry.Operation operation,
                Runnable task, String errorKey) {
            task.run();
        }
    }
}
