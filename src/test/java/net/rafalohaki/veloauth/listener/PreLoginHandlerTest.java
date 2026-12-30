package net.rafalohaki.veloauth.listener;

import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.cache.AuthCache.PremiumCacheEntry;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.premium.PremiumResolution;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import org.geysermc.floodgate.api.FloodgateApi;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.slf4j.Logger;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for PreLoginHandler - Velocity plugin authentication logic.
 * Tests focus on:
 * 1. Username validation (Minecraft format rules)
 * 2. Brute force protection (IP blocking)
 * 3. Premium status resolution (caching, TTL, background refresh)
 * 4. Nickname conflict detection (offline vs premium hijacking)
 * 
 * Best Practices Applied (from Exa research):
 * - Mock all external dependencies (AuthCache, PremiumResolverService, DatabaseManager)
 * - Use @MockitoSettings(strictness = Strictness.LENIENT) for common setUp()
 * - Test business logic separately from Velocity API interactions
 * - Use parameterized tests for multiple input scenarios
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PreLoginHandlerTest {

    @Mock
    private AuthCache authCache;

    @Mock
    private PremiumResolverService premiumResolverService;

    @Mock
    private DatabaseManager databaseManager;

    @Mock
    private Messages messages;

    @Mock
    private Logger logger;

    @Mock
    private Settings settings;

    private PreLoginHandler handler;

    @BeforeEach
    void setUp() {
        FloodgateApi.clear();
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(true);
        when(settings.getFloodgateUsernamePrefix()).thenReturn(".");
        when(settings.getFloodgateSettings()).thenAnswer(ignored -> new Settings.FloodgateSettings(
                settings.isFloodgateIntegrationEnabled(),
                settings.getFloodgateUsernamePrefix(),
                false));
        when(databaseManager.findPlayerByNickname(org.mockito.ArgumentMatchers.anyString()))
                .thenReturn(CompletableFuture.completedFuture(DatabaseManager.DbResult.success(null)));

        handler = new PreLoginHandler(
                authCache,
                premiumResolverService,
                settings,
                databaseManager,
                messages,
                logger
        );
    }

    @AfterEach
    void tearDown() {
        FloodgateApi.clear();
    }

    // ==================== USERNAME VALIDATION TESTS ====================

    @ParameterizedTest(name = "shouldAcceptValidUsername: {0}")
    @ValueSource(strings = {
            "Steve",           // 5 chars
            "Alex",            // 4 chars (minimum valid)
            "Notch",          // Standard name
            "jeb_",           // With underscore
            "Player123",      // With numbers
            "A_B_C_1_2_3",   // Mix of valid chars
            "TestUser16Char", // 15 chars (under limit)
            ".Steve"          // Floodgate default prefix
    })
    void shouldAcceptValidUsername(String username) {
        // When: Validating standard Minecraft usernames
        boolean result = handler.isValidUsername(username);

        // Then: Should be accepted
        assertTrue(result, "Should accept valid username: " + username);
    }

    @ParameterizedTest(name = "shouldRejectInvalidUsername: {0}")
    @ValueSource(strings = {
            "",                    // Empty
            "AB",                  // Too short (< 3 chars)
            "ThisNameIsTooLong17", // Too long (> 16 chars)
            "User-Name",           // Invalid char: hyphen
            "User.Name",           // Invalid char: dot
            "User Name",           // Invalid char: space
            "User@Name",           // Invalid char: @
            "User#123",            // Invalid char: #
            ".AB",                 // Floodgate prefix but base username too short
            ".ThisNameIsTooLong17",// Floodgate prefix but base username too long
            "..Steve",             // Unsupported double prefix
            // Note: Cyrillic/Chinese chars currently accepted by Character.isLetterOrDigit()
            // This is a known issue with the current implementation
    })
    void shouldRejectInvalidUsername(String username) {
        // When: Validating invalid usernames
        boolean result = handler.isValidUsername(username);

        // Then: Should be rejected
        assertFalse(result, "Should reject invalid username: " + username);
    }

    @Test
    void shouldRejectNullUsername() {
        // When: Validating null username
        boolean result = handler.isValidUsername(null);

        // Then: Should be rejected
        assertFalse(result, "Should reject null username");
    }

    @Test
    void shouldAcceptCustomFloodgatePrefixWhenConfigured() {
        when(settings.getFloodgateUsernamePrefix()).thenReturn("+");

        boolean result = handler.isValidUsername("+Alex");

        assertTrue(result, "Should accept username with configured custom Floodgate prefix");
    }

    @Test
    void shouldUseLiveFloodgatePrefixWhenConfigIsStale() {
        FloodgateApi.install("+", Set.of(), List.of());

        assertTrue(handler.isValidUsername("+Alex"),
                "Live Floodgate prefix should be accepted even when config still contains the old prefix");
        assertFalse(handler.isValidUsername(".Alex"),
                "Stale configured prefix must not override the running Floodgate instance");
    }

    @Test
    void shouldRejectFloodgatePrefixWhenIntegrationDisabled() {
        when(settings.isFloodgateIntegrationEnabled()).thenReturn(false);

        boolean result = handler.isValidUsername(".Steve");

        assertFalse(result, "Should reject Floodgate-prefixed username when integration is disabled");
    }

    // ==================== BRUTE FORCE PROTECTION TESTS ====================

    @Test
    void shouldBlockBruteForceIP() throws UnknownHostException {
        // Given: IP address blocked by brute force protection
        InetAddress blockedIP = InetAddress.getByName("192.168.1.100");
        when(authCache.isBlocked(blockedIP, null)).thenReturn(true);

        // When: Checking if IP is blocked
        boolean result = handler.isBruteForceBlocked(blockedIP, null);

        // Then: Should be blocked
        assertTrue(result, "Should block brute force IP");
        verify(authCache, times(1)).isBlocked(blockedIP, null);
    }

    @Test
    void shouldAllowNonBlockedIP() throws UnknownHostException {
        // Given: IP address not blocked
        InetAddress allowedIP = InetAddress.getByName("10.0.0.1");
        when(authCache.isBlocked(allowedIP, null)).thenReturn(false);

        // When: Checking if IP is blocked
        boolean result = handler.isBruteForceBlocked(allowedIP, null);

        // Then: Should not be blocked
        assertFalse(result, "Should allow non-blocked IP");
        verify(authCache, times(1)).isBlocked(allowedIP, null);
    }

    @Test
    void shouldHandleNullIPAddress() {
        // When: Checking null IP address
        boolean result = handler.isBruteForceBlocked(null, null);

        // Then: Should be blocked (fail-secure: unknown address is suspicious)
        assertTrue(result, "Should block null IP (fail-secure)");
        verify(authCache, never()).isBlocked(null, null);
    }

    // ==================== PREMIUM STATUS RESOLUTION TESTS ====================

    @Test
    void shouldReturnCachedPremiumStatus() {
        // Given: Premium status cached
        String username = "Notch";
        UUID premiumUuid = UUID.randomUUID();
        PremiumCacheEntry cachedEntry = new PremiumCacheEntry(true, premiumUuid, System.currentTimeMillis(), 600000L);
        when(authCache.getPremiumStatus(username)).thenReturn(cachedEntry);

        // When: Resolving premium status
        PreLoginHandler.PremiumResolutionResult result = handler.resolvePremiumStatusAsync(username).join();
        assertNotNull(result, "Result should not be null");
        assertTrue(result.premium(), "Should be premium");
        assertEquals(premiumUuid, result.premiumUuid(), "Should return cached UUID");
    }

    @Test
    void resolvePremiumStatusAsync_legacyLimboAuthPremiumRowShouldForceOnlineWithoutCacheUuid() {
        String username = "LegacyPremium";
        RegisteredPlayer player = new RegisteredPlayer(
                username, null, "127.0.0.1", UUID.randomUUID().toString());
        when(databaseManager.findPlayerByNickname(username)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(player)));
        when(databaseManager.isPlayerPremiumRuntime(player)).thenReturn(true);

        PreLoginHandler.PremiumResolutionResult result = handler.resolvePremiumStatusAsync(username).join();

        assertNotNull(result);
        assertTrue(result.premium());
        assertNull(result.premiumUuid(), "Mojang UUID is unknown until the authenticated profile event");
        verify(premiumResolverService, never()).resolve(username);
    }

    @Test
    void resolvePremiumStatusAsync_existingOfflineAuthOwnerShouldIgnoreStalePremiumCache() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = new RegisteredPlayer(
                username,
                "$2a$10$offlinehashvalueofflinehashvalueofflinehashval",
                "127.0.0.1",
                UUID.randomUUID().toString());
        when(databaseManager.findPlayerByNickname(username)).thenReturn(
                CompletableFuture.completedFuture(
                        DatabaseManager.DbResult.success(offlineOwner)));
        when(databaseManager.isPlayerPremiumRuntime(offlineOwner)).thenReturn(false);
        when(authCache.getPremiumStatus(username)).thenReturn(new PremiumCacheEntry(
                true, UUID.randomUUID(), System.currentTimeMillis(), 600_000L));

        PreLoginHandler.PremiumResolutionResult result =
                handler.resolvePremiumStatusAsync(username).join();

        assertNotNull(result);
        assertFalse(result.premium(),
                "An offline AUTH owner must not inherit the previous nickname owner's cache");
        assertNull(result.premiumUuid());
        verify(authCache, never()).getPremiumStatus(username);
        verify(premiumResolverService, never()).resolve(username);
    }

    @Test
    void detectNicknameConflict_resolvedUuidIsTheRowsOwnPremiumUuid_doesNotMarkConflict() {
        String username = "PremiumOwner";
        UUID premiumUuid = UUID.randomUUID();
        RegisteredPlayer premiumRow = new RegisteredPlayer(
                username,
                "$2a$10$offlinehashvalueofflinehashvalueofflinehashval",
                "127.0.0.1",
                UUID.randomUUID().toString());
        premiumRow.setPremiumUuid(premiumUuid.toString());
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.premium(premiumUuid, username, "mojang"));

        handler.detectNicknameConflict(username, null, premiumRow).join();

        assertFalse(premiumRow.getConflictMode(),
                "The row's own Mojang UUID is the same account, not a namesake");
        verify(databaseManager, never()).markNicknameConflict(premiumRow);
    }

    @Test
    void detectNicknameConflict_passwordRowWithDifferentPremiumNamesake_marksConflict() {
        String username = "PasswordOwner";
        RegisteredPlayer passwordRow = offlineOwner(username);
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.premium(UUID.randomUUID(), username, "mojang"));
        when(databaseManager.markNicknameConflict(passwordRow)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(true)));

        handler.detectNicknameConflict(username, null, passwordRow).join();

        assertTrue(passwordRow.getConflictMode(),
                "A password row has no premium identity of its own, so any premium UUID is a namesake");
        verify(databaseManager).markNicknameConflict(passwordRow);
    }

    @Test
    void detectNicknameConflict_premiumNamesake_marksConflictWithoutAdoptingItsIdentity() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = offlineOwner(username);
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.premium(UUID.randomUUID(), username, "mojang"));
        when(databaseManager.markNicknameConflict(offlineOwner)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(true)));

        handler.detectNicknameConflict(username, null, offlineOwner).join();

        assertTrue(offlineOwner.getConflictMode(), "The conflict must be listed by /vauth conflicts");
        verify(databaseManager).markNicknameConflict(offlineOwner);
        verify(databaseManager, never()).savePlayer(offlineOwner);
        verify(authCache, never()).getPremiumStatus(username);
        verify(authCache, never()).addPremiumPlayer(
                org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void detectNicknameConflict_unknownNamesake_leavesTheAccountUntouched() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = offlineOwner(username);
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.unknown("mojang", "timeout"));

        handler.detectNicknameConflict(username, null, offlineOwner).join();

        assertFalse(offlineOwner.getConflictMode());
        verify(databaseManager, never()).markNicknameConflict(offlineOwner);
    }

    @Test
    void detectNicknameConflict_confirmedOffline_isCachedAsNoNamesake() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = offlineOwner(username);
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.offline(username, "mojang", "not-found"));

        java.util.Optional<UUID> first = handler.detectNicknameConflict(username, null, offlineOwner).join();
        java.util.Optional<UUID> second = handler.detectNicknameConflict(username, null, offlineOwner).join();

        assertTrue(first.isEmpty());
        assertTrue(second.isEmpty(), "A confirmed OFFLINE answer is cached as no premium namesake");
        assertFalse(offlineOwner.getConflictMode());
        verify(premiumResolverService, times(1)).resolve(username);
    }

    @Test
    void detectNicknameConflict_premiumNamesake_isCachedWithItsUuid() {
        String username = "ReassignedName";
        UUID namesakeUuid = UUID.randomUUID();
        RegisteredPlayer offlineOwner = offlineOwner(username);
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.premium(namesakeUuid, username, "mojang"));
        when(databaseManager.markNicknameConflict(offlineOwner)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(true)));

        java.util.Optional<UUID> first = handler.detectNicknameConflict(username, null, offlineOwner).join();
        java.util.Optional<UUID> second = handler.detectNicknameConflict(username, null, offlineOwner).join();

        assertEquals(java.util.Optional.of(namesakeUuid), first);
        assertEquals(java.util.Optional.of(namesakeUuid), second,
                "The cached premium UUID must be reused for the next login");
        assertTrue(offlineOwner.getConflictMode());
        verify(premiumResolverService, times(1)).resolve(username);
        verify(databaseManager, times(1)).markNicknameConflict(offlineOwner);
    }

    @Test
    void detectNicknameConflict_premiumCheckDisabled_neverAsksTheResolver() {
        RegisteredPlayer offlineOwner = offlineOwner("ReassignedName");
        when(settings.isPremiumCheckEnabled()).thenReturn(false);

        handler.detectNicknameConflict("ReassignedName", null, offlineOwner).join();

        verify(premiumResolverService, never()).resolve("ReassignedName");
    }

    @Test
    void resolvePremiumStatusAsync_existingOfflineAccount_startsConflictCheckWithoutDelayingLogin() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = offlineOwner(username);
        stubOfflineAuthRow(username, offlineOwner);
        CompletableFuture<PremiumResolution> slowLookup = new CompletableFuture<>();
        when(premiumResolverService.resolve(username)).thenAnswer(ignored -> slowLookup.join());

        PreLoginHandler.PremiumResolutionResult result =
                handler.resolvePremiumStatusAsync(username).join();

        assertFalse(result.premium(), "The AUTH row stays authoritative for the login mode");
        assertNull(result.premiumUuid(), "The resolver's UUID must never be adopted");
        verify(premiumResolverService, timeout(2000)).resolve(username);
        slowLookup.complete(PremiumResolution.offline(username, "mojang", "not-found"));
    }

    private RegisteredPlayer offlineOwner(String username) {
        return new RegisteredPlayer(
                username,
                "$2a$10$offlinehashvalueofflinehashvalueofflinehashval",
                "127.0.0.1",
                UUID.randomUUID().toString());
    }

    private void stubOfflineAuthRow(String username, RegisteredPlayer offlineOwner) {
        when(settings.isPremiumCheckEnabled()).thenReturn(true);
        when(databaseManager.findPlayerByNickname(username)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(offlineOwner)));
        when(databaseManager.isPlayerPremiumRuntime(offlineOwner)).thenReturn(false);
    }

    @Test
    void resolvePremiumStatusForSignedKeyClientAsync_offlineAccountWithPremiumNamesake_resolvesPremiumForMojangHandshake() {
        String username = "ReassignedName";
        UUID namesakeUuid = UUID.randomUUID();
        RegisteredPlayer offlineOwner = offlineOwner(username);
        stubOfflineAuthRow(username, offlineOwner);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.premium(namesakeUuid, username, "mojang"));
        when(databaseManager.markNicknameConflict(offlineOwner)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(true)));

        PreLoginHandler.PremiumResolutionResult result = handler
                .resolvePremiumStatusForSignedKeyClientAsync(username, null).join();

        assertTrue(result.premium(), "The Mojang handshake must be selected for the signed-key client");
        assertEquals(namesakeUuid, result.premiumUuid());
        assertTrue(offlineOwner.getConflictMode(), "The conflict must be listed by /vauth conflicts");
        verify(authCache, never()).addPremiumPlayer(
                org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void resolvePremiumStatusForSignedKeyClientAsync_offlineAccountWithoutPremiumNamesake_keepsPasswordFlow() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = offlineOwner(username);
        stubOfflineAuthRow(username, offlineOwner);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.offline(username, "mojang", "not-found"));

        PreLoginHandler.PremiumResolutionResult result = handler
                .resolvePremiumStatusForSignedKeyClientAsync(username, null).join();

        assertFalse(result.premium(), "Without a premium namesake the password flow applies");
        assertNull(result.premiumUuid());
        assertFalse(offlineOwner.getConflictMode());
    }

    @Test
    void resolvePremiumStatusForSignedKeyClientAsync_slowNamesakeCheck_keepsPasswordFlowWithinDeadline() {
        String username = "ReassignedName";
        RegisteredPlayer offlineOwner = offlineOwner(username);
        stubOfflineAuthRow(username, offlineOwner);
        CompletableFuture<PremiumResolution> slowLookup = new CompletableFuture<>();
        when(premiumResolverService.resolve(username)).thenAnswer(ignored -> slowLookup.join());

        long started = System.nanoTime();
        PreLoginHandler.PremiumResolutionResult result = handler
                .resolvePremiumStatusForSignedKeyClientAsync(username, null).join();
        java.time.Duration elapsed = java.time.Duration.ofNanos(System.nanoTime() - started);

        assertFalse(result.premium(),
                "A namesake check that misses its deadline must not block the password flow");
        assertNull(result.premiumUuid());
        assertTrue(elapsed.compareTo(java.time.Duration.ofSeconds(4)) < 0,
                "The login must not wait for the full resolver timeout");
        slowLookup.complete(PremiumResolution.offline(username, "mojang", "not-found"));
    }

    @Test
    void resolvePremiumStatusForSignedKeyClientAsync_inconclusiveNamesakeCheck_isNotCachedAndRetried() {
        String username = "ReassignedName";
        UUID namesakeUuid = UUID.randomUUID();
        RegisteredPlayer offlineOwner = offlineOwner(username);
        stubOfflineAuthRow(username, offlineOwner);
        when(premiumResolverService.resolve(username)).thenReturn(
                PremiumResolution.unknown("mojang", "upstream outage"),
                PremiumResolution.premium(namesakeUuid, username, "mojang"));
        when(databaseManager.markNicknameConflict(offlineOwner)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.success(true)));

        // The same check an unsigned connection starts: inconclusive, so it must not be cached.
        java.util.Optional<UUID> inconclusive =
                handler.detectNicknameConflict(username, null, offlineOwner).join();
        assertTrue(inconclusive.isEmpty());
        assertFalse(offlineOwner.getConflictMode(), "An UNKNOWN answer proves nothing about the nickname");

        // Once the resolver recovers, the next signed-key login must see the premium namesake.
        PreLoginHandler.PremiumResolutionResult result = handler
                .resolvePremiumStatusForSignedKeyClientAsync(username, null).join();

        assertTrue(result.premium(),
                "An UNKNOWN answer must not keep the Mojang owner on the password flow");
        assertEquals(namesakeUuid, result.premiumUuid());
        assertTrue(offlineOwner.getConflictMode(), "The conflict is listed once the answer is conclusive");
        verify(premiumResolverService, times(2)).resolve(username);
    }

    @Test
    void resolvePremiumStatusAsync_authDatabaseErrorShouldFailClosed() {
        String username = "DatabaseFailure";
        when(databaseManager.findPlayerByNickname(username)).thenReturn(
                CompletableFuture.completedFuture(DatabaseManager.DbResult.databaseError("database.error")));

        PreLoginHandler.PremiumResolutionResult result = handler.resolvePremiumStatusAsync(username).join();

        assertNull(result);
        verify(premiumResolverService, never()).resolve(username);
    }

    // ==================== NICKNAME CONFLICT DETECTION TESTS ====================

    @Test
    void shouldDetectConflictWhenPremiumTriesToUseOfflineAccount() {
        // Given: Existing offline player registered (no premium UUID)
        RegisteredPlayer offlinePlayer = new RegisteredPlayer();
        offlinePlayer.setNickname("TestPlayer");
        offlinePlayer.setUuid(UUID.randomUUID().toString());
        offlinePlayer.setPremiumUuid(null); // Offline - no premium UUID
        offlinePlayer.setConflictMode(false);

        // When: Premium player tries to login with same nickname
        boolean result = handler.isNicknameConflict(offlinePlayer, true, false, UUID.randomUUID());

        // Then: Should detect conflict (premium trying to use offline nickname)
        assertTrue(result, "Should detect conflict when premium uses offline nickname");
    }

    @Test
    void shouldNotDetectConflictForSamePlayer() {
        // Given: Premium player already registered
        RegisteredPlayer premiumPlayer = new RegisteredPlayer();
        premiumPlayer.setNickname("Notch");
        premiumPlayer.setPremiumUuid("069a79f4-44e9-4726-a5be-fca90e38aaf5");
        premiumPlayer.setConflictMode(false);

        // When: Same premium player logs in with SAME UUID
        UUID sameUuid = UUID.fromString("069a79f4-44e9-4726-a5be-fca90e38aaf5");
        boolean result = handler.isNicknameConflict(premiumPlayer, true, true, sameUuid);

        // Then: Should not detect conflict (same premium UUID)
        assertFalse(result, "Should not detect conflict for same premium player");
    }

    @Test
    void shouldDetectConflictWhenOfflineAccessesConflictedAccount() {
        // Given: Account in conflict mode
        RegisteredPlayer conflictedPlayer = new RegisteredPlayer();
        conflictedPlayer.setNickname("TestPlayer");
        conflictedPlayer.setUuid(UUID.randomUUID().toString());
        conflictedPlayer.setConflictMode(true); // Already marked as conflicted

        // When: Offline player tries to access
        boolean result = handler.isNicknameConflict(conflictedPlayer, false, false, null);

        // Then: Should detect conflict (offline accessing conflicted account)
        assertTrue(result, "Should detect conflict for offline accessing conflicted account");
    }

    // ==================== EDGE CASE TESTS ====================

    @ParameterizedTest(name = "shouldHandleUsernameCase: length={0}")
    @CsvSource({
            "3,   ABC",      // Minimum length
            "16,  A234567890123456"  // Maximum length (16 chars)
    })
    void shouldHandleBoundaryUsernameLengths(int expectedLength, String username) {
        // When: Validating boundary case usernames
        boolean result = handler.isValidUsername(username);

        // Then: Should be accepted
        assertTrue(result, "Should accept username with length: " + expectedLength);
        assertEquals(expectedLength, username.length(), "Username length mismatch");
    }

    @Test
    void shouldAcceptFloodgatePrefixedUsernameAtExtendedBoundaryLength() {
        String username = ".A123456789012345";

        boolean result = handler.isValidUsername(username);

        assertTrue(result, "Should accept Floodgate username with 16-char base name");
        assertEquals(17, username.length(), "Floodgate-prefixed username length mismatch");
    }

    @Test
    void shouldHandlePremiumStatusWithStaleCache() {
        // Given: Stale cache entry (should trigger background refresh)
        String username = "TestPlayer";
        UUID premiumUuid = UUID.randomUUID();
        long staleTimestamp = System.currentTimeMillis() - 700000L; // 11+ minutes old
        PremiumCacheEntry staleEntry = new PremiumCacheEntry(true, premiumUuid, staleTimestamp, 600000L);
        
        when(authCache.getPremiumStatus(username)).thenReturn(staleEntry);

        // When: Resolving premium status
        PreLoginHandler.PremiumResolutionResult result = handler.resolvePremiumStatusAsync(username).join();
        assertNotNull(result, "Result should not be null");
        assertTrue(result.premium(), "Should return stale premium status");
        assertEquals(premiumUuid, result.premiumUuid(), "Should return stale UUID");
        // Note: Background refresh is async, tested separately if needed
    }

    @Test
    void isNicknameConflict_WhitespaceOnlyPremiumUuid_DoesNotFlagNameSnipe() {
        RegisteredPlayer existing = new RegisteredPlayer(
                "BlankPrem", null, "127.0.0.1", UUID.randomUUID().toString());
        existing.setPremiumUuid("   ");
        NicknameConflictResolver resolver = new NicknameConflictResolver(
                premiumResolverService, settings, databaseManager, messages, logger);

        boolean conflict = resolver.isNicknameConflict(existing, true, true, UUID.randomUUID());

        assertFalse(conflict, "Whitespace-only PREMIUMUUID must not throw or falsely trigger name-snipe conflict");
    }
}
