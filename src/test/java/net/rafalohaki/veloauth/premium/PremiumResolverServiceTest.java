package net.rafalohaki.veloauth.premium;

import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.PremiumUuidDao;
import net.rafalohaki.veloauth.model.PremiumUuid;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.slf4j.Logger;
import org.slf4j.Marker;

import java.util.Optional;
import java.util.UUID;
import java.util.List;
import java.net.InetAddress;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for PremiumResolverService to verify:
 * 1. Single API call per resolver (no double calls)
 * 2. Proper fallback chain (Mojang → Ashcon → WPME)
 * 3. Cache effectiveness
 * 4. Nickname hijacking prevention
 * 
 * Uses LENIENT strictness to allow common setUp() stubbings
 * that may not be used in all tests (reduces code duplication).
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PremiumResolverServiceTest {

    @Mock
    private Logger logger;

    @Mock
    private Settings settings;

    @Mock
    private Settings.PremiumSettings premiumSettings;

    @Mock
    private Settings.PremiumResolverSettings resolverSettings;

    @Mock
    private PremiumUuidDao dao;

    private PremiumResolverService service;

    @BeforeEach
    void setUp() {
        // Setup default mock behavior
        when(settings.getPremiumResolverSettings()).thenReturn(resolverSettings);
        when(settings.getPremiumSettings()).thenReturn(premiumSettings);
        
        // Default: all resolvers enabled with 3s timeout
        when(resolverSettings.isMojangEnabled()).thenReturn(true);
        when(resolverSettings.isAshconEnabled()).thenReturn(true);
        when(resolverSettings.isWpmeEnabled()).thenReturn(false);
        when(resolverSettings.getRequestTimeoutMs()).thenReturn(3000);
        when(resolverSettings.getHitTtlMinutes()).thenReturn(30);
        when(resolverSettings.getMissTtlMinutes()).thenReturn(10);
        when(resolverSettings.isCaseSensitive()).thenReturn(true);
        when(resolverSettings.getRateLimit()).thenReturn(new Settings.ResolverRateLimitSettings());

        service = new PremiumResolverService(logger, settings, dao);
    }

    @Test
    void constructor_disabledUpstreamCeiling_warnsOperator() {
        when(resolverSettings.getRateLimit())
                .thenReturn(new Settings.ResolverRateLimitSettings(0, 60, 60, 1000));
        when(logger.isWarnEnabled()).thenReturn(true);

        service = new PremiumResolverService(logger, settings, dao);

        verify(logger).warn(any(Marker.class),
                contains("request ceiling disabled"), eq("mojang"));
    }

    @Test
    void constructor_ceilingAboveProviderLimit_warnsOperator() {
        when(resolverSettings.getRateLimit())
                .thenReturn(new Settings.ResolverRateLimitSettings(500, 60, 60, 1000));
        when(logger.isWarnEnabled()).thenReturn(true);

        service = new PremiumResolverService(logger, settings, dao);

        verify(logger).warn(any(Marker.class),
                contains("exceeds the commonly reported"), eq("mojang"), eq(500), eq(200));
    }

    @Test
    void constructor_ceilingTooLowToPace_warnsOperator() {
        when(resolverSettings.getRateLimit())
                .thenReturn(new Settings.ResolverRateLimitSettings(2, 60, 60, 1000));
        when(logger.isWarnEnabled()).thenReturn(true);

        service = new PremiumResolverService(logger, settings, dao);

        verify(logger).warn(any(Marker.class), contains("very low"), eq("mojang"), eq(2));
    }

    @Test
    void shouldCallResolverOnlyOnce() {
        // Given: A username to resolve
        String username = "TestPlayer";
        PremiumResolver premiumResolver = mock(PremiumResolver.class);
        PremiumResolver offlineResolver = mock(PremiumResolver.class);
        UUID premiumUuid = UUID.randomUUID();

        when(premiumResolver.enabled()).thenReturn(true);
        when(premiumResolver.id()).thenReturn("premium-mock");
        when(premiumResolver.resolve(username)).thenReturn(PremiumResolution.premium(premiumUuid, username, "premium-mock"));

        when(offlineResolver.enabled()).thenReturn(true);
        when(offlineResolver.id()).thenReturn("offline-mock");
        when(offlineResolver.resolve(username)).thenReturn(PremiumResolution.offline(username, "offline-mock", "offline"));

        service = new PremiumResolverService(logger, dao, List.of(premiumResolver, offlineResolver), 10 * 60_000L, 3 * 60_000L);
        when(dao.findByNickname(anyString())).thenReturn(Optional.empty());
        when(dao.saveOrUpdate(any(UUID.class), anyString())).thenReturn(true);

        // When: Resolving premium status
        PremiumResolution result = service.resolve(username);

        // Then: Should resolve without issues
        assertNotNull(result, "Result should not be null");
        assertTrue(result.isPremium(), "Premium resolver result should win");
        
        verify(dao, times(1)).findByNickname(username);
        verify(dao, never()).saveOrUpdate(any(UUID.class), anyString());
        verify(premiumResolver, times(1)).resolve(username);
        verify(offlineResolver, times(1)).resolve(username);
    }

    @Test
    void resolve_concurrentSameNickname_usesSingleExternalLookup() throws Exception {
        String username = "SharedLookup";
        InetAddress address = InetAddress.getByName("192.0.2.10");
        CountDownLatch resolverStarted = new CountDownLatch(1);
        CountDownLatch releaseResolver = new CountDownLatch(1);
        CountDownLatch secondDatabaseLookupStarted = new CountDownLatch(1);
        CountDownLatch releaseSecondDatabaseLookup = new CountDownLatch(1);
        AtomicInteger databaseLookups = new AtomicInteger();
        PremiumResolver resolver = mock(PremiumResolver.class);
        when(resolver.enabled()).thenReturn(true);
        when(resolver.id()).thenReturn("mojang");
        when(resolver.resolve(username)).thenAnswer(ignored -> {
            resolverStarted.countDown();
            assertTrue(releaseResolver.await(2, TimeUnit.SECONDS));
            return PremiumResolution.offline(username, "mojang", "not found");
        });
        when(dao.findByNickname(username)).thenAnswer(ignored -> {
            if (databaseLookups.incrementAndGet() == 2) {
                secondDatabaseLookupStarted.countDown();
                assertTrue(releaseSecondDatabaseLookup.await(2, TimeUnit.SECONDS));
            }
            return Optional.empty();
        });
        service = new PremiumResolverService(
                logger, dao, List.of(resolver), 10 * 60_000L, 3 * 60_000L, 10, 4);

        CompletableFuture<PremiumResolution> first = CompletableFuture.supplyAsync(
                () -> service.resolve(username, address));
        assertTrue(resolverStarted.await(2, TimeUnit.SECONDS));
        CompletableFuture<PremiumResolution> second = CompletableFuture.supplyAsync(
                () -> service.resolve(username, address));
        assertTrue(secondDatabaseLookupStarted.await(2, TimeUnit.SECONDS));
        releaseResolver.countDown();

        assertTrue(first.get(2, TimeUnit.SECONDS).isOffline());
        releaseSecondDatabaseLookup.countDown();
        assertTrue(second.get(2, TimeUnit.SECONDS).isOffline());
        verify(resolver, times(1)).resolve(username);
    }

    @Test
    void resolve_perIpBudgetExhausted_deniesOnlyThatAddress() throws Exception {
        PremiumResolver resolver = mock(PremiumResolver.class);
        when(resolver.enabled()).thenReturn(true);
        when(resolver.id()).thenReturn("mojang");
        when(resolver.resolve(anyString())).thenAnswer(invocation -> {
            String username = invocation.getArgument(0);
            return PremiumResolution.offline(username, "mojang", "not found");
        });
        when(dao.findByNickname(anyString())).thenReturn(Optional.empty());
        service = new PremiumResolverService(
                logger, dao, List.of(resolver), 10 * 60_000L, 3 * 60_000L, 2, 4);
        InetAddress noisyAddress = InetAddress.getByName("192.0.2.20");
        InetAddress otherAddress = InetAddress.getByName("192.0.2.21");

        assertTrue(service.resolve("LookupOne", noisyAddress).isOffline());
        assertTrue(service.resolve("LookupTwo", noisyAddress).isOffline());
        PremiumResolution limited = service.resolve("LookupThree", noisyAddress);
        PremiumResolution isolated = service.resolve("LookupFour", otherAddress);

        assertTrue(limited.isUnknown(), "The over-budget source must fail closed");
        assertTrue(isolated.isOffline(), "One source must not consume another source's budget");
        verify(resolver, times(3)).resolve(anyString());
    }

    @Test
    void resolve_globalLookupCapacityExhausted_rejectsWithoutStartingMoreWork() throws Exception {
        CountDownLatch resolverStarted = new CountDownLatch(1);
        CountDownLatch releaseResolver = new CountDownLatch(1);
        PremiumResolver resolver = mock(PremiumResolver.class);
        when(resolver.enabled()).thenReturn(true);
        when(resolver.id()).thenReturn("mojang");
        when(resolver.resolve("BlockingName")).thenAnswer(ignored -> {
            resolverStarted.countDown();
            assertTrue(releaseResolver.await(2, TimeUnit.SECONDS));
            return PremiumResolution.offline("BlockingName", "mojang", "not found");
        });
        when(dao.findByNickname(anyString())).thenReturn(Optional.empty());
        service = new PremiumResolverService(
                logger, dao, List.of(resolver), 10 * 60_000L, 3 * 60_000L, 10, 1);

        CompletableFuture<PremiumResolution> first = CompletableFuture.supplyAsync(
                () -> service.resolve("BlockingName", InetAddress.getLoopbackAddress()));
        assertTrue(resolverStarted.await(2, TimeUnit.SECONDS));
        PremiumResolution saturated = service.resolve(
                "SecondName", InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 30}));
        releaseResolver.countDown();

        assertTrue(saturated.isUnknown(), "Saturated resolver capacity must fail closed");
        assertTrue(first.get(2, TimeUnit.SECONDS).isOffline());
        verify(resolver, never()).resolve("SecondName");
        assertFalse(saturated.isOffline());
    }

    @Test
    void shouldTreatStaleDbCacheEntryAsMissAndFallThroughToApi() {
        // Given: a DB cache row with lastSeen older than the configured hit-ttl (10 minutes).
        String username = "StaleNickTest";
        UUID staleUuid = UUID.randomUUID();
        PremiumUuid staleEntry = mock(PremiumUuid.class);
        when(staleEntry.getUuid()).thenReturn(staleUuid);
        when(staleEntry.getNickname()).thenReturn(username);
        when(staleEntry.getLastSeen()).thenReturn(System.currentTimeMillis() - 60L * 60_000L); // 60 min old

        when(dao.findByNickname(username)).thenReturn(Optional.of(staleEntry));

        // No API resolvers — service should hit the "no resolvers enabled" offline branch,
        // proving the stale DB entry was bypassed.
        when(resolverSettings.isMojangEnabled()).thenReturn(false);
        when(resolverSettings.isAshconEnabled()).thenReturn(false);
        when(resolverSettings.isWpmeEnabled()).thenReturn(false);
        service = new PremiumResolverService(logger, settings, dao);

        PremiumResolution result = service.resolve(username);

        assertNotNull(result);
        assertTrue(result.isOffline(),
                "Stale DB cache entry must NOT short-circuit to premium — it should fall through to the API path");
    }

    @Test
    void shouldTreatDbCacheRowWithZeroLastSeenAsUnverifiedAndStale() {
        String username = "LegacyNickTest";
        UUID legacyUuid = UUID.randomUUID();
        PremiumUuid legacyEntry = mock(PremiumUuid.class);
        when(legacyEntry.getUuid()).thenReturn(legacyUuid);
        when(legacyEntry.getNickname()).thenReturn(username);
        when(legacyEntry.getLastSeen()).thenReturn(0L);

        when(dao.findByNickname(username)).thenReturn(Optional.of(legacyEntry));
        when(resolverSettings.isMojangEnabled()).thenReturn(false);
        when(resolverSettings.isAshconEnabled()).thenReturn(false);
        when(resolverSettings.isWpmeEnabled()).thenReturn(false);
        service = new PremiumResolverService(logger, settings, dao);

        PremiumResolution result = service.resolve(username);

        assertNotNull(result);
        assertTrue(result.isOffline(),
                "PREMIUM_UUIDS without a verification timestamp is only stale cache data");
    }

    @Test
    void shouldCacheSuccessfulPremiumResolution() {
        // Given: A premium player UUID
        UUID premiumUuid = UUID.randomUUID();
        String username = "NotchTest";
        
        PremiumUuid premiumUuidModel = mock(PremiumUuid.class);
        when(premiumUuidModel.getUuid()).thenReturn(premiumUuid);
        when(premiumUuidModel.getNickname()).thenReturn(username);
        when(premiumUuidModel.getLastSeen()).thenReturn(System.currentTimeMillis());
        
        when(dao.findByNickname(username)).thenReturn(Optional.of(premiumUuidModel));

        // When: Resolving (should hit DB cache)
        PremiumResolution result = service.resolve(username);

        // Then: Should return premium status from cache
        assertNotNull(result);
        assertTrue(result.isPremium(), "Should be premium from cache");
        assertEquals(premiumUuid, result.uuid(), "Should return cached UUID");
        
        // Verify cache hit (DAO findByNickname called)
        verify(dao, times(1)).findByNickname(username);
    }

    @Test
    void shouldHandleInvalidUsername() {
        // Given: Invalid usernames
        String[] invalidUsernames = {"", " ", "ab", "ThisUsernameIsTooLongForMinecraft123"};

        for (String invalid : invalidUsernames) {
            // When: Resolving invalid username
            PremiumResolution result = service.resolve(invalid);

            // Then: Should return offline status
            assertNotNull(result, "Result should not be null for: " + invalid);
            assertTrue(result.isOffline(), "Should be offline for invalid username: " + invalid);
        }
    }

    @Test
    void shouldHandleNullUsername() {
        // Given: null username
        
        // When: Resolving null
        PremiumResolution result = service.resolve(null);

        // Then: Should return offline status
        assertNotNull(result);
        assertTrue(result.isOffline(), "Should be offline for null username");
        assertEquals("empty username", result.message(), "Should have appropriate message");
    }

    @Test
    void shouldNormalizeCaseForCacheLookup() {
        // Given: Username with different cases
        String username = "NotchTest";
        UUID premiumUuid = UUID.randomUUID();
        
        PremiumUuid premiumUuidModel = mock(PremiumUuid.class);
        when(premiumUuidModel.getUuid()).thenReturn(premiumUuid);
        when(premiumUuidModel.getNickname()).thenReturn(username);
        when(premiumUuidModel.getLastSeen()).thenReturn(System.currentTimeMillis());
        
        // When: Looking up with different case
        when(dao.findByNickname(username)).thenReturn(Optional.of(premiumUuidModel));
        when(dao.findByNickname("NOTCHTEST")).thenReturn(Optional.empty());
        when(dao.findByNickname("notchtest")).thenReturn(Optional.empty());

        PremiumResolution result1 = service.resolve(username);
        
        // Then: Should find regardless of case (cache key is lowercase)
        assertNotNull(result1);
        assertTrue(result1.isPremium(), "Should find premium player");
    }

    @Test
    void shouldReturnOfflineWhenNoResolversEnabled() {
        // Given: All resolvers disabled
        when(resolverSettings.isMojangEnabled()).thenReturn(false);
        when(resolverSettings.isAshconEnabled()).thenReturn(false);
        when(resolverSettings.isWpmeEnabled()).thenReturn(false);
        
        // Recreate service with disabled resolvers
        service = new PremiumResolverService(logger, settings, dao);
        
        when(dao.findByNickname(anyString())).thenReturn(Optional.empty());

        // When: Resolving with no resolvers
        PremiumResolution result = service.resolve("TestPlayer");

        // Then: Should return offline status
        assertNotNull(result);
        assertTrue(result.isOffline(), "Should be offline when no resolvers enabled");
        assertEquals("no resolvers enabled", result.message(), "Should have no resolvers message");
    }

    @Test
    void shouldPreventNicknameConflict() {
        // Given: Offline player registered in DB, premium player tries to connect
        String username = "ConflictTest";
        UUID offlineUuid = UUID.nameUUIDFromBytes(("OfflinePlayer:" + username).getBytes());

        // Offline player in DB (no premium UUID)
        PremiumUuid offlinePlayer = mock(PremiumUuid.class);
        when(offlinePlayer.getUuid()).thenReturn(offlineUuid);
        when(offlinePlayer.getNickname()).thenReturn(username);
        when(offlinePlayer.getLastSeen()).thenReturn(System.currentTimeMillis());
        
        when(dao.findByNickname(username)).thenReturn(Optional.of(offlinePlayer));

        // When: Resolving (offline player exists, but real premium player connects)
        PremiumResolution result = service.resolve(username);

        // Then: Should detect as offline from cache
        // Note: Actual conflict detection happens in PreLoginHandler
        assertNotNull(result);
        
        // The cache returns offline player's UUID
        assertEquals(offlineUuid, result.uuid(), "Should return offline UUID from DB cache");
    }

    @Test
    void shouldHandleSpecialCharacters() {
        // Given: Username with underscores (valid in Minecraft)
        String validUsername = "Test_Player_123";
        service = serviceWithOfflineMojang(validUsername);

        // When: Resolving
        PremiumResolution result = service.resolve(validUsername);

        // Then: Should process without error
        assertNotNull(result, "Should handle underscores");
        
        // Invalid characters
        String[] invalidUsernames = {"Test@Player", "Test.Player", "Test Player", "Test#123"};
        for (String invalid : invalidUsernames) {
            result = service.resolve(invalid);
            assertTrue(result.isOffline(), "Should reject invalid chars: " + invalid);
        }
    }

    @Test
    void shouldRespectCacheTTL() {
        // Given: Cached entry
        String username = "CachedPlayer";
        service = serviceWithOfflineMojang(username);

        // First call - cache miss
        PremiumResolution firstCall = service.resolve(username);
        assertNotNull(firstCall);

        // Second call immediately - should hit memory cache (no DB call)
        PremiumResolution secondCall = service.resolve(username);
        assertNotNull(secondCall);

        // Verify DB was called only once (second hit memory cache)
        verify(dao, times(1)).findByNickname(username);
    }

    @Test
    void shouldCheckDatabaseCacheBeforeAskingResolvers() {
        String username = "PremiumPlayer";
        UUID premiumUuid = UUID.randomUUID();
        service = serviceWith(List.of(mockResolver("mojang",
                PremiumResolution.premium(premiumUuid, username, "mojang"))));

        PremiumResolution result = service.resolve(username);

        assertEquals(premiumUuid, result.uuid());
        verify(dao, times(1)).findByNickname(username);
        verify(dao, never()).saveOrUpdate(any(UUID.class), anyString());
    }

    @Test
    void shouldHandleConcurrentRequests() {
        // Given: Same username from multiple threads
        String username = "ConcurrentTest";
        Thread[] threads = new Thread[10];
        service = serviceWithOfflineMojang(username);
        // Hold every thread at the database lookup so none can find an already cached answer.
        CountDownLatch allLookingUp = new CountDownLatch(threads.length);
        when(dao.findByNickname(username)).thenAnswer(_ -> {
            allLookingUp.countDown();
            assertTrue(allLookingUp.await(10, TimeUnit.SECONDS));
            return Optional.empty();
        });

        // When: Multiple concurrent resolutions
        for (int i = 0; i < threads.length; i++) {
            threads[i] = new Thread(() -> {
                PremiumResolution result = service.resolve(username);
                assertNotNull(result, "Should handle concurrent access");
            });
            threads[i].start();
        }

        // Wait for all threads
        for (Thread thread : threads) {
            try {
                thread.join();
            } catch (InterruptedException _) {
                Thread.currentThread().interrupt();
            }
        }

        // Then: Should handle without exceptions (thread-safe ConcurrentHashMap)
        // Verify was called multiple times (once per thread)
        verify(dao, times(10)).findByNickname(username);
    }

    // ===== Mojang-authoritative + non-Mojang quorum policy (selectBestResult) =====

    private PremiumResolver mockResolver(String id, PremiumResolution result) {
        PremiumResolver r = mock(PremiumResolver.class);
        when(r.enabled()).thenReturn(true);
        when(r.id()).thenReturn(id);
        when(r.resolve(anyString())).thenReturn(result);
        return r;
    }

    /** The default service asks the real Mojang API, whose answer a test cannot rely on. */
    private PremiumResolverService serviceWithOfflineMojang(String username) {
        return serviceWith(List.of(mockResolver("mojang",
                PremiumResolution.offline(username, "mojang", "not found"))));
    }

    private PremiumResolverService serviceWith(List<PremiumResolver> resolvers) {
        when(dao.findByNickname(anyString())).thenReturn(Optional.empty());
        return new PremiumResolverService(logger, dao, resolvers, 10 * 60_000L, 3 * 60_000L);
    }

    @Test
    void selectBestResult_mojangOffline_isAuthoritative() {
        // Mojang says OFFLINE — that alone is enough regardless of mirrors.
        String username = "AuthOfflineNick";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.offline(username, "mojang", "not-found"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.unknown("ashcon", "timeout"));

        PremiumResolution result = serviceWith(List.of(mojang, ashcon)).resolve(username);

        assertTrue(result.isOffline(),
                "Mojang's authoritative OFFLINE must win over Ashcon UNKNOWN");
        assertEquals("mojang", result.source(),
                "Returned resolution should be Mojang's");
    }

    @Test
    void selectBestResult_mojangUnknownAndMirrorOffline_returnsUnknownToDenyLogin() {
        // Mojang silent, a single mirror says OFFLINE. A mirror's negative can be stale, so it
        // must never classify a nickname as offline on its own.
        String username = "QuorumOfOneNick";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "timeout"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.offline(username, "ashcon", "not-found"));

        PremiumResolution result = serviceWith(List.of(mojang, ashcon)).resolve(username);

        assertTrue(result.isUnknown(),
                "Mojang UNKNOWN + Ashcon OFFLINE → UNKNOWN; the listener denies the login");
    }

    @Test
    void selectBestResult_mojangRateLimitedAndMirrorsAllOffline_returnsUnknownToDenyLogin() {
        // A saturated Mojang budget is attacker-reachable; every mirror agreeing OFFLINE is
        // still no evidence that Mojang has no premium account under the nickname.
        String username = "QuorumOfTwoNick";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "rate-limit"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.offline(username, "ashcon", "not-found"));
        PremiumResolver wpme = mockResolver("wpme",
                PremiumResolution.offline(username, "wpme", "not-found"));

        PremiumResolution result = serviceWith(List.of(mojang, ashcon, wpme)).resolve(username);

        assertTrue(result.isUnknown(),
                "Mojang UNKNOWN + all mirrors OFFLINE → UNKNOWN; the listener denies the login");
    }

    @Test
    void selectBestResult_mojangUnknownAndOneMirrorUnknown_returnsUnknownToDenyLogin() {
        // THE KEY SECURITY TEST: Mojang silent, one mirror OFFLINE, another mirror UNKNOWN.
        // Previous policy: OFFLINE (the silent mirror could be a stale cache covering a real
        // premium account → name-sniping window).
        // New policy: UNKNOWN (insufficient evidence; listener will deny login fail-closed).
        String username = "NoQuorumNick";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "timeout"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.offline(username, "ashcon", "not-found"));
        PremiumResolver wpme = mockResolver("wpme",
                PremiumResolution.unknown("wpme", "timeout"));

        PremiumResolution result = serviceWith(List.of(mojang, ashcon, wpme)).resolve(username);

        assertTrue(result.isUnknown(),
                "Mojang UNKNOWN + Ashcon OFFLINE + wpme UNKNOWN → UNKNOWN (no quorum). "
                        + "Listener will deny login fail-closed to prevent name-sniping.");
    }

    @Test
    void selectBestResult_premiumFromAnyResolver_winsImmediately() {
        // PREMIUM is a positive assertion; one confirmation is enough — even from a mirror.
        String username = "PremiumWinsNick";
        UUID uuid = UUID.randomUUID();
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "timeout"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.premium(uuid, username, "ashcon"));

        when(dao.saveOrUpdate(any(UUID.class), anyString())).thenReturn(true);
        PremiumResolution result = serviceWith(List.of(mojang, ashcon)).resolve(username);

        assertTrue(result.isPremium(),
                "PREMIUM from a single (mirror) resolver wins even when Mojang is UNKNOWN");
        assertEquals(uuid, result.uuid());
    }

    @Test
    void selectBestResult_mojangAndMirrorPremiumUuidMismatch_returnsUnknown() {
        String username = "ResolverMismatch";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.premium(UUID.randomUUID(), username, "mojang"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.premium(UUID.randomUUID(), username, "ashcon"));

        PremiumResolution result = serviceWith(List.of(ashcon, mojang)).resolve(username);

        assertTrue(result.isUnknown(), "Conflicting positive identities must fail closed");
        verify(dao, never()).saveOrUpdate(any(UUID.class), anyString());
    }

    @Test
    void selectBestResult_agreeingPremiumResolvers_prefersMojangDeterministically() {
        String username = "ResolverAgree";
        UUID uuid = UUID.randomUUID();
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.premium(uuid, username, "ashcon"));
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.premium(uuid, username, "mojang"));

        PremiumResolution result = serviceWith(List.of(ashcon, mojang)).resolve(username);

        assertTrue(result.isPremium());
        assertEquals(uuid, result.uuid());
        assertEquals("mojang", result.source());
    }

    @Test
    void selectBestResult_mojangDisabledAndMirrorOffline_returnsOfflineByQuorum() {
        // Mojang resolver not enabled at all. Policy: trust unanimous non-Mojang OFFLINE.
        String username = "MojangDisabledNick";
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.offline(username, "ashcon", "not-found"));

        PremiumResolution result = serviceWith(List.of(ashcon)).resolve(username);

        assertTrue(result.isOffline(),
                "With Mojang disabled, unanimous non-Mojang OFFLINE must still resolve to OFFLINE");
    }

    @Test
    void selectBestResult_firstPartyDisabledAndMirrorPremium_keepsTheHandshakeRouting() {
        // Both first-party endpoints are disabled and a single mirror answers PREMIUM. The
        // positive answer is kept so the player goes through the Mojang session handshake; the
        // mirror alone never grants premium access.
        String username = "MirrorOnlyNick";
        UUID uuid = UUID.randomUUID();
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.premium(uuid, username, "ashcon"));

        when(dao.saveOrUpdate(any(UUID.class), anyString())).thenReturn(true);
        PremiumResolution result = serviceWith(List.of(ashcon)).resolve(username);

        assertTrue(result.isPremium(),
                "A mirror PREMIUM answer with both first-party endpoints disabled stays PREMIUM");
        assertEquals(uuid, result.uuid());
    }

    @Test
    void selectBestResult_allResolversUnknown_returnsUnknown() {
        String username = "AllUnknownNick";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "timeout"));
        PremiumResolver ashcon = mockResolver("ashcon",
                PremiumResolution.unknown("ashcon", "timeout"));

        PremiumResolution result = serviceWith(List.of(mojang, ashcon)).resolve(username);

        assertTrue(result.isUnknown(),
                "All resolvers UNKNOWN → UNKNOWN (login denied)");
    }

    @Test
    void transientUnknown_isNotCachedAndNextLoginRetriesResolvers() {
        String username = "RetryUnknownNick";
        UUID uuid = UUID.randomUUID();
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "timeout"));
        PremiumResolver wpme = mockResolver("wpme",
                PremiumResolution.unknown("wpme", "timeout"));
        when(mojang.resolve(username)).thenReturn(
                PremiumResolution.unknown("mojang", "timeout"),
                PremiumResolution.premium(uuid, username, "mojang"));
        when(dao.saveOrUpdate(any(UUID.class), anyString())).thenReturn(true);
        PremiumResolverService resolverService = serviceWith(List.of(mojang, wpme));

        PremiumResolution first = resolverService.resolve(username);
        PremiumResolution second = resolverService.resolve(username);

        assertTrue(first.isUnknown());
        assertTrue(second.isPremium());
        assertEquals(uuid, second.uuid());
        verify(mojang, times(2)).resolve(username);
    }

    @Test
    void minecraftServicesFallback_recoversWhenMojangIsUnavailable() {
        String username = "OfficialFallback";
        UUID uuid = UUID.randomUUID();
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "http 503"));
        PremiumResolver wpme = mockResolver("wpme",
                PremiumResolution.unknown("wpme", "timeout"));
        PremiumResolver fallback = mockResolver(ResolverConfig.MINECRAFT_SERVICES.id(),
                PremiumResolution.premium(uuid, username, ResolverConfig.MINECRAFT_SERVICES.id()));
        when(dao.saveOrUpdate(any(UUID.class), anyString())).thenReturn(true);

        PremiumResolution result = serviceWith(List.of(mojang, wpme, fallback)).resolve(username);

        verify(fallback).resolve(username);
        assertTrue(result.isPremium(), result.toString());
        assertEquals(uuid, result.uuid());
        assertEquals(ResolverConfig.MINECRAFT_SERVICES.id(), result.source());
    }

    @Test
    void minecraftServicesFallback_officialOfflineResultIsAuthoritative() {
        String username = "FallbackOffline";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "timeout"));
        PremiumResolver wpme = mockResolver("wpme",
                PremiumResolution.unknown("wpme", "timeout"));
        PremiumResolver fallback = mockResolver(ResolverConfig.MINECRAFT_SERVICES.id(),
                PremiumResolution.offline(username, ResolverConfig.MINECRAFT_SERVICES.id(), "not found"));

        PremiumResolution result = serviceWith(List.of(mojang, wpme, fallback)).resolve(username);

        verify(fallback).resolve(username);
        assertTrue(result.isOffline());
        assertEquals(ResolverConfig.MINECRAFT_SERVICES.id(), result.source());
    }

    @Test
    void minecraftServicesFallback_doesNotRetryAnUpstreamRateLimit() {
        String username = "RateLimitNick";
        PremiumResolver mojang = mockResolver("mojang",
                PremiumResolution.unknown("mojang", "http 429"));
        PremiumResolver wpme = mockResolver("wpme",
                PremiumResolution.unknown("wpme", "timeout"));
        PremiumResolver fallback = mockResolver(ResolverConfig.MINECRAFT_SERVICES.id(),
                PremiumResolution.premium(UUID.randomUUID(), username,
                        ResolverConfig.MINECRAFT_SERVICES.id()));

        PremiumResolution result = serviceWith(List.of(mojang, wpme, fallback)).resolve(username);

        verify(fallback, never()).resolve(username);
        assertTrue(result.isUnknown(), result.toString());
    }

    @Test
    void minecraftServicesFallback_usesOfficialEndpointAndMojangBudget() {
        assertEquals("https://api.minecraftservices.com/minecraft/profile/lookup/name/",
                ResolverConfig.MINECRAFT_SERVICES.endpoint());
        assertEquals(ResolverConfig.MOJANG.rateLimitGroup(),
                ResolverConfig.MINECRAFT_SERVICES.rateLimitGroup());
        assertTrue(ResolverConfig.MINECRAFT_SERVICES.isAuthoritative());
        assertTrue(ResolverConfig.MINECRAFT_SERVICES.isFallbackOnly());
    }

    @Test
    void externalLookupGate_completesSingleFlightFutureWhenLeaderThrowsError() throws Exception {
        PremiumResolutionCache resolutionCache = new PremiumResolutionCache(60_000L, 60_000L, 16);
        PremiumLookupAdmissionController admissionController =
                new PremiumLookupAdmissionController(16);
        ExternalLookupGate gate = new ExternalLookupGate(
                logger, admissionController, 4, resolutionCache);
        java.net.InetAddress source1 = java.net.InetAddress.getByName("127.0.0.1");
        java.net.InetAddress source2 = java.net.InetAddress.getByName("127.0.0.2");
        java.util.concurrent.CountDownLatch leaderEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch releaseLeader = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<PremiumResolution> followerResult =
                new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicReference<Throwable> followerFailure =
                new java.util.concurrent.atomic.AtomicReference<>();

        try (java.util.concurrent.ExecutorService executor =
                     java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor()) {
            java.util.concurrent.Future<?> leader = executor.submit(() -> gate.resolve(
                    "ErrorNick", "errornick", source1, _ -> failWhenReleased(leaderEntered, releaseLeader)));

            assertTrue(leaderEntered.await(5, java.util.concurrent.TimeUnit.SECONDS));
            Thread followerThread = new Thread(() -> {
                try {
                    followerResult.set(gate.resolve("ErrorNick", "errornick", source2, _ -> {
                        throw new AssertionError("Follower must coalesce onto leader instead of running lookup");
                    }));
                } catch (Throwable t) {
                    followerFailure.set(t);
                }
            }, "external-lookup-gate-follower-test");
            followerThread.start();

            awaitParked(followerThread);

            releaseLeader.countDown();
            followerThread.join(5_000L);
            assertFalse(followerThread.isAlive(),
                    "Follower waiting on single-flight leader must not hang when leader throws an Error");
            org.junit.jupiter.api.Assertions.assertNull(
                    followerFailure.get(), "Follower should receive fallback unknown instead of throwing");
            assertNotNull(followerResult.get());
            assertTrue(followerResult.get().isUnknown(),
                    "Follower waiting on single-flight leader must receive UNKNOWN when leader throws an Error");
            org.junit.jupiter.api.Assertions.assertThrows(java.util.concurrent.ExecutionException.class,
                    () -> leader.get(5, java.util.concurrent.TimeUnit.SECONDS));
        }
    }

    private static PremiumResolution failWhenReleased(
            java.util.concurrent.CountDownLatch entered, java.util.concurrent.CountDownLatch release) {
        entered.countDown();
        try {
            release.await(5, java.util.concurrent.TimeUnit.SECONDS);
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
        throw new AssertionError("simulated fatal error");
    }

    private static void awaitParked(Thread thread) {
        long deadlineNanos = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
        while (thread.getState() != Thread.State.WAITING && System.nanoTime() < deadlineNanos) {
            java.util.concurrent.locks.LockSupport.parkNanos(1_000_000L);
        }
        assertEquals(Thread.State.WAITING, thread.getState(), "Thread should be parked waiting for the leader");
    }
}
