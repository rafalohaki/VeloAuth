package net.rafalohaki.veloauth.auth;

import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.database.DatabaseManager.DbResult;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.CachedAuthUser;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link ConflictModeService} — TTL-based expiry and auto-clear of the
 * nickname-conflict flag.
 *
 * <p>Invariants under test:
 * <ul>
 *   <li>isActive() respects the TTL window and the {@code 0 = disabled} escape hatch</li>
 *   <li>clearIfPresent() reports persistence, retries once, and restores the flag after
 *       repeated failure</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ConflictModeServiceTest {

    private static final String USERNAME = "ConflictVictim";
    private static final int TTL_HOURS = 24;

    @Mock
    private DatabaseManager databaseManager;

    private ConflictModeService service;

    @BeforeEach
    void setUp() {
        service = new ConflictModeService(databaseManager, TTL_HOURS);
        when(databaseManager.savePlayer(any(RegisteredPlayer.class), eq(false)))
                .thenReturn(CompletableFuture.completedFuture(DbResult.success(true)));
    }

    // ==================== isActive() ====================

    @Test
    void isActive_NullDbPlayer_ReturnsFalse() {
        assertFalse(service.isActive(null), "null dbPlayer must not be considered in conflict");
    }

    @Test
    void isActive_NotInConflictMode_ReturnsFalse() {
        RegisteredPlayer player = inConflict(false, System.currentTimeMillis());
        assertFalse(service.isActive(player), "Player without conflict flag must not be active");
    }

    @Test
    void isActive_ConflictSetTimestampNow_ReturnsTrue() {
        RegisteredPlayer player = inConflict(true, System.currentTimeMillis());
        assertTrue(service.isActive(player),
                "Fresh conflict timestamp must be within the TTL window");
    }

    @Test
    void isActive_ConflictTimestampOlderThanTtl_ReturnsFalse() {
        long expired = System.currentTimeMillis() - (TTL_HOURS * 60L * 60L * 1000L) - 1L;
        RegisteredPlayer player = inConflict(true, expired);
        assertFalse(service.isActive(player),
                "Conflict timestamp older than TTL must be expired");
    }

    @Test
    void isActive_ConflictTimestampInFuture_ReturnsFalse() {
        RegisteredPlayer player = inConflict(true, System.currentTimeMillis() + 60_000L);
        assertFalse(service.isActive(player),
                "A future timestamp must not extend the conflict bypass window");
    }

    @Test
    void isActive_ConflictTimestampZeroTtlEnabled_ReturnsFalse() {
        // Legacy row written before CONFLICT_TIMESTAMP existed. Safer to treat as expired
        // (forces a full verification) than to allow forever.
        RegisteredPlayer player = inConflict(true, 0L);
        assertFalse(service.isActive(player),
                "Missing timestamp (0) with TTL enabled must be treated as expired");
    }

    @Test
    void isActive_TtlDisabled_ConflictAlwaysActiveRegardlessOfTimestamp() {
        // conflict-mode-ttl-hours = 0 restores the pre-1.3.3 permanent-conflict behaviour.
        ConflictModeService permanent = new ConflictModeService(databaseManager, 0);
        RegisteredPlayer ancient = inConflict(true, 0L);
        assertTrue(permanent.isActive(ancient),
                "TTL disabled (0) must make conflict permanent regardless of timestamp");
        assertEquals(0, permanent.getConflictTtlHours(),
                "getConflictTtlHours() must echo the configured value");
    }

    // ==================== clearIfPresent() ====================

    @Test
    void clearIfPresent_ConflictSet_ClearsFieldsAndPersists() {
        RegisteredPlayer player = inConflict(true, System.currentTimeMillis());

        assertTrue(service.clearIfPresent(player, "login").join());

        assertFalse(player.getConflictMode(), "Conflict flag must be cleared in memory");
        assertEquals(0L, player.getConflictTimestamp(), "Conflict timestamp must be reset");
        verify(databaseManager).savePlayer(player, false);
    }

    @Test
    void clearIfPresent_NotInConflictMode_NoOpNoSave() {
        RegisteredPlayer player = inConflict(false, 0L);

        assertTrue(service.clearIfPresent(player, "login").join());

        verify(databaseManager, never()).savePlayer(any(RegisteredPlayer.class), eq(false));
    }

    @Test
    void clearIfPresent_PersistsWithoutDeauthorizingTheLoggedInPlayer() {
        RegisteredPlayer player = inConflict(true, System.currentTimeMillis());
        player.setLoginIp("127.0.0.1");
        UUID uuid = UUID.fromString(player.getUuid());
        AuthCache authCache = new AuthCache(
                new AuthCache.AuthCacheConfig(60, 100, 100, 100, 5, 5, 0, 60),
                mock(Settings.class), new Messages());
        try {
            authCache.addAuthorizedPlayer(uuid, CachedAuthUser.fromRegisteredPlayer(player, false));
            when(databaseManager.savePlayer(any(RegisteredPlayer.class), eq(false)))
                    .thenReturn(CompletableFuture.completedFuture(DbResult.success(true)));
            when(databaseManager.savePlayer(any(RegisteredPlayer.class)))
                    .thenAnswer(invocation -> {
                        authCache.invalidatePlayerData(uuid);
                        return CompletableFuture.completedFuture(DbResult.success(true));
                    });

            assertTrue(service.clearIfPresent(player, "login").join());

            assertTrue(authCache.isPlayerAuthorized(uuid, "127.0.0.1"),
                    "Clearing conflict state must not log the player out");
        } finally {
            authCache.shutdown();
        }
    }

    @Test
    void clearIfPresent_NullPlayer_NoOpNoSave() {
        assertTrue(service.clearIfPresent(null, "login").join());

        verify(databaseManager, never()).savePlayer(any(RegisteredPlayer.class), eq(false));
    }

    @Test
    void clearIfPresent_SaveFailsTwice_RestoresConflictState() {
        RegisteredPlayer player = inConflict(true, System.currentTimeMillis());
        long originalTimestamp = player.getConflictTimestamp();
        when(databaseManager.savePlayer(any(RegisteredPlayer.class), eq(false)))
                .thenReturn(CompletableFuture.failedFuture(new RuntimeException("connection lost")));

        boolean cleared = service.clearIfPresent(player, "login").join();

        assertFalse(cleared);
        assertTrue(player.getConflictMode(), "Failed persistence must restore the security flag");
        assertEquals(originalTimestamp, player.getConflictTimestamp());
        verify(databaseManager, times(2)).savePlayer(player, false);
    }

    @Test
    void clearIfPresent_DbResultErrorThenSuccess_RetriesAndReportsSuccess() {
        RegisteredPlayer player = inConflict(true, System.currentTimeMillis());
        when(databaseManager.savePlayer(any(RegisteredPlayer.class), eq(false)))
                .thenReturn(CompletableFuture.completedFuture(DbResult.databaseError("database.error")))
                .thenReturn(CompletableFuture.completedFuture(DbResult.success(true)));

        boolean cleared = service.clearIfPresent(player, "login").join();

        assertTrue(cleared);
        assertFalse(player.getConflictMode());
        assertEquals(0L, player.getConflictTimestamp());
        verify(databaseManager, times(2)).savePlayer(player, false);
    }

    // ==================== helpers ====================

    private static RegisteredPlayer inConflict(boolean conflict, long timestamp) {
        RegisteredPlayer player = new RegisteredPlayer();
        player.setNickname(USERNAME);
        player.setUuid(UUID.randomUUID().toString());
        player.setConflictMode(conflict);
        player.setConflictTimestamp(timestamp);
        return player;
    }
}
