package net.rafalohaki.veloauth.database;

import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Types;
import java.util.Locale;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The per-player AUTH.PREMIUM_MODE switch, written by an external tool and read by VeloAuth. */
class PremiumModeTest {

    private static final String NICK = "Switcher";
    private static final String HASH = "$2a$10$offlinehashvalueofflinehashvalueofflinehashval";

    private final UUID backendUuid = UUID.randomUUID();
    private final UUID mojangUuid = UUID.randomUUID();
    private DatabaseManager manager;

    @BeforeEach
    void setUp() {
        Messages messages = new Messages();
        messages.setLanguage("en");
        manager = new DatabaseManager(
                DatabaseConfig.forLocalDatabase("H2", "premiummode_" + System.nanoTime()), messages);
        assertTrue(manager.initialize().join(), "Database should initialize");
    }

    @AfterEach
    void tearDown() {
        manager.shutdown();
    }

    @Test
    void newRowUsesAutomaticDetection() {
        save(HASH);

        RegisteredPlayer player = reload();

        assertNull(player.getPremiumMode());
        assertFalse(manager.isPlayerPremiumRuntime(player));
    }

    @Test
    void registrationStoresTheConfiguredDefault() {
        RegisteredPlayer player = new RegisteredPlayer(NICK, HASH, "127.0.0.1", backendUuid.toString());
        player.setPremiumMode(Boolean.FALSE);

        assertEquals(Boolean.TRUE, manager.registerPlayerIfAbsent(player).join().getValue());

        assertEquals(Boolean.FALSE, reload().getPremiumMode());
    }

    @Test
    void switchingOnBindsMojangIdentityAndKeepsBackendUuid() throws Exception {
        save(HASH);
        setPremiumMode(true);

        assertTrue(manager.isPlayerPremiumRuntime(reload()));
        DatabaseManager.PremiumProfileBinding binding = reconcile();

        assertEquals(backendUuid, binding.backendUuid());
        assertTrue(binding.legacyUuidPreserved());
        RegisteredPlayer bound = reload();
        assertEquals(mojangUuid.toString(), bound.getPremiumUuid());
        assertEquals(Boolean.TRUE, bound.getPremiumMode());
        assertEquals(backendUuid, reconcile().backendUuid(), "Later logins keep the same UUID");
    }

    @Test
    void switchingOffReturnsToPasswordLoginAndOnAgainRestoresPremium() throws Exception {
        save(HASH);
        setPremiumMode(true);
        reconcile();

        setPremiumMode(false);
        assertFalse(manager.isPlayerPremiumRuntime(reload()));
        assertEquals(0, manager.getTotalPremiumAccounts().join());

        setPremiumMode(true);
        assertTrue(manager.isPlayerPremiumRuntime(reload()));
        assertEquals(1, manager.getTotalPremiumAccounts().join());
    }

    @Test
    void switchingOffIsIgnoredWithoutPassword() throws Exception {
        save(null);
        setPremiumMode(false);

        assertTrue(manager.isPlayerPremiumRuntime(reload()));
        assertEquals(1, manager.getTotalPremiumAccounts().join());
    }

    @Test
    void savingAStaleRowDoesNotOverwriteTheSwitch() throws Exception {
        save(HASH);
        RegisteredPlayer stale = reload();
        setPremiumMode(true);

        assertEquals(Boolean.TRUE, manager.savePlayer(stale).join().getValue());

        assertEquals(Boolean.TRUE, reload().getPremiumMode());
    }

    private DatabaseManager.PremiumProfileBinding reconcile() {
        DatabaseManager.DbResult<DatabaseManager.PremiumProfileBinding> result =
                manager.reconcileVerifiedPremiumProfile(NICK, mojangUuid).join();
        assertFalse(result.isDatabaseError());
        return result.getValue();
    }

    private void save(String hash) {
        RegisteredPlayer player = new RegisteredPlayer(NICK, hash, "127.0.0.1", backendUuid.toString());
        assertEquals(Boolean.TRUE, manager.savePlayer(player).join().getValue());
    }

    private RegisteredPlayer reload() {
        manager.evictCachedPlayer(NICK);
        return manager.findPlayerByNickname(NICK).join().getValue();
    }

    /** Writes the column the way a website would: directly, bypassing the plugin. */
    private void setPremiumMode(Boolean mode) throws Exception {
        try (Connection connection = DriverManager.getConnection(manager.getConfig().getJdbcUrl());
             PreparedStatement statement = connection.prepareStatement(
                     "UPDATE AUTH SET PREMIUM_MODE = ? WHERE LOWERCASENICKNAME = ?")) {
            if (mode == null) {
                statement.setNull(1, Types.BOOLEAN);
            } else {
                statement.setBoolean(1, mode);
            }
            statement.setString(2, NICK.toLowerCase(Locale.ROOT));
            assertEquals(1, statement.executeUpdate());
        }
    }
}
