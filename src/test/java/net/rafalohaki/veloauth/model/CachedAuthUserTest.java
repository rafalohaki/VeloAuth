package net.rafalohaki.veloauth.model;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CachedAuthUserTest {

    @Test
    void constructor_nullUuidShouldThrowIllegalArgumentException() {
        long now = System.currentTimeMillis();
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> new CachedAuthUser(null, "Alice", "127.0.0.1", now, false, null));
        assertEquals("UUID must not be null", error.getMessage());
    }

    @Test
    void constructor_blankNicknameShouldThrowIllegalArgumentException() {
        UUID uuid = UUID.randomUUID();
        long now = System.currentTimeMillis();
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> new CachedAuthUser(uuid, "   ", "127.0.0.1", now, false, null));
        assertEquals("Nickname must not be empty", error.getMessage());
    }

    @Test
    void constructor_nonPremiumWithPremiumUuidShouldThrowIllegalArgumentException() {
        UUID uuid = UUID.randomUUID();
        UUID premiumUuid = UUID.randomUUID();
        long now = System.currentTimeMillis();
        assertThrows(IllegalArgumentException.class, () -> new CachedAuthUser(
                uuid,
                "Alice",
                "127.0.0.1",
                now,
                false,
                premiumUuid
        ));
    }

    @Test
    void toString_shouldRedactSensitiveFields() {
        CachedAuthUser user = new CachedAuthUser(
                UUID.randomUUID(),
                "Alice",
                "192.168.0.10",
                System.currentTimeMillis(),
                true,
                UUID.randomUUID()
        );

        String description = user.toString();

        assertTrue(description.contains("[REDACTED]"));
        assertFalse(description.contains("192.168.0.10"));
        assertFalse(description.contains(user.getUuid().toString()));
        assertFalse(description.contains(user.getPremiumUuid().toString()));
    }
}
