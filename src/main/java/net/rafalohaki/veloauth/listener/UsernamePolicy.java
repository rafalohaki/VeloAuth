package net.rafalohaki.veloauth.listener;

import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.util.FloodgateDetector;

import static java.util.Objects.requireNonNull;

/** Minecraft username format policy: 3-16 letters, digits or underscore, Floodgate prefix stripped. */
final class UsernamePolicy {

    private final Settings settings;

    UsernamePolicy(Settings settings) {
        this.settings = requireNonNull(settings, "settings");
    }

    boolean isValid(String username) {
        if (username == null || username.isEmpty()) {
            return false;
        }
        String validatedUsername = stripFloodgatePrefix(username);
        return hasValidUsernameLength(validatedUsername)
                && containsOnlyAllowedUsernameCharacters(validatedUsername);
    }

    private static boolean hasValidUsernameLength(String username) {
        return username.length() >= 3 && username.length() <= 16;
    }

    private static boolean containsOnlyAllowedUsernameCharacters(String username) {
        for (int i = 0; i < username.length(); i++) {
            if (!isAllowedUsernameCharacter(username.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAllowedUsernameCharacter(char c) {
        return (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9')
                || c == '_';
    }

    private String stripFloodgatePrefix(String username) {
        Settings.FloodgateSettings floodgateSettings = settings.getFloodgateSettings();
        if (!floodgateSettings.isEnabled()) {
            return username;
        }
        // The running Floodgate instance is authoritative; the configured value is a startup fallback.
        String prefix = FloodgateDetector.getPlayerPrefix()
                .orElse(floodgateSettings.getUsernamePrefix());
        if (prefix.isEmpty() || !username.startsWith(prefix)) {
            return username;
        }
        return username.substring(prefix.length());
    }
}
