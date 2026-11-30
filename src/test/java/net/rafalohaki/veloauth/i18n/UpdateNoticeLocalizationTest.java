package net.rafalohaki.veloauth.i18n;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the {@code update.available} formatting contract for every bundled language.
 * This checks placeholder propagation and order, not translated wording.
 */
class UpdateNoticeLocalizationTest {

    private static final String KEY = "update.available";
    private static final String LATEST_VERSION = "9.9.9";
    private static final String INSTALLED_VERSION = "9.9.8";
    private static final String DOWNLOAD_URL = "https://modrinth.com/plugin/veloauth";

    private static Stream<String> builtInLanguages() {
        return Arrays.stream(BuiltInLanguages.codes());
    }

    @ParameterizedTest
    @MethodSource("builtInLanguages")
    void updateAvailable_RendersPlaceholdersInOrderForEveryLanguage(String language) {
        Messages messages = new Messages();

        String rendered = messages.getForLanguage(language, KEY,
                LATEST_VERSION, INSTALLED_VERSION, DOWNLOAD_URL);

        assertNotEquals(KEY, rendered, "Raw key returned for " + language);
        assertFalse(rendered.contains("Missing:"), "Missing text returned for " + language);
        int latestIndex = rendered.indexOf(LATEST_VERSION);
        int installedIndex = rendered.indexOf(INSTALLED_VERSION);
        int urlIndex = rendered.indexOf(DOWNLOAD_URL);
        assertTrue(latestIndex >= 0, "Latest version missing for " + language + ": " + rendered);
        assertTrue(installedIndex >= 0,
                "Installed version missing for " + language + ": " + rendered);
        assertTrue(urlIndex >= 0, "Download URL missing for " + language + ": " + rendered);
        assertTrue(latestIndex < installedIndex, "Latest version out of order for " + language);
        assertTrue(installedIndex < urlIndex, "Download URL out of order for " + language);
    }
}
