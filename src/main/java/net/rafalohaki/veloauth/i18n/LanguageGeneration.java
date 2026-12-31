package net.rafalohaki.veloauth.i18n;

import org.slf4j.Logger;

import java.io.IOException;
import java.util.Locale;
import java.util.Map;
import java.util.MissingResourceException;
import java.util.Properties;
import java.util.ResourceBundle;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * One immutable published language generation: active and English bundles, the legacy JAR
 * properties source, and the lazy per-locale bundle cache. A reload publishes a fresh
 * generation; a failed reload never mutates a published one.
 */
final class LanguageGeneration {

    // Clients report Slovenian by its ISO code, while the bundled file is named "si".
    private static final String SLOVENIAN_CLIENT_CODE = "sl";

    private final String language;
    @javax.annotation.Nullable
    private final ResourceBundle bundle;
    @javax.annotation.Nullable
    private final ResourceBundle englishBundle;
    @javax.annotation.Nullable
    private final LanguageFileManager languageFileManager;
    private final Logger logger;
    private final Function<String, Properties> jarMessages;
    // Fresh per generation: a captured generation keeps its own bundles across a reload.
    private final Map<String, ResourceBundle> playerBundles = new ConcurrentHashMap<>();

    LanguageGeneration(String language,
                       @javax.annotation.Nullable ResourceBundle bundle,
                       @javax.annotation.Nullable ResourceBundle englishBundle,
                       @javax.annotation.Nullable LanguageFileManager languageFileManager,
                       Logger logger, Function<String, Properties> jarMessages) {
        this.language = language;
        this.bundle = bundle;
        this.englishBundle = englishBundle;
        this.languageFileManager = languageFileManager;
        this.logger = logger;
        this.jarMessages = jarMessages;
    }

    String language() {
        return language;
    }

    /** Bundled languages are always supported; custom languages only when their file exists. */
    boolean isSupportedLanguage(String candidate) {
        if (candidate == null) {
            return false;
        }
        String lang = candidate.toLowerCase(Locale.ROOT);
        if (languageFileManager != null) {
            return BuiltInLanguages.isBuiltIn(lang) || languageFileManager.fileExists(lang);
        }
        return BuiltInLanguages.isBuiltIn(lang);
    }

    /** Maps a client locale to a supported language, then the configured default (issues #50/#52). */
    String resolvePlayerLanguage(@javax.annotation.Nullable Locale clientLocale) {
        if (clientLocale == null || clientLocale.getLanguage().isEmpty()) {
            return language;
        }
        String lang = clientLocale.getLanguage().toLowerCase(Locale.ROOT);
        String country = clientLocale.getCountry().toLowerCase(Locale.ROOT);
        if (!country.isEmpty()) {
            String full = lang + "_" + country;
            if (isSupportedLanguage(full)) {
                return full;
            }
        }
        if (isSupportedLanguage(lang)) {
            return lang;
        }
        if (SLOVENIAN_CLIENT_CODE.equals(lang)) {
            return BuiltInLanguages.slovenianCode();
        }
        // Language-family fallback: a client reporting e.g. pt_PT should land on pt_br
        // rather than the default when Portuguese has exactly one bundled variant.
        // Ambiguous families (zh_cn + zh_hk) keep the configured default — no guessing.
        String familyVariant = singleBuiltInVariantOf(lang);
        return familyVariant == null ? language : familyVariant;
    }

    @javax.annotation.Nullable
    private String singleBuiltInVariantOf(String lang) {
        String match = null;
        for (String code : BuiltInLanguages.codes()) {
            if (code.startsWith(lang + "_") && isSupportedLanguage(code)) {
                if (match != null) {
                    return null;
                }
                match = code;
            }
        }
        return match;
    }

    /**
     * Per-key hierarchy: requested translation, then the configured server language, then
     * English. The player bundle skips the eager English backfill so a missing key is not
     * silently replaced before this resolution runs.
     */
    String getForPlayerLanguage(String playerLanguage, String resolvedKey, Object... args) {
        String message = languageFileManager != null
                ? getMessageFromPlayerBundle(playerLanguage, resolvedKey)
                : getMessageFromJar(playerLanguage, resolvedKey);
        if (message == null) {
            logger.warn("Missing translation key '{}' in all available languages", resolvedKey);
            return "Missing: " + resolvedKey;
        }
        return MessageFormatting.format(logger, message, resolvedKey, args);
    }

    /** Message from the active bundle, with a per-key English fallback. */
    String getFromBundle(String resolvedKey, Object... args) {
        try {
            String message = bundle.getString(resolvedKey);
            return MessageFormatting.format(logger, message, resolvedKey, args);
        } catch (MissingResourceException _) {
            if (englishBundle != null && !"en".equals(language)) {
                try {
                    String message = englishBundle.getString(resolvedKey);
                    logger.warn("Missing translation key '{}' in language '{}' — falling back to English",
                            resolvedKey, language);
                    return MessageFormatting.format(logger, message, resolvedKey, args);
                } catch (MissingResourceException _) {
                    // Both the active language and the English fallback lack this entry, so we
                    // fall through to the placeholder branch below. A debug line gives
                    // translators a hint when they add new strings.
                    logger.debug("English fallback also missing key '{}'", resolvedKey);
                }
            }
            logger.warn("Missing translation key '{}' in all available languages", resolvedKey);
            return "Missing: " + resolvedKey;
        }
    }

    @javax.annotation.Nullable
    private String getMessageFromPlayerBundle(String playerLanguage, String resolvedKey) {
        ResourceBundle playerBundle = playerBundles.computeIfAbsent(
                playerLanguage, this::loadPlayerBundleSafely);

        String message = findInBundle(playerBundle, resolvedKey);
        if (message != null) {
            return message;
        }

        if (!playerLanguage.equals(language)) {
            message = findInBundle(bundle, resolvedKey);
            if (message != null) {
                logger.debug("Missing translation key '{}' in language '{}' — using configured language '{}'",
                        resolvedKey, playerLanguage, language);
                return message;
            }
        }

        if (!BuiltInLanguages.englishCode().equals(playerLanguage)) {
            message = findInBundle(englishBundle, resolvedKey);
            if (message != null && !BuiltInLanguages.englishCode().equals(language)) {
                logger.warn("Missing translation key '{}' in language '{}' and configured language '{}' "
                                + "— falling back to English",
                        resolvedKey, playerLanguage, language);
            }
        }
        return message;
    }

    @javax.annotation.Nullable
    private String getMessageFromJar(String playerLanguage, String resolvedKey) {
        String message = jarMessages.apply(playerLanguage).getProperty(resolvedKey);
        if (message != null) {
            return message;
        }

        if (!playerLanguage.equals(language)) {
            message = jarMessages.apply(language).getProperty(resolvedKey);
            if (message != null) {
                logger.debug("Missing translation key '{}' in language '{}' — using configured language '{}'",
                        resolvedKey, playerLanguage, language);
                return message;
            }
        }

        if (!BuiltInLanguages.englishCode().equals(playerLanguage)) {
            message = jarMessages.apply(BuiltInLanguages.englishCode()).getProperty(resolvedKey);
        }
        return message;
    }

    @javax.annotation.Nullable
    private static String findInBundle(@javax.annotation.Nullable ResourceBundle resourceBundle,
                                       String key) {
        if (resourceBundle == null) {
            return null;
        }
        try {
            return resourceBundle.getString(key);
        } catch (MissingResourceException _) {
            return null;
        }
    }

    private ResourceBundle loadPlayerBundleSafely(String playerLanguage) {
        try {
            return languageFileManager.loadLanguageBundle(playerLanguage, false);
        } catch (IOException | IllegalArgumentException e) {
            logger.warn("Cannot load language '{}' for client-locale messages, using default: {}",
                    playerLanguage, e.getMessage());
            return bundle;
        }
    }
}
