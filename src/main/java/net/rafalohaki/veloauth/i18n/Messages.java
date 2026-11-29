package net.rafalohaki.veloauth.i18n;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.ResourceBundle;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Internationalization manager for VeloAuth messages.
 * Thread-safe message loading and formatting with support for external language files.
 * Reloads build a complete language generation and publish it through one volatile reference;
 * a failed reload leaves the previous language, bundles and per-locale cache active.
 */
public class Messages {

    private static final Logger logger = LoggerFactory.getLogger(Messages.class);
    private static final String UNSUPPORTED_LANGUAGE_MESSAGE =
            "Unsupported language '{}', falling back to 'en'";
    private static final Map<String, String> DEPRECATED_KEY_ALIASES = Map.of(
            "auth.register.password_too_short", "validation.password.too_short",
            "error.connection.generic", "connection.error.generic"
    );

    // Cache for loaded message files (legacy support)
    private static final Map<String, Properties> messageCache = new ConcurrentHashMap<>();

    // One immutable language generation; reload publishes a fully loaded replacement.
    // Readers capture this volatile reference once per render so a concurrent reload can
    // never mix an old language code with newly published bundles.
    private volatile LanguageGeneration snapshot;

    // Serializes generation builds so a slower older load cannot overwrite a newer one.
    private final ReentrantLock reloadLock = new ReentrantLock();

    // Language file manager for external files
    private final LanguageFileManager languageFileManager;

    private final boolean useExternalFiles;

    /**
     * Creates a Messages instance with external language file support.
     *
     * @param dataDirectory The plugin's data directory
     * @param language The language code (e.g., "en", "pl")
     */
    public Messages(Path dataDirectory, String language) throws IOException {
        this.languageFileManager = new LanguageFileManager(dataDirectory);
        this.useExternalFiles = true;

        String initialLanguage = language != null ? language.toLowerCase(Locale.ROOT) : "en";
        // Publish a bootstrap generation so getCurrentLanguage() is already readable while
        // the first bundles load.
        this.snapshot = new LanguageGeneration(initialLanguage, null, null,
                languageFileManager, logger, this::loadMessages);
        try {
            languageFileManager.initializeLanguageFiles();
            if (!snapshot.isSupportedLanguage(initialLanguage)) {
                logger.warn(UNSUPPORTED_LANGUAGE_MESSAGE, initialLanguage);
                initialLanguage = "en";
            }
            loadLanguage(initialLanguage);
        } catch (IOException e) {
            throw new IOException("Language initialization failed: " + e.getMessage(), e);
        }
    }
    
    /**
     * Creates a Messages instance using JAR-embedded language files (legacy mode).
     * Used for testing and backward compatibility.
     */
    public Messages() {
        this.languageFileManager = null;
        this.useExternalFiles = false;
        this.snapshot = new LanguageGeneration("en", null, null, null, logger,
                this::loadMessages);
    }

    /**
     * Sets the current language for messages.
     *
     * @param language Language code (e.g., "en", "pl")
     */
    public void setLanguage(String language) {
        String targetLanguage;
        if (language == null || language.trim().isEmpty()) {
            logger.warn("Invalid language provided, using default 'en'");
            targetLanguage = "en";
        } else if (!isLanguageSupported(language)) {
            // Validate language is supported
            logger.warn(UNSUPPORTED_LANGUAGE_MESSAGE, language);
            targetLanguage = "en";
        } else {
            targetLanguage = language.toLowerCase(Locale.ROOT);
        }

        if (loadLanguageAfterChange(targetLanguage)) {
            logger.info("Language set to: {}", targetLanguage);
        }
    }

    /**
     * Applies a validated target language. External-file mode publishes a complete new
     * generation; if loading fails the previous generation — including its language — stays
     * active.
     *
     * @return true when the requested language is active after the call
     */
    private boolean loadLanguageAfterChange(String language) {
        if (useExternalFiles) {
            try {
                loadLanguage(language);
                return true;
            } catch (IOException e) {
                logger.error("Failed to reload language files", e);
                return false;
            }
        }

        this.snapshot = new LanguageGeneration(language, null, null, null, logger,
                this::loadMessages);
        // Pre-load messages for the new language (legacy mode)
        loadMessages(language);
        return true;
    }
    
    /**
     * Reloads language files from disk.
     * Only works when using external files. If loading fails, the previously published
     * generation remains active.
     *
     * @throws IOException if language file loading fails
     */
    public void reload() throws IOException {
        if (!useExternalFiles) {
            logger.warn("Cannot reload - not using external files");
            // Clear legacy cache anyway
            clearStaticCaches();
            return;
        }

        // Read the active language while holding the reload lock so a concurrent language
        // change cannot be overwritten by a reload that started earlier.
        reloadLock.lock();
        try {
            loadLanguageLocked(snapshot.language());
        } finally {
            reloadLock.unlock();
        }
    }

    /**
     * Builds and publishes one complete language generation. Both the active bundle and the
     * English fallback (plus a fresh per-locale cache) are loaded before the volatile snapshot
     * is replaced, so readers never observe a half-reloaded state and a failed load leaves the
     * previous generation — language, bundles and client-locale cache — untouched.
     */
    private void loadLanguage(String language) throws IOException {
        reloadLock.lock();
        try {
            loadLanguageLocked(language);
        } finally {
            reloadLock.unlock();
        }
    }

    private void loadLanguageLocked(String language) throws IOException {
        // Re-run migration only for files that are still on disk. An existing lang/
        // directory is operator-owned: removed bundled files stay removed and are served
        // directly from the JAR on demand (#85).
        languageFileManager.initializeLanguageFiles();

        ResourceBundle activeBundle = loadBundle(language);
        // Pre-load English bundle so getFromBundle can fall back per-key when a
        // user-supplied translation is partial / broken / missing the requested key.
        // For language == "en" we keep the reference identical (no double load).
        ResourceBundle fallbackBundle = "en".equalsIgnoreCase(language)
                ? activeBundle
                : loadBundle("en");

        // Publish only after every load succeeded. Old snapshots stay valid for renders
        // that captured them before this point; the new generation starts with an empty
        // per-locale cache so no bundle from an older generation is reused.
        clearStaticCaches();
        this.snapshot = new LanguageGeneration(language, activeBundle, fallbackBundle,
                languageFileManager, logger, this::loadMessages);
        logger.info("Reloaded language files for: {} (external files enabled)", language);
    }

    private ResourceBundle loadBundle(String language) throws IOException {
        try {
            return languageFileManager.loadLanguageBundle(language);
        } catch (IllegalArgumentException malformed) {
            // reload()/reloadWithLanguage() declare IOException and their callers handle it.
            // Treat malformed properties (Properties.load throws IllegalArgumentException)
            // as a failed load so the previous generation remains active. Unrelated runtime
            // exceptions are deliberately not caught here.
            throw new IOException("Invalid language file for '" + language + "'", malformed);
        }
    }

    /**
     * Reloads language files with a new language setting.
     * This should be called after config reload to pick up language changes.
     * On failure the previously published language and bundles stay active.
     *
     * @param newLanguage The new language code from config
     * @throws IOException if language file loading fails
     */
    public void reloadWithLanguage(String newLanguage) throws IOException {
        if (!useExternalFiles) {
            // Preserve legacy (JAR) mode semantics: the language changes even though an
            // external reload is a no-op.
            LanguageGeneration current = snapshot;
            String targetLanguage = resolveTargetLanguage(current.language(), newLanguage);
            this.snapshot = new LanguageGeneration(targetLanguage, null, null, null, logger,
                    this::loadMessages);
            loadMessages(targetLanguage);
            reload();
            logLanguageChange(current.language(), targetLanguage);
            return;
        }

        // Resolve and publish while holding the lock so a blank request uses the language
        // that is active at publication time rather than a stale pre-reload value.
        reloadLock.lock();
        try {
            LanguageGeneration current = snapshot;
            String targetLanguage = resolveTargetLanguage(current.language(), newLanguage);

            // Publish only after every bundle loaded successfully; on failure `current`
            // remains active with its language and caches.
            loadLanguageLocked(targetLanguage);
            logLanguageChange(current.language(), targetLanguage);
        } finally {
            reloadLock.unlock();
        }
    }

    private String resolveTargetLanguage(String currentLanguage, String requestedLanguage) {
        if (requestedLanguage == null || requestedLanguage.trim().isEmpty()) {
            return currentLanguage;
        }
        String normalized = requestedLanguage.toLowerCase(Locale.ROOT);
        if (snapshot.isSupportedLanguage(normalized)) {
            return normalized;
        }
        // Unknown codes must fall back like setLanguage() rather than creating a custom file
        // or reporting a false current language while serving English text from the JAR.
        logger.warn(UNSUPPORTED_LANGUAGE_MESSAGE, normalized);
        return "en";
    }

    private void logLanguageChange(String oldLanguage, String newLanguage) {
        if (!oldLanguage.equals(newLanguage)) {
            logger.info("Language changed from '{}' to '{}'", oldLanguage, newLanguage);
        }
    }

    /**
     * Gets the current language.
     *
     * @return Current language code
     */
    public String getCurrentLanguage() {
        return snapshot.language();
    }

    /**
     * Gets a formatted message for the current language.
     *
     * @param key  Message key
     * @param args Arguments for message formatting
     * @return Formatted message or the key if not found
     */
    public String get(String key, Object... args) {
        LanguageGeneration current = snapshot;
        String resolvedKey = resolveMessageKey(key);
        if (useExternalFiles) {
            return current.getFromBundle(resolvedKey, args);
        }
        return getForLanguage(current.language(), resolvedKey, args);
    }

    /**
     * Resolves a localized player-facing message and parses its supported color codes.
     * Placeholder values are protected from accidental color parsing, so color syntax belongs
     * exclusively to the trusted translation template.
     *
     * @param key message key
     * @param fallbackColor color used when the template contains no formatting codes
     * @param args message format arguments
     * @return rendered Adventure component
     */
    public Component component(String key, NamedTextColor fallbackColor, Object... args) {
        // Resolves through the overridable get(String, Object...) so text supplied by a
        // subclass is rendered here too.
        String text = get(key, MessageFormatting.protectArguments(args));
        return MessageFormatting.restoreArguments(
                MessageFormatting.parseWithColors(text, fallbackColor));
    }

    /**
     * Maps a Minecraft client locale to a supported language code (issues #50/#52).
     * Tries the full {@code lang_country} form first (e.g. {@code pt_br}, {@code zh_hk}),
     * then the bare language, then falls back to the configured default language.
     * Missing keys inside a resolved language fall back to the configured default
     * language first, then to English per key.
     *
     * @param clientLocale locale reported by the client, may be {@code null}
     * @return supported language code, never {@code null}
     */
    public String resolvePlayerLanguage(@javax.annotation.Nullable Locale clientLocale) {
        return snapshot.resolvePlayerLanguage(clientLocale);
    }

    /**
     * Resolves a player-facing message for the given client locale — the per-player entry
     * point for client-language detection. A {@code null} locale (or an unsupported one)
     * falls back to the configured default language; a key missing from the requested
     * translation falls back to the configured default language, then to English.
     */
    public Component componentForLocale(@javax.annotation.Nullable Locale clientLocale,
                                        String key, NamedTextColor fallbackColor, Object... args) {
        LanguageGeneration current = snapshot;
        String language = current.resolvePlayerLanguage(clientLocale);
        if (language.equals(current.language())) {
            return component(key, fallbackColor, args);
        }
        String resolvedKey = resolveMessageKey(key);
        String text = current.getForPlayerLanguage(language, resolvedKey,
                MessageFormatting.protectArguments(args));
        return MessageFormatting.restoreArguments(
                MessageFormatting.parseWithColors(text, fallbackColor));
    }

    /**
     * Resolves the raw localized text for a player's client locale. Uses exactly the same
     * language resolution and per-key fallback hierarchy as {@link #componentForLocale} —
     * requested player language, then the configured server language, then English — but
     * returns the formatted string so callers can layer nested placeholders without
     * round-tripping through a Component serializer.
     *
     * @param clientLocale locale reported by the client, may be {@code null}
     * @param key message key
     * @param args MessageFormat arguments
     * @return localized, formatted text; {@code "Missing: <key>"} when no language has it
     */
    public String getForLocale(@javax.annotation.Nullable Locale clientLocale,
                               String key, Object... args) {
        String resolvedKey = resolveMessageKey(key);
        LanguageGeneration current = snapshot;
        String language = current.resolvePlayerLanguage(clientLocale);
        if (language.equals(current.language())) {
            return get(resolvedKey, args);
        }
        return current.getForPlayerLanguage(language, resolvedKey, args);
    }

    /** Renders already-resolved text; prefer {@link #component} when arguments are still available. */
    public Component componentFromResolvedText(String resolvedText, NamedTextColor fallbackColor) {
        return MessageFormatting.parseWithColors(resolvedText, fallbackColor);
    }

    /** Gets a formatted message for a specific language, falling back to English then the key. */
    public String getForLanguage(String language, String key, Object... args) {
        String resolvedKey = resolveMessageKey(key);
        Properties messages = loadMessages(language);
        String message = messages.getProperty(resolvedKey);

        if (message == null) {
            logger.debug("Message key '{}' not found for language '{}', falling back to English",
                    resolvedKey, language);
            // Fallback to English if key not found in current language
            if (!"en".equals(language)) {
                Properties englishMessages = loadMessages("en");
                message = englishMessages.getProperty(resolvedKey);
            }

            // If still not found, return the key itself
            if (message == null) {
                logger.warn("Message key '{}' not found in any language file", resolvedKey);
                message = resolvedKey;
            }
        }

        // Format message with arguments if provided
        return MessageFormatting.format(logger, message, resolvedKey, args);
    }

    private static String resolveMessageKey(String key) {
        return DEPRECATED_KEY_ALIASES.getOrDefault(key, key);
    }

    /**
     * Checks if a language is supported.
     * For external file mode: bundled languages are always supported (served from the JAR
     * when their external file is absent), and custom languages are supported when their
     * file exists. For legacy JAR mode: checks if the bundled resource exists.
     *
     * @param language Language code to check
     * @return true if supported
     */
    public boolean isLanguageSupported(String language) {
        return snapshot.isSupportedLanguage(language);
    }

    /** Gets the built-in language codes; custom languages are added via lang/messages_*.properties. */
    public String[] getSupportedLanguages() {
        return BuiltInLanguages.codes();
    }

    /** Clears the JVM-wide caches; also called while the reload lock is held. */
    private void clearStaticCaches() {
        int sizeBefore = messageCache.size();
        messageCache.clear();
        MessageFormatting.clearPatternCache();
        if (sizeBefore > 0) {
            logger.info("Message cache cleared ({} entries removed)", sizeBefore);
        }
    }

    /**
     * Loads messages for a specific language from properties file.
     * Uses caching to avoid repeated file reads.
     *
     * @param language Language code
     * @return Properties containing messages
     */
    private Properties loadMessages(String language) {
        return messageCache.computeIfAbsent(language, this::loadMessagesFromFile);
    }

    /**
     * Loads messages from file system.
     *
     * @param language Language code
     * @return Properties containing messages
     */
    private Properties loadMessagesFromFile(String language) {
        Properties properties = new Properties();
        String fileName = "lang/messages_" + language + ".properties";

        try (InputStream inputStream = getClass().getClassLoader().getResourceAsStream(fileName)) {
            if (inputStream != null) {
                properties.load(new java.io.InputStreamReader(inputStream, java.nio.charset.StandardCharsets.UTF_8));
                logger.debug("Loaded {} messages from file: {}", properties.size(), fileName);
            } else {
                logger.error("Could not find language file: {}", fileName);
            }
        } catch (IOException e) {
            logger.error("Error loading language file: {}", fileName, e);
        }

        return properties;
    }
}
