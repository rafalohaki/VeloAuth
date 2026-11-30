package net.rafalohaki.veloauth.i18n;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import java.util.PropertyResourceBundle;
import java.util.ResourceBundle;
import java.util.regex.Pattern;

/**
 * Manages external language files for VeloAuth.
 * Handles initialization, loading, and validation of language files from the filesystem.
 */
public final class LanguageFileManager {
    
    private static final Logger logger = LoggerFactory.getLogger(LanguageFileManager.class);
    private static final String MESSAGES_PREFIX = "messages_";
    private static final String PROPERTIES_SUFFIX = ".properties";
    // Internal resource path within the JAR, not an external URI
    @SuppressWarnings("java:S1075")
    private static final String LANG_RESOURCE_PATH = "/lang/";
    private static final Pattern VALID_LANGUAGE_CODE = Pattern.compile("^[a-zA-Z0-9_-]+$");

    private final Path langDirectory;
    private final LanguageFileMaintenance maintenance;
    
    /**
     * Creates a new LanguageFileManager.
     *
     * @param dataDirectory The plugin's data directory (plugins/veloauth/)
     */
    public LanguageFileManager(Path dataDirectory) {
        this(dataDirectory, LanguageFileUpdater::publishAtomically);
    }

    LanguageFileManager(Path dataDirectory, LanguageFileUpdater.Publisher publisher) {
        this.langDirectory = dataDirectory.resolve("lang");
        this.maintenance = new LanguageFileMaintenance(langDirectory,
                Objects.requireNonNull(publisher, "publisher must not be null"), logger);
    }
    
    /**
     * Initializes the language file system.
     * <p>
     * First run (the lang directory does not exist yet): creates the directory and extracts
     * every bundled template so operators have a starting point for translations.
     * <p>
     * Subsequent runs: the existing directory is operator-owned. Bundled files that were
     * deliberately removed are <em>not</em> recreated; files that remain on disk still receive
     * the documented missing-key and stock-default migration. Missing translations are served
     * from the JAR by {@link #loadLanguageBundle(String)} without writing anything.
     *
     * @throws IOException if the lang directory cannot be created
     */
    public void initializeLanguageFiles() throws IOException {
        maintenance.initializeLanguageFiles();
    }
    
    private static void validateLanguageCode(String language) {
        if (language == null || !VALID_LANGUAGE_CODE.matcher(language).matches()) {
            throw new IllegalArgumentException("Invalid language code: must be alphanumeric/underscore/hyphen");
        }
    }

    /**
     * Pure existence check: does {@code messages_<language>.properties} already live on disk?
     * <p>
     * Unlike {@link #loadLanguageBundle(String)}, this method never creates or copies files.
     * Used by {@code Messages.isLanguageSupported} so a typo in the {@code language} config key
     * (e.g. {@code pll} instead of {@code pl}) does not silently spawn a custom language file.
     */
    public boolean fileExists(String language) {
        if (language == null || language.isBlank()) {
            return false;
        }
        try {
            validateLanguageCode(language);
        } catch (IllegalArgumentException _) {
            return false;
        }
        String filename = MESSAGES_PREFIX + language.toLowerCase(java.util.Locale.ROOT) + PROPERTIES_SUFFIX;
        Path candidate = langDirectory.resolve(filename).normalize();
        if (!candidate.startsWith(langDirectory.normalize())) {
            return false;
        }
        return Files.exists(candidate);
    }

    /**
     * Loads a language bundle, preferring an operator-supplied external file.
     * <p>
     * When no external file exists, bundled languages are read directly from the JAR and
     * unknown languages fall back to English. Neither path writes to disk: only
     * {@link #initializeLanguageFiles()} creates templates, and only when it creates the
     * lang directory.
     * <p>
     * Existing non-English external files still receive the documented missing-key backfill
     * from the external English file. Player-facing lazy loads use the non-backfill overload
     * so missing keys can be resolved in memory against the configured server language before
     * English.
     *
     * @param language The language code (e.g., "en", "pl")
     * @return ResourceBundle containing the language strings
     * @throws IOException if the language file cannot be loaded
     */
    public ResourceBundle loadLanguageBundle(String language) throws IOException {
        return loadLanguageBundle(language, true);
    }

    /**
     * Loads a language bundle, optionally skipping the external English backfill.
     *
     * @param language              language code
     * @param backfillMissingEnglish whether existing non-English files should receive
     *                               missing English keys on disk
     * @return loaded bundle
     * @throws IOException if the language file cannot be loaded
     */
    ResourceBundle loadLanguageBundle(String language, boolean backfillMissingEnglish) throws IOException {
        validateLanguageCode(language);
        String normalizedLanguage = language.toLowerCase(java.util.Locale.ROOT);
        String filename = BuiltInLanguages.fileNameFor(normalizedLanguage);
        Path languageFile = langDirectory.resolve(filename).normalize();
        if (!languageFile.startsWith(langDirectory.normalize())) {
            throw new IllegalArgumentException("Invalid language code: path traversal detected");
        }

        logger.debug("Loading language: {}", normalizedLanguage);
        logger.debug("Looking for external file: {}", languageFile.toAbsolutePath());
        logger.debug("External file exists: {}", Files.exists(languageFile));

        if (Files.exists(languageFile)) {
            logger.debug("Language file already exists, using: {}", languageFile.getFileName());
            if (backfillMissingEnglish && !BuiltInLanguages.englishCode().equals(normalizedLanguage)) {
                maintenance.fillMissingKeysFromEnglish(normalizedLanguage);
            }
            ResourceBundle bundle = loadExternalBundle(languageFile);
            if (logger.isDebugEnabled()) {
                logger.debug("Loaded EXTERNAL language file: {} ({} keys)",
                        languageFile.toAbsolutePath(), bundle.keySet().size());
            }
            return bundle;
        }

        ResourceBundle bundled = loadBundledBundle(normalizedLanguage);
        if (bundled != null) {
            logger.debug("Loaded bundled language '{}' directly from JAR (no external file)",
                    normalizedLanguage);
            return bundled;
        }

        logger.warn("Language file not found: {}, falling back to English", filename);
        return loadEnglishFallbackBundle();
    }

    private static ResourceBundle loadExternalBundle(Path languageFile) throws IOException {
        try (InputStream is = Files.newInputStream(languageFile);
             InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
            return new PropertyResourceBundle(reader);
        }
    }

    @javax.annotation.Nullable
    private ResourceBundle loadBundledBundle(String language) throws IOException {
        try (InputStream is = getClass().getResourceAsStream(
                LANG_RESOURCE_PATH + BuiltInLanguages.fileNameFor(language))) {
            if (is == null) {
                return null;
            }
            try (InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
                return new PropertyResourceBundle(reader);
            }
        }
    }

    private ResourceBundle loadEnglishFallbackBundle() throws IOException {
        Path englishFile = langDirectory.resolve(BuiltInLanguages.englishFileName());
        if (Files.exists(englishFile)) {
            return loadExternalBundle(englishFile);
        }

        ResourceBundle bundledEnglish = loadBundledBundle(BuiltInLanguages.englishCode());
        if (bundledEnglish != null) {
            logger.debug("Using bundled English fallback (no external English file)");
            return bundledEnglish;
        }

        throw new IOException("English fallback language file not found at: " + englishFile);
    }

    /**
     * Escapes a .properties value per Java {@link java.util.Properties#store} rules:
     * backslash, control characters, and a leading space. Internal whitespace, {@code =},
     * {@code :}, {@code #}, {@code !} are valid in values without escaping (only the first
     * non-whitespace character determines key/value separation, which is the {@code =} we write).
     */
    static String escapePropertyValue(String value) {
        return escapeProperty(value, false);
    }

    /**
     * Escapes a .properties key. Keys disallow unescaped {@code =}, {@code :}, {@code #},
     * {@code !}, whitespace, and backslash. VeloAuth keys are ASCII dotted identifiers,
     * but this guards against future renames into more exotic shapes.
     */
    static String escapePropertyKey(String key) {
        return escapeProperty(key, true);
    }

    private static String escapeProperty(String input, boolean key) {
        if (input == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(input.length() + 4);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            String controlEscape = controlEscape(c);
            if (controlEscape != null) {
                sb.append(controlEscape);
            } else if (isDelimiterForKey(c, i, key)) {
                sb.append('\\').append(c);
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static boolean isDelimiterForKey(char c, int index, boolean key) {
        return key ? isKeyDelimiter(c) : c == ' ' && index == 0;
    }

    private static String controlEscape(char c) {
        return switch (c) {
            case '\\' -> "\\\\";
            case '\n' -> "\\n";
            case '\r' -> "\\r";
            case '\t' -> "\\t";
            case '\f' -> "\\f";
            default -> null;
        };
    }

    private static boolean isKeyDelimiter(char c) {
        return c == ' ' || c == '=' || c == ':' || c == '#' || c == '!';
    }

}
