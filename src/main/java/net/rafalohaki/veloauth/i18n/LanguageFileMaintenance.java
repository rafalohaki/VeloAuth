package net.rafalohaki.veloauth.i18n;

import org.slf4j.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;

/**
 * Keeps external language files in sync with bundled templates: first-run extraction,
 * missing-key backfill, and stock-value migrations. An up-to-date file is never rewritten.
 */
final class LanguageFileMaintenance {

    private static final String MESSAGES_PREFIX = "messages_";
    private static final String PROPERTIES_SUFFIX = ".properties";
    // Internal resource path within the JAR, not an external URI
    @SuppressWarnings("java:S1075")
    private static final String LANG_RESOURCE_PATH = "/lang/";

    private static final String QR_WARNING_KEY = "2fa.qr.warning";
    private static final String REPORT_GENERATING_KEY = "admin.report.generating";
    private static final String REPORT_WARNING_KEY = "admin.report.warning";

    private static final List<LanguageFileUpdater.StockMigration> COMMON_STOCK_MIGRATIONS = List.of(
            new LanguageFileUpdater.StockMigration(
                    QR_WARNING_KEY,
                    "§cWarning: §7secret is shown below. Anyone who can read your chat history can copy it.",
                    "§eFor security, an enrolled 2FA secret cannot be shown again. "
                            + "Run §f/2fa disable <code>§e, then §f/2fa setup §eto enroll a new device."),
            new LanguageFileUpdater.StockMigration(
                    REPORT_GENERATING_KEY,
                    "§eGenerating diagnostic report... (config + logs will be uploaded to mclo.gs)",
                    "§eGenerating diagnostic report... (redacted config and explicitly enabled logs "
                            + "will be uploaded to mclo.gs)"),
            new LanguageFileUpdater.StockMigration(
                    REPORT_WARNING_KEY,
                    "§eThe report contains redacted config and recent logs. The link is public \\u2014 "
                            + "share it only with trusted parties.",
                    "§eThe report contains redacted config and may contain logs when enabled. "
                            + "The link is public \\u2014 share it only with trusted parties."));

    private static final List<LanguageFileUpdater.StockMigration> POLISH_STOCK_MIGRATIONS = List.of(
            new LanguageFileUpdater.StockMigration(
                    QR_WARNING_KEY,
                    "§cUwaga: §7sekret jest wyświetlony poniżej. Każdy kto przeczyta historię chatu może go skopiować.",
                    "§eZe względów bezpieczeństwa zapisanego sekretu 2FA nie można ponownie wyświetlić. "
                            + "Użyj §f/2fa disable <kod>§e, a następnie §f/2fa setup§e, "
                            + "aby dodać nowe urządzenie."),
            new LanguageFileUpdater.StockMigration(
                    REPORT_GENERATING_KEY,
                    "§eGenerowanie raportu diagnostycznego... (config + logi zostaną wysłane do mclo.gs)",
                    "§eGenerowanie raportu diagnostycznego... (zredagowany config i jawnie włączone logi "
                            + "zostaną wysłane do mclo.gs)"),
            new LanguageFileUpdater.StockMigration(
                    REPORT_WARNING_KEY,
                    "§eRaport zawiera zredagowany config i ostatnie logi. Link jest publiczny \\u2014 "
                            + "udostępnij go tylko zaufanym osobom.",
                    "§eRaport zawiera zredagowany config i może zawierać logi, jeśli je włączono. "
                            + "Link jest publiczny \\u2014 udostępnij go tylko zaufanym osobom."));

    private final Path langDirectory;
    private final LanguageFileUpdater.Publisher publisher;
    private final Logger logger;

    LanguageFileMaintenance(Path langDirectory, LanguageFileUpdater.Publisher publisher,
                            Logger logger) {
        this.langDirectory = langDirectory;
        this.publisher = publisher;
        this.logger = logger;
    }

    /** First run extracts every template; later runs merge updates into files still on disk. */
    void initializeLanguageFiles() throws IOException {
        if (!Files.exists(langDirectory)) {
            Files.createDirectories(langDirectory);
            logger.info("Created language directory: {}", langDirectory);
            for (String fileName : BuiltInLanguages.fileNames()) {
                copyBundledTemplate(fileName);
            }
            return;
        }

        for (String fileName : BuiltInLanguages.fileNames()) {
            Path targetFile = langDirectory.resolve(fileName);
            if (Files.exists(targetFile)) {
                try {
                    mergeLanguageFile(fileName, targetFile);
                } catch (IOException e) {
                    logger.warn("Could not merge language file {}: {}", fileName, e.getMessage());
                }
            }
        }
    }

    /**
     * Copies a bundled template on first run; if the operator's file already exists it merges
     * the documented updates instead.
     */
    private void copyBundledTemplate(String filename) {
        Path targetFile = langDirectory.resolve(filename);
        try {
            if (Files.exists(targetFile)) {
                mergeLanguageFile(filename, targetFile);
            } else {
                copyFromJar(filename, targetFile);
            }
        } catch (IOException e) {
            logger.warn("Could not copy/merge language file {}: {}", filename, e.getMessage());
        }
    }

    /** Opens a bundled file, logging the caller-specific diagnostic when it is absent. */
    private InputStream openBundledLanguageFile(String filename, boolean required) {
        InputStream stream = getClass().getResourceAsStream(LANG_RESOURCE_PATH + filename);
        if (stream == null) {
            if (required) {
                logger.error("Default language file not found in JAR: {}", filename);
            } else {
                logger.warn("Cannot merge - JAR language file not found: {}", filename);
            }
        }
        return stream;
    }

    /**
     * Copies a language file from JAR to target path.
     */
    private void copyFromJar(String filename, Path targetFile) throws IOException {
        try (InputStream is = openBundledLanguageFile(filename, true)) {
            if (is == null) {
                return;
            }
            Files.copy(is, targetFile);
            logger.debug("Copied default language file: {}", filename);
        }
    }

    /** Merges missing keys and stock migrations from the JAR into an existing external file. */
    private void mergeLanguageFile(String filename, Path targetFile) throws IOException {
        try (InputStream jarStream = openBundledLanguageFile(filename, false)) {
            if (jarStream == null) {
                return;
            }

            Properties jarProps = loadProperties(jarStream);
            List<LanguageFileUpdater.StockMigration> stockMigrations = stockMigrationsFor(filename);
            validateBundledStockDefaults(filename, jarProps, stockMigrations);
            LanguageFileUpdater.UpdateResult update = LanguageFileUpdater.update(
                    targetFile,
                    jarProps,
                    "# === Auto-added missing keys ===",
                    stockMigrations,
                    publisher);
            if (!update.published()) {
                logger.debug("Language file {} is up to date", filename);
                return;
            }

            logger.info("Updated {} stock values and added {} missing keys in {}",
                    update.migratedKeys().size(), update.missingKeys().size(), filename);
            if (logger.isDebugEnabled()) {
                logger.debug("Language update details for {}: stock={}, missing={}",
                        filename, update.migratedKeys(), update.missingKeys());
            }
        }
    }

    private static Properties loadProperties(InputStream stream) throws IOException {
        Properties props = new Properties();
        try (InputStreamReader reader = new InputStreamReader(stream, StandardCharsets.UTF_8)) {
            props.load(reader);
        }
        return props;
    }

    /** Fills missing keys in a custom translation from the English template. */
    void fillMissingKeysFromEnglish(String language) {
        Path englishFile = langDirectory.resolve(BuiltInLanguages.englishFileName());
        Path targetFile = langDirectory.resolve(MESSAGES_PREFIX + language + PROPERTIES_SUFFIX);

        if (!Files.exists(englishFile) || !Files.exists(targetFile)) {
            return;
        }

        try {
            Properties englishProps;
            try (InputStream enStream = Files.newInputStream(englishFile)) {
                englishProps = loadProperties(enStream);
            }
            LanguageFileUpdater.UpdateResult update = LanguageFileUpdater.update(
                    targetFile,
                    englishProps,
                    "# === Missing keys (English fallback - please translate) ===",
                    List.of(),
                    publisher);
            if (!update.published()) {
                return;
            }

            logger.info("Added {} missing keys to messages_{}.properties from English template (run with DEBUG to list them)",
                    update.missingKeys().size(), language);
            if (logger.isDebugEnabled()) {
                logger.debug("Added missing keys to messages_{}.properties: {}",
                        language, update.missingKeys());
            }
        } catch (IOException e) {
            logger.warn("Failed to fill missing keys for language {}: {}", language, e.getMessage());
        }
    }

    private static List<LanguageFileUpdater.StockMigration> stockMigrationsFor(String filename)
            throws IOException {
        if (!filename.startsWith(MESSAGES_PREFIX) || !filename.endsWith(PROPERTIES_SUFFIX)) {
            throw new IOException("Unexpected bundled language filename: " + filename);
        }
        String language = filename.substring(
                MESSAGES_PREFIX.length(), filename.length() - PROPERTIES_SUFFIX.length());
        if (!BuiltInLanguages.isBuiltIn(language)) {
            throw new IOException("Stock migration is restricted to built-in language files: " + filename);
        }
        return "pl".equals(language) ? POLISH_STOCK_MIGRATIONS : COMMON_STOCK_MIGRATIONS;
    }

    private static void validateBundledStockDefaults(
            String filename,
            Properties bundledProperties,
            List<LanguageFileUpdater.StockMigration> migrations) throws IOException {
        for (LanguageFileUpdater.StockMigration migration : migrations) {
            if (!migration.newValue().equals(bundledProperties.getProperty(migration.key()))) {
                throw new IOException("Bundled stock default drift for " + migration.key()
                        + " in " + filename);
            }
        }
    }
}
