package net.rafalohaki.veloauth;

import java.io.IOException;
import java.util.Set;

/** Reloads the configuration and language files, reporting restart-only edits. */
final class VeloAuthReload {

    private VeloAuthReload() {
    }

    static boolean reload(VeloAuth plugin) {
        try {
            if (plugin.logger.isInfoEnabled()) {
                plugin.logger.info(plugin.messages.get("config.reloading"));
            }

            boolean configReloaded = plugin.settings.load();
            boolean languageReloaded = reloadLanguageFiles(plugin);

            if (!configReloaded) {
                if (plugin.logger.isErrorEnabled()) {
                    plugin.logger.error(plugin.messages.get("config.reload_failed"));
                }
                return false;
            }

            logReloadSuccess(plugin);
            // Return true only if both succeeded.
            return languageReloaded;
        } catch (IllegalStateException | IllegalArgumentException e) {
            // IllegalArgumentException can leak out if validation paths added in the future
            // forget to be caught inside Settings.load(); IllegalStateException covers init-order races.
            if (plugin.logger.isErrorEnabled()) {
                plugin.logger.error("Configuration reload failed: {}", e.getMessage(), e);
            }
            return false;
        }
    }

    private static boolean reloadLanguageFiles(VeloAuth plugin) {
        try {
            String newLanguage = plugin.settings.getLanguage();
            plugin.messages.reloadWithLanguage(newLanguage);
            plugin.logger.info("Language files reloaded successfully (language: {})",
                    plugin.messages.getCurrentLanguage());
            return true;
        } catch (IOException e) {
            plugin.logger.error("Failed to reload language files", e);
            return false;
        }
    }

    private static void logReloadSuccess(VeloAuth plugin) {
        if (plugin.logger.isInfoEnabled()) {
            plugin.logger.info(plugin.messages.get("config.reloaded_success"));
        }
        Set<String> pendingRestartChanges = plugin.settings.getPendingRestartChanges();
        if (!pendingRestartChanges.isEmpty() && plugin.logger.isWarnEnabled()) {
            plugin.logger.warn("Valid configuration changes pending a full restart: {}",
                    String.join(", ", pendingRestartChanges));
        }
        plugin.logStartupInfo(0);
    }
}
