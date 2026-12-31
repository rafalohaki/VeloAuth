package net.rafalohaki.veloauth;

import net.rafalohaki.veloauth.update.UpdateCheckService;
import net.rafalohaki.veloauth.util.VirtualThreadExecutorProvider;

import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Tears the plugin down in reverse startup order, with a forced cleanup on failure. */
final class VeloAuthShutdown {

    private static final long CLEANUP_SCHEDULER_SHUTDOWN_TIMEOUT_SECONDS = 5;

    private VeloAuthShutdown() {
    }

    static void shutdown(VeloAuth plugin) {
        if (!plugin.beginShutdown()) {
            return;
        }

        // Publish the terminal connection barrier before any fallible shutdown step or drain.
        plugin.getConnectionLifecycleRegistry().close();
        plugin.logger.info("🔴 Initialization flag set to FALSE - blocking all new player connections");

        try {
            plugin.logger.info("Initiating VeloAuth graceful shutdown...");

            // Started last during initialization, so stop it before the older components.
            shutdownUpdateChecker(plugin);
            plugin.shutdownMetricsSafely();
            unregisterListeners(plugin);

            if (plugin.logger.isDebugEnabled()) {
                plugin.logger.debug("Component shutdown in progress - pending operations handled internally");
            }

            shutdownComponentsInReverseOrder(plugin);

            plugin.logger.info("VeloAuth shutdown completed successfully");
        } catch (RuntimeException e) {
            // A failing component must not abort the sequence before Hikari, the cleanup
            // schedulers and the VT executor get closed — close them here as a last resort.
            plugin.logger.error("Error during graceful shutdown - forcing remaining components closed", e);
            plugin.getConnectionLifecycleRegistry().close();
            shutdownUpdateChecker(plugin);
            closeAuthServerProviderSafely(plugin);
            if (plugin.auditLogService != null) {
                try {
                    plugin.auditLogService.shutdown();
                } catch (RuntimeException auditEx) {
                    plugin.logger.error("AuditLogService shutdown failed during forced cleanup", auditEx);
                }
            }
            if (plugin.databaseManager != null) {
                try {
                    plugin.databaseManager.shutdown();
                } catch (RuntimeException dbEx) {
                    plugin.logger.error("DatabaseManager shutdown failed during forced cleanup", dbEx);
                }
            }
            VirtualThreadExecutorProvider.shutdown();
        }
    }

    private static void unregisterListeners(VeloAuth plugin) {
        if (plugin.authListener != null) {
            plugin.server.getEventManager().unregisterListener(plugin, plugin.authListener);
            plugin.logger.debug("AuthListener unregistered");
        }
        if (plugin.commandHandler != null) {
            plugin.commandHandler.unregisterCommands();
            plugin.commandHandler.shutdown();
            plugin.logger.debug("Commands unregistered");
        }
    }

    /** Components shut down in reverse initialization order; the DB pool and VT executor go last. */
    private static void shutdownComponentsInReverseOrder(VeloAuth plugin) {
        shutdownConnections(plugin);
        shutdownCleanupScheduler(plugin, plugin.premiumDbCleanupScheduler, "Premium DB cleanup scheduler");
        shutdownCleanupScheduler(plugin, plugin.auditLogCleanupScheduler, "Audit log cleanup scheduler");
        shutdownServices(plugin);
        shutdownStorage(plugin);
    }

    private static void shutdownUpdateChecker(VeloAuth plugin) {
        UpdateCheckService service = plugin.updateCheckService;
        if (service == null) {
            return;
        }
        try {
            service.shutdown();
            plugin.logger.debug("Modrinth update checker shut down");
        } catch (RuntimeException exception) {
            plugin.logger.warn("Modrinth update checker shutdown failed", exception);
        } finally {
            plugin.updateCheckService = null;
        }
    }

    private static void shutdownConnections(VeloAuth plugin) {
        if (plugin.sessionKeepAlive != null) {
            plugin.sessionKeepAlive.shutdown();
            plugin.logger.debug("SessionKeepAlive shut down");
        }
        if (plugin.authTimeoutScheduler != null) {
            plugin.authTimeoutScheduler.shutdown();
            plugin.logger.debug("AuthTimeoutScheduler shut down");
        }
        if (plugin.connectionManager != null) {
            plugin.connectionManager.shutdown();
            plugin.logger.debug("ConnectionManager shut down");
        }
        closeAuthServerProviderSafely(plugin);
    }

    private static void shutdownServices(VeloAuth plugin) {
        if (plugin.premiumResolverService != null) {
            plugin.premiumResolverService.shutdown();
            plugin.logger.debug("PremiumResolverService shut down");
        }
        if (plugin.premiumResolverAlertService != null) {
            plugin.premiumResolverAlertService.close();
            plugin.logger.debug("PremiumResolverAlertService shut down");
        }
        if (plugin.authCache != null) {
            plugin.authCache.shutdown();
            plugin.logger.debug("AuthCache shut down");
        }
        if (plugin.auditLogService != null) {
            plugin.auditLogService.shutdown();
            plugin.logger.debug("AuditLogService shut down");
        }
    }

    private static void shutdownStorage(VeloAuth plugin) {
        if (plugin.databaseManager != null) {
            plugin.databaseManager.shutdown();
            plugin.logger.debug("DatabaseManager shut down");
        }
        VirtualThreadExecutorProvider.shutdown();
        plugin.logger.debug("VirtualThreadExecutorProvider shut down");
    }

    private static void closeAuthServerProviderSafely(VeloAuth plugin) {
        if (plugin.authServerProvider == null) {
            return;
        }
        try {
            plugin.authServerProvider.close();
            plugin.logger.debug("AuthServerProvider shut down");
        } catch (RuntimeException exception) {
            plugin.logger.error("AuthServerProvider shutdown failed", exception);
        }
    }

    private static void shutdownCleanupScheduler(
            VeloAuth plugin, ScheduledExecutorService scheduler, String schedulerName) {
        if (scheduler == null) {
            return;
        }

        scheduler.shutdown();
        try {
            if (!scheduler.awaitTermination(CLEANUP_SCHEDULER_SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                plugin.logger.warn("{} did not stop in time - forcing shutdown", schedulerName);
                scheduler.shutdownNow();
                if (!scheduler.awaitTermination(CLEANUP_SCHEDULER_SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                    plugin.logger.warn("{} still running after forced shutdown", schedulerName);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            scheduler.shutdownNow();
            plugin.logger.warn("Interrupted while stopping {}", schedulerName, e);
        }

        plugin.logger.debug("{} shut down", schedulerName);
    }
}
