package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.scheduler.ScheduledTask;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import org.slf4j.Logger;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Keeps the login of connected players from expiring while they stay on a game server.
 * <p>
 * The proxy sees only chat, commands and server switches, so somebody who builds or stands AFK
 * looks inactive. Once the cached login expires, chat and commands are blocked and
 * {@code /login} does not work outside the auth server, which leaves reconnecting as the only
 * way out. The refresh reads existing entries and never creates one, so a revoked login stays
 * revoked; a disconnect still ends it immediately.
 */
public final class SessionKeepAlive {

    private static final long MIN_INTERVAL_SECONDS = 20;
    private static final long MAX_INTERVAL_SECONDS = 300;
    /** A third of the shortest timeout: one missed run cannot let a login expire. */
    private static final long SECONDS_PER_TIMEOUT_MINUTE = 20;

    private final VeloAuth plugin;
    private final AuthCache authCache;
    private final ConnectionManager connectionManager;
    private final Logger logger;
    private final ReentrantLock lifecycleLock = new ReentrantLock();
    private ScheduledTask task;
    private boolean closed;

    public SessionKeepAlive(VeloAuth plugin, AuthCache authCache, ConnectionManager connectionManager) {
        this.plugin = plugin;
        this.authCache = authCache;
        this.connectionManager = connectionManager;
        this.logger = plugin.getLogger();
    }

    /** Starts the repeating refresh; does nothing when it already runs or was shut down. */
    public void start(int cacheTtlMinutes, int sessionTimeoutMinutes) {
        long interval = intervalSeconds(cacheTtlMinutes, sessionTimeoutMinutes);
        lifecycleLock.lock();
        try {
            if (closed || task != null) {
                return;
            }
            task = plugin.getServer().getScheduler()
                    .buildTask(plugin, this::refreshConnectedPlayers)
                    .delay(interval, TimeUnit.SECONDS)
                    .repeat(interval, TimeUnit.SECONDS)
                    .schedule();
        } finally {
            lifecycleLock.unlock();
        }
    }

    /** Both caches treat a timeout below one minute as at least one minute. */
    static long intervalSeconds(int cacheTtlMinutes, int sessionTimeoutMinutes) {
        long ttl = Math.max(1, cacheTtlMinutes);
        long shortest = sessionTimeoutMinutes > 0 ? Math.min(ttl, sessionTimeoutMinutes) : ttl;
        return Math.clamp(shortest * SECONDS_PER_TIMEOUT_MINUTE,
                MIN_INTERVAL_SECONDS, MAX_INTERVAL_SECONDS);
    }

    void refreshConnectedPlayers() {
        for (Player player : plugin.getServer().getAllPlayers()) {
            try {
                refresh(player);
            } catch (RuntimeException e) {
                // A connection closing right now must not stop the refresh for everybody else.
                logger.debug("Could not refresh the login of a connected player", e);
            }
        }
    }

    private void refresh(Player player) {
        if (player.isOnlineMode() || !player.isActive() || connectionManager.isPlayerOnAuthServer(player)) {
            return;
        }
        String ip = PlayerAddressUtils.getPlayerIp(player);
        if (authCache.isPlayerAuthorized(player.getUniqueId(), ip)) {
            authCache.hasActiveSession(player.getUniqueId(), player.getUsername(), ip);
        }
    }

    public void shutdown() {
        lifecycleLock.lock();
        try {
            closed = true;
            if (task != null) {
                task.cancel();
                task = null;
            }
        } finally {
            lifecycleLock.unlock();
        }
    }
}
