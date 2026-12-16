package net.rafalohaki.veloauth.update;

import org.slf4j.Logger;

import java.io.IOException;
import java.time.Duration;
import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * Runs the read-only Modrinth release check after the plugin has initialized.
 *
 * <p>The first check runs after {@value #INITIAL_DELAY_SECONDS} seconds. Every later check is
 * scheduled the configured number of hours after the previous attempt completes, so a slow
 * request can never overlap the next one; an interval of {@code 0} performs the startup check
 * only. The check runs on a single virtual-thread scheduler, never on a Velocity event thread.
 * {@link #shutdown()} cancels the pending check, interrupts a running one, and prevents any
 * observer notification or newer-release warning after the shutdown fence. An observer failure
 * is debug-logged and never interrupts later checks.
 */
public final class UpdateCheckService {

    static final long INITIAL_DELAY_SECONDS = 60;
    static final Duration INITIAL_DELAY = Duration.ofSeconds(INITIAL_DELAY_SECONDS);
    private static final long SHUTDOWN_TIMEOUT_SECONDS = 5;
    private static final String FAILURE_LOG = "VeloAuth Modrinth update check failed ({})";
    private static final String NEWER_RELEASE_LOG =
            "A newer VeloAuth release is available: {} (installed {}). Download: {}";

    /**
     * Blocking lookup of the newest published release; invoked off the event thread.
     *
     * @return the newest published release, never {@code null}; empty when there is no
     *         release to compare
     */
    @FunctionalInterface
    public interface ReleaseFetcher {
        Optional<ModrinthVersionClient.Release> fetch(String installedVersion)
                throws IOException, InterruptedException;
    }

    private final String installedVersion;
    private final Logger logger;
    private final ReleaseFetcher fetcher;
    private final Consumer<ModrinthVersionClient.Release> releaseObserver;
    private final ScheduledExecutorService scheduler;
    private final Duration initialDelay;
    private final ReentrantLock lifecycleLock = new ReentrantLock();
    private final Set<String> announcedVersions = new HashSet<>();

    private int intervalHours;
    private boolean started;
    private boolean stopped;
    private ScheduledFuture<?> pendingCheck;

    /**
     * Creates the production checker backed by its own single virtual-thread scheduler.
     *
     * @param installedVersion plain installed plugin version
     * @param logger operator log
     * @param fetcher blocking release lookup
     * @param releaseObserver receives every successful comparison, at most once per check
     */
    public UpdateCheckService(String installedVersion, Logger logger,
                              ReleaseFetcher fetcher,
                              Consumer<ModrinthVersionClient.Release> releaseObserver) {
        this(installedVersion, logger, fetcher, releaseObserver,
                newVirtualThreadScheduler(), INITIAL_DELAY);
    }

    UpdateCheckService(String installedVersion, Logger logger,
                       ReleaseFetcher fetcher,
                       Consumer<ModrinthVersionClient.Release> releaseObserver,
                       ScheduledExecutorService scheduler, Duration initialDelay) {
        this.installedVersion = Objects.requireNonNull(installedVersion, "installedVersion");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.releaseObserver = Objects.requireNonNull(releaseObserver, "releaseObserver");
        this.scheduler = Objects.requireNonNull(scheduler, "scheduler");
        this.initialDelay = Objects.requireNonNull(initialDelay, "initialDelay");
    }

    /**
     * Schedules the first check after the startup delay.
     *
     * @param checkIntervalHours hours between completed checks; {@code 0} checks only once
     */
    public void start(int checkIntervalHours) {
        lifecycleLock.lock();
        try {
            if (started || stopped) {
                return;
            }
            started = true;
            intervalHours = Math.max(0, checkIntervalHours);
        } finally {
            lifecycleLock.unlock();
        }
        scheduleCheck(initialDelay);
    }

    /** Stops the checker and discards any result that has not been observed yet. */
    public void shutdown() {
        ScheduledFuture<?> pending;
        lifecycleLock.lock();
        try {
            if (stopped) {
                return;
            }
            stopped = true;
            pending = pendingCheck;
            pendingCheck = null;
        } finally {
            lifecycleLock.unlock();
        }

        if (pending != null) {
            pending.cancel(true);
        }
        scheduler.shutdownNow();
        awaitSchedulerTermination();
    }

    private void awaitSchedulerTermination() {
        try {
            if (!scheduler.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                logger.debug("VeloAuth update checker did not stop within {} seconds",
                        SHUTDOWN_TIMEOUT_SECONDS);
            }
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
            logger.debug("Interrupted while stopping the VeloAuth update checker");
        }
    }

    private void scheduleCheck(Duration delay) {
        ScheduledFuture<?> scheduled;
        try {
            scheduled = scheduler.schedule(this::runScheduledCheck,
                    delay.toMillis(), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException _) {
            // The scheduler is already shutting down; shutdown() owns the remaining cleanup.
            return;
        }

        boolean cancelImmediately;
        lifecycleLock.lock();
        try {
            cancelImmediately = stopped;
            if (!cancelImmediately) {
                pendingCheck = scheduled;
            }
        } finally {
            lifecycleLock.unlock();
        }
        if (cancelImmediately) {
            scheduled.cancel(true);
        }
    }

    private void runScheduledCheck() {
        lifecycleLock.lock();
        try {
            if (stopped) {
                return;
            }
            pendingCheck = null;
        } finally {
            lifecycleLock.unlock();
        }

        try {
            checkForRelease();
        } finally {
            scheduleFollowingCheck();
        }
    }

    private void scheduleFollowingCheck() {
        int nextIntervalHours;
        lifecycleLock.lock();
        try {
            if (stopped || intervalHours <= 0) {
                return;
            }
            nextIntervalHours = intervalHours;
        } finally {
            lifecycleLock.unlock();
        }
        scheduleCheck(Duration.ofHours(nextIntervalHours));
    }

    private void checkForRelease() {
        Optional<ModrinthVersionClient.Release> fetched;
        try {
            fetched = fetcher.fetch(installedVersion);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            logger.debug(FAILURE_LOG, exception.getClass().getSimpleName());
            return;
        } catch (IOException | RuntimeException exception) {
            logger.debug(FAILURE_LOG, exception.getClass().getSimpleName());
            return;
        }

        if (fetched.isEmpty()) {
            return;
        }
        publish(fetched.get());
    }

    private void publish(ModrinthVersionClient.Release release) {
        lifecycleLock.lock();
        try {
            if (stopped) {
                return;
            }
            try {
                releaseObserver.accept(release);
            } catch (RuntimeException exception) {
                logger.debug("VeloAuth release observer failed ({})",
                        exception.getClass().getSimpleName());
            }
            if (release.updateAvailable() && announcedVersions.add(release.latestVersion())) {
                logger.warn(NEWER_RELEASE_LOG, release.latestVersion(), installedVersion,
                        ModrinthVersionClient.PROJECT_URL);
            }
        } finally {
            lifecycleLock.unlock();
        }
    }

    private static ScheduledExecutorService newVirtualThreadScheduler() {
        return Executors.newSingleThreadScheduledExecutor(
                Thread.ofVirtual().name("VeloAuth-UpdateCheck").factory());
    }
}
