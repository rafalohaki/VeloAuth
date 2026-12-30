package net.rafalohaki.veloauth.audit;

import net.rafalohaki.veloauth.database.AuditLogDao;
import net.rafalohaki.veloauth.model.AuditLogEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Bounded async audit log writer. Hot path callers (login, register, 2FA verify)
 * call {@link #save} and return immediately without blocking or spawning unbounded threads.
 *
 * <p>A single daemon writer thread drains a fixed-capacity queue so audit spikes during
 * connection floods cannot exhaust the shared database connection pool.
 */
public class AuditLogService {

    private static final Marker AUDIT_MARKER = MarkerFactory.getMarker("AUDIT");
    private static final Logger logger = LoggerFactory.getLogger(AuditLogService.class);
    private static final int MAX_DETAILS_LENGTH = 512;
    private static final int MAX_QUEUE_CAPACITY = 4096;
    private static final long DROP_WARNING_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(30);
    private static final long SHUTDOWN_JOIN_MILLIS = 5000L;
    private static final long POLL_TIMEOUT_MILLIS = 200L;

    private final AuditLogDao dao;
    private final boolean enabled;
    private final int queueCapacity;
    private final BlockingQueue<AuditLogEntry> queue;
    private final ReentrantLock lifecycleLock = new ReentrantLock();
    private final AtomicBoolean shutdownRequested = new AtomicBoolean();
    private final AtomicLong droppedEvents = new AtomicLong();
    private final AtomicLong lastDropWarningNanos =
            new AtomicLong(System.nanoTime() - DROP_WARNING_INTERVAL_NANOS);
    /** Guarded by {@link #lifecycleLock}. */
    private Thread writerThread;

    public AuditLogService(AuditLogDao dao, boolean enabled) {
        this(dao, enabled, MAX_QUEUE_CAPACITY);
    }

    AuditLogService(AuditLogDao dao, boolean enabled, int queueCapacity) {
        if (queueCapacity <= 0) {
            throw new IllegalArgumentException("queueCapacity must be positive");
        }
        this.dao = dao;
        this.enabled = enabled;
        this.queueCapacity = queueCapacity;
        this.queue = new ArrayBlockingQueue<>(queueCapacity);
    }

    public boolean isEnabled() {
        return enabled && dao != null;
    }

    /**
     * Enqueues an audit row for async write. Returns immediately; drops with rate-limited
     * warning when the bounded queue is full so callers and the DB pool are never starved.
     */
    public void save(AuditEventType eventType, String playerLowercase, String ip, String details) {
        if (!isEnabled() || eventType == null) {
            return;
        }
        AuditLogEntry entry = new AuditLogEntry(
                eventType.storageValue(),
                normalizeNick(playerLowercase),
                ip,
                System.currentTimeMillis(),
                truncate(details)
        );
        if (!enqueue(entry)) {
            long dropped = droppedEvents.incrementAndGet();
            logDropIfDue(dropped, eventType);
        }
    }

    /**
     * Adds the entry under the same lock as {@link #shutdown()}, so the writer still sees every
     * accepted entry before it stops. Events after shutdown are ignored.
     *
     * @return {@code false} when the queue is full
     */
    private boolean enqueue(AuditLogEntry entry) {
        lifecycleLock.lock();
        try {
            if (shutdownRequested.get()) {
                return true;
            }
            startWriterIfNeeded();
            return queue.offer(entry);
        } finally {
            lifecycleLock.unlock();
        }
    }

    /**
     * Convenience overload — no details.
     */
    public void save(AuditEventType eventType, String playerLowercase, String ip) {
        save(eventType, playerLowercase, ip, null);
    }

    /**
     * Stops accepting new audit events and waits up to {@link #SHUTDOWN_JOIN_MILLIS} for queued
     * rows to drain. Events that a slow database did not store by then are reported in the log.
     */
    public void shutdown() {
        shutdown(SHUTDOWN_JOIN_MILLIS);
    }

    /** @return number of accepted events that were not stored in time */
    int shutdown(long waitMillis) {
        Thread thread;
        lifecycleLock.lock();
        try {
            if (!shutdownRequested.compareAndSet(false, true)) {
                return 0;
            }
            thread = writerThread;
        } finally {
            lifecycleLock.unlock();
        }
        if (thread == null) {
            return 0;
        }
        // Do not interrupt an in-flight JDBC write; the writer exits promptly after draining
        // because idle polls time out every POLL_TIMEOUT_MILLIS.
        try {
            thread.join(waitMillis);
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
        if (!thread.isAlive()) {
            return 0;
        }
        // The row being written right now is no longer in the queue.
        int unsaved = queue.size() + 1;
        logger.warn(AUDIT_MARKER,
                "The database was too slow during shutdown: up to {} audit events may be missing", unsaved);
        return unsaved;
    }

    /**
     * Removes entries older than {@code retentionDays} days. Returns deleted row count.
     */
    public int prune(int retentionDays) {
        if (!isEnabled()) {
            return 0;
        }
        long cutoff = System.currentTimeMillis() - retentionDaysToMillis(retentionDays);
        return dao.deleteOlderThan(cutoff);
    }

    private void startWriterIfNeeded() {
        if (writerThread == null) {
            writerThread = Thread.ofPlatform()
                    .daemon(true)
                    .name("veloauth-audit-writer")
                    .start(this::drainLoop);
        }
    }

    private void drainLoop() {
        while (!shutdownRequested.get() || !queue.isEmpty()) {
            AuditLogEntry entry = nextEntry();
            if (entry == null) {
                continue;
            }
            persistEntry(entry);
        }
    }

    private AuditLogEntry nextEntry() {
        if (shutdownRequested.get()) {
            return queue.poll();
        }
        try {
            return queue.poll(POLL_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private void persistEntry(AuditLogEntry entry) {
        try {
            dao.save(entry);
        } catch (RuntimeException e) {
            logger.warn(AUDIT_MARKER, "Audit write failed for event {}", entry.getEventType(), e);
        }
    }

    private void logDropIfDue(long totalDropped, AuditEventType eventType) {
        long now = System.nanoTime();
        long previous = lastDropWarningNanos.get();
        if (now - previous < DROP_WARNING_INTERVAL_NANOS) {
            return;
        }
        if (lastDropWarningNanos.compareAndSet(previous, now) && logger.isWarnEnabled()) {
            logger.warn(AUDIT_MARKER,
                    "Audit queue full ({} capacity) — dropped {} events so far (latest: {})",
                    queueCapacity, totalDropped, eventType);
        }
    }

    private long retentionDaysToMillis(int days) {
        if (days < 1) {
            return Long.MAX_VALUE / 2;
        }
        return days * 24L * 60L * 60L * 1000L;
    }

    private String normalizeNick(String nick) {
        if (nick == null || nick.isBlank()) {
            return null;
        }
        return nick.toLowerCase(Locale.ROOT);
    }

    private String truncate(String details) {
        if (details == null) {
            return null;
        }
        return details.length() <= MAX_DETAILS_LENGTH ? details : details.substring(0, MAX_DETAILS_LENGTH);
    }
}
