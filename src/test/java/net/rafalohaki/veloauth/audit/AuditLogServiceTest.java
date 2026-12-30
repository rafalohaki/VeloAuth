package net.rafalohaki.veloauth.audit;

import net.rafalohaki.veloauth.database.AuditLogDao;
import net.rafalohaki.veloauth.database.DatabaseConfig;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditLogServiceTest {

    private DatabaseManager manager;
    private AuditLogDao dao;

    @BeforeEach
    void setUp() {
        Messages messages = new Messages();
        messages.setLanguage("en");
        DatabaseConfig config = DatabaseConfig.forLocalDatabase("H2", "audit_test_" + System.nanoTime());
        manager = new DatabaseManager(config, messages);
        assertTrue(manager.initialize().join(), "DB should initialize");
        dao = manager.getAuditLogDao();
        assertNotNull(dao, "AuditLogDao should be available after init");
    }

    @AfterEach
    void tearDown() {
        manager.shutdown();
    }

    @Test
    void record_persistsEntryAsync() {
        AuditLogService service = new AuditLogService(dao, true);

        service.save(AuditEventType.LOGIN_OK, "alice", "127.0.0.1", "smoke");

        waitForCount(1L, dao);
        assertEquals(1L, dao.count());
    }

    @Test
    void record_isNoOpWhenDisabled() {
        AuditLogService service = new AuditLogService(dao, false);

        service.save(AuditEventType.LOGIN_FAIL, "bob", "10.0.0.1", "bad pass");

        // No sleep needed — when disabled, save() is a synchronous no-op (no executor submit),
        // so any write would have already happened by the time save() returns.
        assertEquals(0L, dao.count());
        assertFalse(service.isEnabled());
    }

    @Test
    void prune_removesEntriesOlderThanRetention() {
        AuditLogService service = new AuditLogService(dao, true);
        long now = System.currentTimeMillis();
        long oldTimestamp = now - TimeUnit.DAYS.toMillis(120);

        dao.save(new net.rafalohaki.veloauth.model.AuditLogEntry(
                "LOGIN_OK", "old", "1.1.1.1", oldTimestamp, null));
        dao.save(new net.rafalohaki.veloauth.model.AuditLogEntry(
                "LOGIN_OK", "fresh", "1.1.1.2", now, null));
        assertEquals(2L, dao.count());

        int pruned = service.prune(90);
        assertEquals(1, pruned);
        assertEquals(1L, dao.count());
    }

    @Test
    void save_dropsWhenQueueFullAndShutdownDrainsQueuedEntries() {
        java.util.concurrent.CountDownLatch blockWriter = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch writerEntered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger saved = new java.util.concurrent.atomic.AtomicInteger();
        AuditLogDao blockingDao = org.mockito.Mockito.mock(AuditLogDao.class);
        org.mockito.Mockito.doAnswer(inv -> {
            writerEntered.countDown();
            blockWriter.await(2, TimeUnit.SECONDS);
            saved.incrementAndGet();
            return null;
        }).when(blockingDao).save(org.mockito.ArgumentMatchers.any());

        AuditLogService service = new AuditLogService(blockingDao, true, 2);
        service.save(AuditEventType.LOGIN_OK, "p1", "127.0.0.1", "first");
        try {
            assertTrue(writerEntered.await(2, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
        // Queue capacity is 2; extra submissions must drop without blocking or throwing.
        service.save(AuditEventType.LOGIN_OK, "p2", "127.0.0.1", "queued-1");
        service.save(AuditEventType.LOGIN_OK, "p3", "127.0.0.1", "queued-2");
        service.save(AuditEventType.LOGIN_OK, "p4", "127.0.0.1", "dropped");

        blockWriter.countDown();
        service.shutdown();
        assertEquals(3, saved.get());
    }

    @Test
    void shutdown_reportsEventsASlowDatabaseDidNotStoreInTime() throws InterruptedException {
        java.util.concurrent.CountDownLatch writing = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        AuditLogDao slowDao = org.mockito.Mockito.mock(AuditLogDao.class, call -> {
            writing.countDown();
            release.await(5, TimeUnit.SECONDS);
            return org.mockito.Answers.RETURNS_DEFAULTS.answer(call);
        });
        AuditLogService service = new AuditLogService(slowDao, true, 4);
        service.save(AuditEventType.LOGIN_OK, "first", "127.0.0.1");
        assertTrue(writing.await(2, TimeUnit.SECONDS), "The writer should be busy with the first event");
        service.save(AuditEventType.LOGIN_OK, "second", "127.0.0.1");

        try {
            assertEquals(2, service.shutdown(50L));
        } finally {
            release.countDown();
        }
    }

    @Test
    void shutdown_beforeFirstSavePreventsWriterStartupAndSubsequentSaves() {
        AuditLogService service = new AuditLogService(dao, true, 4);

        service.shutdown();
        service.save(AuditEventType.LOGIN_OK, "aftershutdown", "127.0.0.1", "ignored");
        service.shutdown();

        assertEquals(0L, dao.count());
    }

    private void waitForCount(long expected, AuditLogDao dao) {
        AtomicLong observed = new AtomicLong(-1L);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (System.nanoTime() < deadline) {
            observed.set(dao.count());
            if (observed.get() >= expected) {
                return;
            }
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(25));
        }
        assertEquals(expected, observed.get(), "Audit log did not reach expected count in time");
    }
}
