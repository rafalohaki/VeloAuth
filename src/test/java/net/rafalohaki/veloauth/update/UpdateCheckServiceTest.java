package net.rafalohaki.veloauth.update;

import net.rafalohaki.veloauth.update.UpdateCheckService.ReleaseFetcher;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;

import java.io.IOException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Deterministic contract for the Modrinth release checker: startup delay, completion-based
 * interval, once-only mode, single-flight behaviour, failure preservation/warning policy, and
 * shutdown ownership.
 */
class UpdateCheckServiceTest {

    private static final String INSTALLED = "1.2.3";
    private static final String OBSERVED_LATEST = "1.3.0";
    private static final String NEWER_LATEST = "1.4.0";
    private static final String NEWER_RELEASE_LOG =
            "A newer VeloAuth release is available: {} (installed {}). Download: {}";

    private final Logger logger = mock(Logger.class);
    private UpdateCheckService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.shutdown();
        }
    }

    @Test
    void start_schedulesFirstCheckAfterSixtySeconds() {
        FakeScheduling scheduling = new FakeScheduling();
        service = createService(scheduling, version -> Optional.empty(), ignored -> { });

        service.start(24);

        assertEquals(60_000L, UpdateCheckService.INITIAL_DELAY.toMillis());
        assertEquals(List.of(UpdateCheckService.INITIAL_DELAY.toMillis()), scheduling.delays);
    }

    @Test
    void start_isIdempotentAndKeepsFirstInterval() {
        FakeScheduling scheduling = new FakeScheduling();
        AtomicInteger attempts = new AtomicInteger();
        service = createService(scheduling, version -> {
            attempts.incrementAndGet();
            return Optional.empty();
        }, ignored -> { });

        service.start(3);
        service.start(99);

        assertEquals(List.of(60_000L), scheduling.delays,
                "The duplicate start must not schedule a second check");
        scheduling.tasks.getFirst().run();

        assertEquals(1, attempts.get());
        assertEquals(List.of(60_000L, TimeUnit.HOURS.toMillis(3)), scheduling.delays,
                "The interval from the first start must be kept");
    }

    @Test
    void start_afterShutdown_schedulesNothing() {
        FakeScheduling scheduling = new FakeScheduling();
        AtomicBoolean fetched = new AtomicBoolean();
        List<ModrinthVersionClient.Release> observed = new ArrayList<>();
        service = createService(scheduling, version -> {
            fetched.set(true);
            return Optional.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true));
        }, observed::add);

        service.shutdown();
        service.start(24);

        assertFalse(fetched.get());
        assertTrue(observed.isEmpty());
        assertTrue(scheduling.tasks.isEmpty());
        verify(logger, never()).warn(anyString(), any(), any(), any());
    }

    @Test
    void completedCheck_schedulesNextCheckIntervalHoursAfterCompletion() {
        FakeScheduling scheduling = new FakeScheduling();
        AtomicInteger attempts = new AtomicInteger();
        service = createService(scheduling, version -> {
            attempts.incrementAndGet();
            return Optional.empty();
        }, ignored -> { });

        service.start(3);
        scheduling.tasks.getFirst().run();

        assertEquals(1, attempts.get());
        assertEquals(List.of(60_000L, TimeUnit.HOURS.toMillis(3)), scheduling.delays);
    }

    @Test
    void zeroInterval_runsOnceAndSchedulesNothingElse() {
        FakeScheduling scheduling = new FakeScheduling();
        AtomicInteger attempts = new AtomicInteger();
        service = createService(scheduling, version -> {
            attempts.incrementAndGet();
            return Optional.empty();
        }, ignored -> { });

        service.start(0);
        scheduling.tasks.getFirst().run();

        assertEquals(1, attempts.get());
        assertEquals(1, scheduling.tasks.size());
        assertEquals(List.of(60_000L), scheduling.delays);
    }

    @Test
    void slowCheck_doesNotScheduleNextUntilAttemptCompletes() throws Exception {
        FakeScheduling scheduling = new FakeScheduling();
        CountDownLatch fetchStarted = new CountDownLatch(1);
        CountDownLatch allowCompletion = new CountDownLatch(1);
        service = createService(scheduling, version -> {
            fetchStarted.countDown();
            if (!allowCompletion.await(5, TimeUnit.SECONDS)) {
                throw new IOException("test timed out");
            }
            return Optional.empty();
        }, ignored -> { });

        service.start(24);
        Thread worker = Thread.ofPlatform()
                .name("update-check-test")
                .start(scheduling.tasks.getFirst());

        assertTrue(fetchStarted.await(5, TimeUnit.SECONDS));
        assertEquals(1, scheduling.delays.size(),
                "No overlapping check may be scheduled while one is in flight");

        allowCompletion.countDown();
        worker.join(TimeUnit.SECONDS.toMillis(5));

        assertFalse(worker.isAlive());
        assertEquals(List.of(60_000L, TimeUnit.HOURS.toMillis(24)), scheduling.delays);
    }

    @Test
    void newerReleases_warnOncePerNewlyObservedVersion() {
        FakeScheduling scheduling = new FakeScheduling();
        List<ModrinthVersionClient.Release> results = List.of(
                new ModrinthVersionClient.Release(OBSERVED_LATEST, true),
                new ModrinthVersionClient.Release(NEWER_LATEST, true),
                new ModrinthVersionClient.Release(OBSERVED_LATEST, true),
                new ModrinthVersionClient.Release(INSTALLED, false));
        AtomicInteger index = new AtomicInteger();
        List<ModrinthVersionClient.Release> observed = new ArrayList<>();
        service = createService(scheduling, version -> Optional.of(
                results.get(Math.min(index.getAndIncrement(), results.size() - 1))),
                observed::add);

        service.start(24);
        for (int attempt = 0; attempt < results.size(); attempt++) {
            scheduling.tasks.get(attempt).run();
        }

        assertEquals(results, observed);
        verify(logger, times(2)).warn(eq(NEWER_RELEASE_LOG), any(), any(), any());
        verify(logger).warn(NEWER_RELEASE_LOG,
                OBSERVED_LATEST, INSTALLED, ModrinthVersionClient.PROJECT_URL);
        verify(logger).warn(NEWER_RELEASE_LOG,
                NEWER_LATEST, INSTALLED, ModrinthVersionClient.PROJECT_URL);
    }

    @Test
    void transientFailure_preservesLastResultAndSchedulesIntervalWithoutRetry() {
        FakeScheduling scheduling = new FakeScheduling();
        AtomicInteger attempts = new AtomicInteger();
        List<ModrinthVersionClient.Release> observed = new ArrayList<>();
        service = createService(scheduling, version -> {
            if (attempts.getAndIncrement() == 0) {
                return Optional.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true));
            }
            throw new IOException("transient transport failure");
        }, observed::add);

        service.start(24);
        scheduling.tasks.get(0).run();
        scheduling.tasks.get(1).run();

        assertEquals(List.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true)), observed);
        assertEquals(List.of(60_000L, TimeUnit.HOURS.toMillis(24), TimeUnit.HOURS.toMillis(24)),
                scheduling.delays);
        verify(logger).debug("VeloAuth Modrinth update check failed ({})", "IOException");
        verify(logger).warn(NEWER_RELEASE_LOG,
                OBSERVED_LATEST, INSTALLED, ModrinthVersionClient.PROJECT_URL);
    }

    @Test
    void shutdown_discardsPendingCheckAndNeverFetches() {
        FakeScheduling scheduling = new FakeScheduling();
        AtomicBoolean fetched = new AtomicBoolean();
        List<ModrinthVersionClient.Release> observed = new ArrayList<>();
        service = createService(scheduling, version -> {
            fetched.set(true);
            return Optional.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true));
        }, observed::add);
        service.start(24);
        ScheduledFuture<?> pending = scheduling.futures.getFirst();

        service.shutdown();
        scheduling.tasks.getFirst().run();

        assertFalse(fetched.get());
        assertTrue(observed.isEmpty());
        assertEquals(List.of(60_000L), scheduling.delays);
        verify(pending).cancel(true);
        verify(scheduling.scheduler).shutdownNow();
    }

    @Test
    void shutdown_interruptsRunningCheckAndSuppressesLatePublication() throws Exception {
        ScheduledExecutorService scheduler = newTestScheduler();
        CountDownLatch fetchStarted = new CountDownLatch(1);
        // Never released: the fetch blocks until shutdown() interrupts the checker.
        CountDownLatch blockedUntilInterrupt = new CountDownLatch(1);
        AtomicBoolean interrupted = new AtomicBoolean();
        List<ModrinthVersionClient.Release> observed = new ArrayList<>();
        service = new UpdateCheckService(INSTALLED, logger, version -> {
            fetchStarted.countDown();
            try {
                blockedUntilInterrupt.await();
            } catch (InterruptedException exception) {
                interrupted.set(true);
                throw exception;
            }
            return Optional.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true));
        }, observed::add, scheduler, Duration.ZERO);

        service.start(24);
        assertTrue(fetchStarted.await(5, TimeUnit.SECONDS));

        service.shutdown();

        assertTrue(interrupted.get());
        assertTrue(scheduler.isShutdown());
        assertTrue(observed.isEmpty());
        verify(logger, never()).warn(anyString(), any(), any(), any());
    }

    @Test
    void shutdown_suppressesReleaseReturnedAfterInterruption() throws Exception {
        ScheduledExecutorService scheduler = newTestScheduler();
        CountDownLatch fetchStarted = new CountDownLatch(1);
        CountDownLatch allowCompletion = new CountDownLatch(1);
        AtomicBoolean interrupted = new AtomicBoolean();
        List<ModrinthVersionClient.Release> observed = new ArrayList<>();
        service = new UpdateCheckService(INSTALLED, logger, version -> {
            fetchStarted.countDown();
            try {
                allowCompletion.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException _) {
                interrupted.set(true);
            }
            return Optional.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true));
        }, observed::add, scheduler, Duration.ZERO);

        service.start(24);
        assertTrue(fetchStarted.await(5, TimeUnit.SECONDS));

        service.shutdown();

        assertTrue(interrupted.get());
        assertTrue(observed.isEmpty());
        verify(logger, never()).warn(anyString(), any(), any(), any());
    }

    @Test
    void observerFailure_isDebugLoggedAndDoesNotStopLaterChecks() {
        FakeScheduling scheduling = new FakeScheduling();
        service = createService(scheduling, version ->
                Optional.of(new ModrinthVersionClient.Release(OBSERVED_LATEST, true)),
                release -> {
                    throw new IllegalStateException("observer failed");
                });

        service.start(24);
        scheduling.tasks.getFirst().run();

        assertEquals(List.of(60_000L, TimeUnit.HOURS.toMillis(24)), scheduling.delays);
        verify(logger).debug("VeloAuth release observer failed ({})", "IllegalStateException");
        verify(logger).warn(NEWER_RELEASE_LOG,
                OBSERVED_LATEST, INSTALLED, ModrinthVersionClient.PROJECT_URL);
    }

    @Test
    void shutdown_preservesCallerInterruptFlag() throws Exception {
        ScheduledExecutorService scheduler = mock(ScheduledExecutorService.class);
        ScheduledFuture<?> scheduled = mock(ScheduledFuture.class);
        doReturn(scheduled).when(scheduler)
                .schedule(any(Runnable.class), anyLong(), any(TimeUnit.class));
        when(scheduler.awaitTermination(anyLong(), any(TimeUnit.class)))
                .thenThrow(new InterruptedException("simulated shutdown interrupt"));
        service = new UpdateCheckService(INSTALLED, logger, version -> Optional.empty(),
                ignored -> { }, scheduler, UpdateCheckService.INITIAL_DELAY);
        service.start(24);

        Thread.currentThread().interrupt();
        try {
            service.shutdown();
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    private UpdateCheckService createService(
            FakeScheduling scheduling, ReleaseFetcher fetcher,
            Consumer<ModrinthVersionClient.Release> observer) {
        return new UpdateCheckService(INSTALLED, logger, fetcher, observer,
                scheduling.scheduler, UpdateCheckService.INITIAL_DELAY);
    }

    private static ScheduledExecutorService newTestScheduler() {
        return Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "update-check-test");
            thread.setDaemon(true);
            return thread;
        });
    }

    /** Records requested delays and lets the test decide when a scheduled check runs. */
    private static final class FakeScheduling {

        private final ScheduledExecutorService scheduler = mock(ScheduledExecutorService.class);
        private final List<Long> delays = new ArrayList<>();
        private final List<Runnable> tasks = new ArrayList<>();
        private final List<ScheduledFuture<?>> futures = new ArrayList<>();

        private FakeScheduling() {
            when(scheduler.schedule(any(Runnable.class), anyLong(), any(TimeUnit.class)))
                    .thenAnswer(invocation -> {
                        delays.add(invocation.getArgument(1));
                        tasks.add(invocation.getArgument(0));
                        ScheduledFuture<?> future = mock(ScheduledFuture.class);
                        futures.add(future);
                        return future;
                    });
        }
    }
}
