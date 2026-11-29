package net.rafalohaki.veloauth.connection;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerPing;
import net.rafalohaki.veloauth.authserver.AuthServerProvider;
import net.rafalohaki.veloauth.config.Settings;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.locks.ReentrantLock;

/** Selects reachable non-auth backends while preserving Velocity routing priority. */
final class BackendSelector {

    private static final long WARN_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(30);
    private static final String FORCED_HOST_OFFLINE_MESSAGE =
            "Forced host target '{}' for {} is offline - falling back to try list"
                    + " (will retry forced host on next attempt)";

    private final ProxyServer proxyServer;
    private final AuthServerProvider authServerProvider;
    private final Settings settings;
    private final Logger logger;
    private final ConnectionManager lifecycle;
    private final RateLimitedWarning tryListExhaustedWarning;
    private final RateLimitedWarning globalFallbackDisabledWarning;
    private final RateLimitedWarning strictForcedHostUnavailableWarning;
    private final RateLimitedWarning authOnlyForcedHostWarning;
    private final RateLimitedWarning forcedHostStillOfflineWarning;

    BackendSelector(
            ProxyServer proxyServer,
            AuthServerProvider authServerProvider,
            Settings settings,
            Logger logger,
            ConnectionManager lifecycle) {
        this.proxyServer = proxyServer;
        this.authServerProvider = authServerProvider;
        this.settings = settings;
        this.logger = logger;
        this.lifecycle = lifecycle;
        this.tryListExhaustedWarning = new RateLimitedWarning(logger,
                "No reachable server from the Velocity try list; attempting fallback",
                "No reachable server from the Velocity try list; fallback check suppressed");
        this.globalFallbackDisabledWarning = new RateLimitedWarning(logger,
                "No reachable server from the Velocity try list {}; connection.global-fallback is"
                        + " false, so no other backend is selected",
                "No reachable server from the Velocity try list and global fallback is disabled;"
                        + " check suppressed");
        this.strictForcedHostUnavailableWarning = new RateLimitedWarning(logger,
                "No reachable server in forced host '{}' {} for {}; connection.strict-forced-hosts"
                        + " is true, so no other backend is selected",
                "No reachable server in a strict forced-host list; warning suppressed");
        this.authOnlyForcedHostWarning = new RateLimitedWarning(logger,
                "Forced host '{}' {} lists only the auth server; connection.strict-forced-hosts is"
                        + " true, so {} has no game backend to join. Add a game server to this"
                        + " [forced-hosts] entry",
                "Forced host lists only the auth server; warning suppressed");
        this.forcedHostStillOfflineWarning = new RateLimitedWarning(logger,
                FORCED_HOST_OFFLINE_MESSAGE,
                "Forced host target still offline during backend wait; warning suppressed");
        logger.info("Backend routing: strict forced hosts {}, global fallback {}",
                settings.isStrictForcedHostsEnabled(), settings.isGlobalFallbackEnabled());
        if (settings.isStrictForcedHostsEnabled()) {
            warnAboutStrictForcedHosts();
        }
    }

    Optional<RegisteredServer> findAvailableBackendServer(PlayerTransferState state) {
        return findAvailableBackendServerAsync(state.owner(), state).join();
    }

    CompletableFuture<Optional<RegisteredServer>> findAvailableBackendServerForInitialConnectionAsync(
            Player player) {
        return findAvailableBackendServerAsync(player, null);
    }

    private CompletableFuture<Optional<RegisteredServer>> findAvailableBackendServerAsync(
            @javax.annotation.Nullable Player player,
            @javax.annotation.Nullable PlayerTransferState state) {
        if (lifecycle.isIoOwnerUnavailable(state)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        Optional<StrictForcedHost> strictHost = findStrictForcedHost(player);
        if (strictHost.isPresent()) {
            return rejectUnavailableSelection(state,
                    selectFromStrictForcedHost(player, state, strictHost.get()));
        }
        String authServerName = authServerProvider.serverName();
        List<String> tryServers = proxyServer.getConfiguration().getAttemptConnectionOrder();
        if (logger.isDebugEnabled()) {
            logger.debug("Velocity try servers: {}", tryServers);
        }

        List<RegisteredServer> tryCandidates = tryServers.stream()
                .filter(name -> !name.equals(authServerName))
                .flatMap(name -> proxyServer.getServer(name).stream())
                .toList();

        CompletableFuture<Optional<RegisteredServer>> selection =
                pickFirstAvailable(tryCandidates, state).thenCompose(found -> {
                    if (lifecycle.isIoOwnerUnavailable(state)) {
                        return CompletableFuture.completedFuture(Optional.empty());
                    }
                    if (found.isPresent()) {
                        return CompletableFuture.completedFuture(found);
                    }
                    if (!settings.isGlobalFallbackEnabled()) {
                        globalFallbackDisabledWarning.warn(tryServers);
                        return CompletableFuture.completedFuture(Optional.empty());
                    }
                    tryListExhaustedWarning.warn();
                    Set<String> alreadyChecked = tryCandidates.stream()
                            .map(server -> server.getServerInfo().getName())
                            .collect(java.util.stream.Collectors.toUnmodifiableSet());
                    List<RegisteredServer> fallbackCandidates = proxyServer.getAllServers().stream()
                            .filter(server -> !authServerProvider.isAuthServer(server))
                            .filter(server -> !alreadyChecked.contains(server.getServerInfo().getName()))
                            .toList();
                    return pickFirstAvailable(fallbackCandidates, state);
                });
        return rejectUnavailableSelection(state, selection);
    }

    private CompletableFuture<Optional<RegisteredServer>> rejectUnavailableSelection(
            @javax.annotation.Nullable PlayerTransferState state,
            CompletableFuture<Optional<RegisteredServer>> selection) {
        return selection.thenApply(found ->
                lifecycle.isIoOwnerUnavailable(state) ? Optional.empty() : found);
    }

    /**
     * The {@code [forced-hosts]} entry the player joined through while
     * {@code connection.strict-forced-hosts} is enabled. The lookup is the one Velocity performs
     * in {@code ConnectedPlayer#getNextServerToTry}: the lower-cased virtual host, with an empty
     * entry counting as no match.
     */
    private Optional<StrictForcedHost> findStrictForcedHost(@javax.annotation.Nullable Player player) {
        if (player == null || !settings.isStrictForcedHostsEnabled()) {
            return Optional.empty();
        }
        String virtualHost = player.getVirtualHost()
                .map(InetSocketAddress::getHostString)
                .orElse("")
                .toLowerCase(Locale.ROOT);
        List<String> servers = proxyServer.getConfiguration().getForcedHosts().get(virtualHost);
        if (servers == null || servers.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new StrictForcedHost(virtualHost, servers));
    }

    private CompletableFuture<Optional<RegisteredServer>> selectFromStrictForcedHost(
            Player player,
            @javax.annotation.Nullable PlayerTransferState state,
            StrictForcedHost forcedHost) {
        String authServerName = authServerProvider.serverName();
        if (listsOnlyAuthServer(forcedHost.servers(), authServerName)) {
            // Nothing to ping, and "unreachable" would be the wrong diagnosis: every entry is the
            // auth server, which routing must always exclude.
            if (!lifecycle.isIoOwnerUnavailable(state)) {
                authOnlyForcedHostWarning.warn(
                        forcedHost.host(), forcedHost.servers(), player.getUsername());
            }
            return CompletableFuture.completedFuture(Optional.empty());
        }
        List<RegisteredServer> candidates = forcedHost.servers().stream()
                .filter(name -> !name.equals(authServerName))
                .flatMap(name -> proxyServer.getServer(name).stream())
                .filter(server -> !authServerProvider.isAuthServer(server))
                .toList();
        return pickFirstAvailable(candidates, state).thenApply(found -> {
            if (found.isEmpty() && !lifecycle.isIoOwnerUnavailable(state)) {
                strictForcedHostUnavailableWarning.warn(
                        forcedHost.host(), forcedHost.servers(), player.getUsername());
            }
            return found;
        });
    }

    private static boolean listsOnlyAuthServer(List<String> servers, String authServerName) {
        return !servers.isEmpty() && servers.stream().allMatch(name -> name.equalsIgnoreCase(authServerName));
    }

    /**
     * Strict routing never falls back to another server, so a {@code [forced-hosts]} entry that
     * names only the auth server can never move its players off it. The operator is told once per
     * affected entry when routing starts, and when there is nothing for the option to match.
     */
    private void warnAboutStrictForcedHosts() {
        String authServerName = authServerProvider.serverName();
        Map<String, List<String>> forcedHosts = proxyServer.getConfiguration().getForcedHosts();
        if (forcedHosts.isEmpty()) {
            logger.warn("connection.strict-forced-hosts is true but Velocity has no [forced-hosts]"
                    + " entries, so the option has no effect");
            return;
        }
        forcedHosts.forEach((host, servers) -> {
            if (listsOnlyAuthServer(servers, authServerName)) {
                logger.warn("Velocity forced host '{}' lists only the auth server '{}'; with"
                                + " connection.strict-forced-hosts: true players joining through '{}'"
                                + " have no game backend after login. Add a game server to this"
                                + " [forced-hosts] entry",
                        host, authServerName, host);
            }
        });
    }

    CompletableFuture<Optional<RegisteredServer>> findAvailableBackendServerForRetryAsync(
            Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        return resolveForcedHostTargetAsync(player, state).thenCompose(forcedTarget -> {
            if (lifecycle.isStale(state)) {
                return CompletableFuture.completedFuture(Optional.empty());
            }
            if (forcedTarget.isPresent()) {
                return CompletableFuture.completedFuture(forcedTarget);
            }
            return findAvailableBackendServerAsync(player, state);
        });
    }

    private CompletableFuture<Optional<RegisteredServer>> pickFirstAvailable(
            List<RegisteredServer> candidates,
            @javax.annotation.Nullable PlayerTransferState state) {
        if (candidates.isEmpty()) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        OrderedPingSelection selection = new OrderedPingSelection(candidates);
        for (int index = 0; index < candidates.size() && !selection.future().isDone(); index++) {
            final int candidateIndex = index;
            try {
                CompletableFuture<ServerPing> ping =
                        lifecycle.startPingIfAllowed(state, candidates.get(index));
                if (ping == null) {
                    selection.recordCandidateResult(candidateIndex, false);
                } else {
                    ping.whenComplete((ignored, failure) ->
                            selection.recordCandidateResult(candidateIndex, failure == null));
                }
            } catch (RuntimeException failure) {
                selection.recordCandidateResult(candidateIndex, false);
            }
        }
        return selection.future();
    }

    Optional<RegisteredServer> resolveForcedHostTarget(Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state)) {
            return Optional.empty();
        }
        Optional<ForcedHostTarget> resolvedTarget = findStoredForcedHostTarget(player, state);
        if (resolvedTarget.isEmpty()) {
            return Optional.empty();
        }
        ForcedHostTarget target = resolvedTarget.get();
        if (isServerAvailable(state, target.server(), target.name())) {
            if (lifecycle.isStale(state)) {
                return Optional.empty();
            }
            logger.debug("Forced host target '{}' for {} is available - using it",
                    target.name(), player.getUsername());
            return Optional.of(target.server());
        }

        if (!lifecycle.isStale(state)) {
            logger.warn(FORCED_HOST_OFFLINE_MESSAGE, target.name(), player.getUsername());
        }
        return Optional.empty();
    }

    private CompletableFuture<Optional<RegisteredServer>> resolveForcedHostTargetAsync(
            Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state)) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        Optional<ForcedHostTarget> resolvedTarget = findStoredForcedHostTarget(player, state);
        if (resolvedTarget.isEmpty()) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        ForcedHostTarget target = resolvedTarget.get();
        CompletableFuture<ServerPing> ping = lifecycle.startPingIfAllowed(state, target.server());
        if (ping == null) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        return ping.handle((ignored, throwable) ->
                handleForcedHostPingResult(player, state, target, throwable));
    }

    private Optional<ForcedHostTarget> findStoredForcedHostTarget(
            Player player, PlayerTransferState state) {
        if (lifecycle.isStale(state)) {
            return Optional.empty();
        }
        if (findStrictForcedHost(player).isPresent()) {
            // Strict routing picks from the whole forced-host list, in Velocity's order, instead
            // of the single server Velocity resolved before the auth redirect.
            return Optional.empty();
        }
        String targetName = state.forcedHostTarget().get();
        if (targetName == null) {
            return Optional.empty();
        }

        String authServerName = authServerProvider.serverName();
        if (targetName.equals(authServerName)) {
            logger.debug("Forced host target for {} is auth server '{}' - ignoring",
                    player.getUsername(), targetName);
            if (!lifecycle.isStale(state)) {
                state.forcedHostTarget().compareAndSet(targetName, null);
            }
            return Optional.empty();
        }

        Optional<RegisteredServer> server = proxyServer.getServer(targetName);
        if (server.isEmpty()) {
            logger.warn("Forced host target '{}' for {} is not registered - falling back to try list",
                    targetName, player.getUsername());
            if (!lifecycle.isStale(state)) {
                state.forcedHostTarget().compareAndSet(targetName, null);
            }
            return Optional.empty();
        }
        return Optional.of(new ForcedHostTarget(targetName, server.get()));
    }

    private Optional<RegisteredServer> handleForcedHostPingResult(
            Player player, PlayerTransferState state, ForcedHostTarget target, Throwable throwable) {
        if (lifecycle.isStale(state)) {
            return Optional.empty();
        }
        if (throwable == null) {
            logger.debug("Forced host target '{}' for {} is available - using it",
                    target.name(), player.getUsername());
            return Optional.of(target.server());
        }
        // The backend-wait loop re-checks every few seconds and the first transfer attempt already
        // logged this target unthrottled, so repeats share the proxy-wide warning interval.
        forcedHostStillOfflineWarning.warn(target.name(), player.getUsername());
        return Optional.empty();
    }

    private boolean isServerAvailable(
            PlayerTransferState state, RegisteredServer server, String serverName) {
        try {
            CompletableFuture<ServerPing> ping = lifecycle.startPingIfAllowed(state, server);
            if (ping == null) {
                return false;
            }
            Boolean available = ping.handle((ignored, failure) -> failure == null).join();
            if (Boolean.TRUE.equals(available)) {
                logger.debug("Found available server: {}", serverName);
                return true;
            }
        } catch (Exception failure) {
            logger.debug("Server {} unavailable: {}", serverName, failure.getMessage());
        }
        return false;
    }

    /**
     * Logs at most one warning per {@link #WARN_INTERVAL_NANOS} and reports how many checks were
     * suppressed in between. Shared between threads.
     */
    private static final class RateLimitedWarning {
        private final Logger logger;
        private final String template;
        private final String templateWithSuppressed;
        private final String suppressedDebugMessage;
        private final AtomicLong nextWarningNanos = new AtomicLong(System.nanoTime());
        private final AtomicInteger suppressed = new AtomicInteger();

        private RateLimitedWarning(Logger logger, String template, String suppressedDebugMessage) {
            this.logger = logger;
            this.template = template;
            this.templateWithSuppressed = template + " ({} repeated checks suppressed)";
            this.suppressedDebugMessage = suppressedDebugMessage;
        }

        private void warn(Object... arguments) {
            long now = System.nanoTime();
            long next = nextWarningNanos.get();
            if (now >= next && nextWarningNanos.compareAndSet(next, now + WARN_INTERVAL_NANOS)) {
                int count = suppressed.getAndSet(0);
                if (count == 0 && arguments.length == 0) {
                    logger.warn(template);
                } else if (count == 0) {
                    logger.warn(template, arguments);
                } else {
                    logger.warn(templateWithSuppressed, withSuppressedCount(arguments, count));
                }
                return;
            }
            suppressed.incrementAndGet();
            if (logger.isDebugEnabled()) {
                logger.debug(suppressedDebugMessage);
            }
        }

        private static Object[] withSuppressedCount(Object[] arguments, int count) {
            Object[] args = Arrays.copyOf(arguments, arguments.length + 1);
            args[arguments.length] = count;
            return args;
        }
    }

    private final class OrderedPingSelection {
        private final List<RegisteredServer> candidates;
        private final AtomicReferenceArray<Boolean> results;
        private final CompletableFuture<Optional<RegisteredServer>> future = new CompletableFuture<>();
        private final ReentrantLock lock = new ReentrantLock();
        private int nextResult;

        private OrderedPingSelection(List<RegisteredServer> candidates) {
            this.candidates = candidates;
            results = new AtomicReferenceArray<>(candidates.size());
        }

        private void recordCandidateResult(int index, boolean available) {
            SelectedCandidate selection = recordUnderLock(index, available);
            if (selection != null) {
                completeSelection(selection);
            }
        }

        private SelectedCandidate recordUnderLock(int index, boolean available) {
            lock.lock();
            try {
                if (future.isDone() || results.get(index) != null) {
                    return null;
                }
                results.set(index, available);
                advancePastUnavailableCandidates();
                return selectCandidate();
            } finally {
                lock.unlock();
            }
        }

        private void advancePastUnavailableCandidates() {
            while (nextResult < candidates.size()
                    && Boolean.FALSE.equals(results.get(nextResult))) {
                nextResult++;
            }
        }

        private SelectedCandidate selectCandidate() {
            if (nextResult < candidates.size()
                    && Boolean.TRUE.equals(results.get(nextResult))) {
                return new SelectedCandidate(candidates.get(nextResult));
            }
            if (nextResult == candidates.size()) {
                return new SelectedCandidate(null);
            }
            return null;
        }

        private void completeSelection(SelectedCandidate selection) {
            RegisteredServer selected = selection.server();
            if (future.complete(Optional.ofNullable(selected)) && selected != null) {
                logger.debug("Found available server: {}", selected.getServerInfo().getName());
            }
        }

        private CompletableFuture<Optional<RegisteredServer>> future() {
            return future;
        }
    }

    private record SelectedCandidate(RegisteredServer server) {
    }

    private record ForcedHostTarget(String name, RegisteredServer server) {
    }

    private record StrictForcedHost(String host, List<String> servers) {
    }
}
