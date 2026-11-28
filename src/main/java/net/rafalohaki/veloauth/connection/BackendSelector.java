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

    private static final long BACKEND_FALLBACK_WARN_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(30);
    private static final String FORCED_HOST_OFFLINE_MESSAGE =
            "Forced host target '{}' for {} is offline - falling back to try list "
                    + "(will retry forced host on next attempt)";

    private final ProxyServer proxyServer;
    private final AuthServerProvider authServerProvider;
    private final Settings settings;
    private final Logger logger;
    private final ConnectionManager lifecycle;
    private final ThrottledWarning backendFallbackWarning;
    private final ThrottledWarning globalFallbackDisabledWarning;
    private final ThrottledWarning strictForcedHostWarning;
    private final ThrottledWarning forcedHostRetryOfflineWarning;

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
        this.backendFallbackWarning = new ThrottledWarning(logger,
                "No reachable server from the Velocity try list; attempting fallback",
                "No reachable server from the Velocity try list; fallback check suppressed");
        this.globalFallbackDisabledWarning = new ThrottledWarning(logger,
                "No reachable server from the Velocity try list {}; global fallback is"
                        + " disabled (connection.global-fallback: false), so no other"
                        + " backend is selected",
                "No reachable server from the Velocity try list and global fallback is disabled;"
                        + " warning suppressed");
        this.strictForcedHostWarning = new ThrottledWarning(logger,
                "No reachable server in forced host '{}' {} for {}; strict forced hosts are"
                        + " enabled (connection.strict-forced-hosts: true), so no other backend"
                        + " is selected",
                "No reachable server in a strict forced-host list; warning suppressed");
        this.forcedHostRetryOfflineWarning = new ThrottledWarning(logger,
                FORCED_HOST_OFFLINE_MESSAGE,
                "Forced host target still offline during backend wait; warning suppressed");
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
        Optional<StrictForcedHost> strictForcedHost = findStrictForcedHost(player);
        if (strictForcedHost.isPresent()) {
            return rejectUnavailableSelection(state,
                    findAvailableStrictForcedHostServerAsync(player, state, strictForcedHost.get()));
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
                    backendFallbackWarning.warn();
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
     * Returns the Velocity forced-host entry the player joined through when strict forced hosts
     * are enabled. The lookup mirrors Velocity's own routing: the lower-cased virtual host string
     * keyed into {@code [forced-hosts]}; an empty list counts as no match.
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
        return Optional.of(new StrictForcedHost(virtualHost, List.copyOf(servers)));
    }

    private CompletableFuture<Optional<RegisteredServer>> findAvailableStrictForcedHostServerAsync(
            Player player,
            @javax.annotation.Nullable PlayerTransferState state,
            StrictForcedHost forcedHost) {
        String authServerName = authServerProvider.serverName();
        List<RegisteredServer> candidates = forcedHost.servers().stream()
                .filter(name -> !name.equals(authServerName))
                .flatMap(name -> proxyServer.getServer(name).stream())
                .filter(server -> !authServerProvider.isAuthServer(server))
                .toList();
        return pickFirstAvailable(candidates, state).thenApply(found -> {
            if (found.isEmpty() && !lifecycle.isIoOwnerUnavailable(state)) {
                strictForcedHostWarning.warn(
                        forcedHost.host(), forcedHost.servers(), player.getUsername());
            }
            return found;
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
            // Strict mode selects from the complete forced-host list, in Velocity's order,
            // instead of only the single target Velocity resolved before the auth redirect.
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
        // The backend-wait loop re-checks every few seconds; the first transfer attempt already
        // logged this target unthrottled, so repeats share the proxy-wide warning interval.
        forcedHostRetryOfflineWarning.warn(target.name(), player.getUsername());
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
            RegisteredServer selected = null;
            boolean shouldComplete = false;
            lock.lock();
            try {
                if (future.isDone() || results.get(index) != null) {
                    return;
                }
                results.set(index, available);
                while (nextResult < candidates.size()
                        && Boolean.FALSE.equals(results.get(nextResult))) {
                    nextResult++;
                }
                if (nextResult < candidates.size()
                        && Boolean.TRUE.equals(results.get(nextResult))) {
                    selected = candidates.get(nextResult);
                    shouldComplete = true;
                }
                if (nextResult == candidates.size()) {
                    shouldComplete = true;
                }
            } finally {
                lock.unlock();
            }
            if (shouldComplete && future.complete(Optional.ofNullable(selected)) && selected != null) {
                logger.debug("Found available server: {}", selected.getServerInfo().getName());
            }
        }

        private CompletableFuture<Optional<RegisteredServer>> future() {
            return future;
        }
    }

    private record ForcedHostTarget(String name, RegisteredServer server) {
    }

    private record StrictForcedHost(String host, List<String> servers) {
    }

    /** Proxy-wide warning that logs at most once per interval and counts suppressed repeats. */
    private static final class ThrottledWarning {
        private final Logger logger;
        private final String message;
        private final String messageWithSuppressedCount;
        private final String suppressedDebugMessage;
        private final AtomicLong warnAfterNanos = new AtomicLong(System.nanoTime());
        private final AtomicInteger suppressedWarnings = new AtomicInteger();

        private ThrottledWarning(Logger logger, String message, String suppressedDebugMessage) {
            this.logger = logger;
            this.message = message;
            this.messageWithSuppressedCount = message + " ({} repeated checks suppressed)";
            this.suppressedDebugMessage = suppressedDebugMessage;
        }

        private void warn(Object... arguments) {
            long now = System.nanoTime();
            long warnAfter = warnAfterNanos.get();
            if (now >= warnAfter && warnAfterNanos.compareAndSet(
                    warnAfter, now + BACKEND_FALLBACK_WARN_INTERVAL_NANOS)) {
                int suppressed = suppressedWarnings.getAndSet(0);
                if (suppressed == 0 && arguments.length == 0) {
                    logger.warn(message);
                } else if (suppressed == 0) {
                    logger.warn(message, arguments);
                } else {
                    Object[] withSuppressed = Arrays.copyOf(arguments, arguments.length + 1);
                    withSuppressed[arguments.length] = suppressed;
                    logger.warn(messageWithSuppressedCount, withSuppressed);
                }
                return;
            }
            suppressedWarnings.incrementAndGet();
            if (logger.isDebugEnabled()) {
                logger.debug(suppressedDebugMessage);
            }
        }
    }
}
