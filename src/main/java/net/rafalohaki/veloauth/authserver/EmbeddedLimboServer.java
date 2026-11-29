package net.rafalohaki.veloauth.authserver;

import net.kyori.adventure.text.Component;
import org.geysermc.mcprotocollib.network.BuiltinFlags;
import org.geysermc.mcprotocollib.network.Session;
import org.geysermc.mcprotocollib.network.event.server.ServerAdapter;
import org.geysermc.mcprotocollib.network.event.server.SessionAddedEvent;
import org.geysermc.mcprotocollib.network.event.server.SessionRemovedEvent;
import org.geysermc.mcprotocollib.protocol.MinecraftProtocol;
import org.slf4j.Logger;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;

/** Loopback-only Minecraft holding server translated from a minimal 1.8 protocol base. */
final class EmbeddedLimboServer implements AutoCloseable {

    static final int PROTOCOL_VERSION = LegacyProtocolCodec.PROTOCOL_VERSION;
    static final String MINECRAFT_VERSION = LegacyProtocolCodec.MINECRAFT_VERSION;
    static final int MAX_FRAME_BYTES = 1024 * 1024;

    private static final int MAX_SOCKET_BACKLOG = 1024;
    private static final int READ_TIMEOUT_SECONDS = 30;
    private static final int WRITE_TIMEOUT_SECONDS = 10;
    private static final Duration KEEP_ALIVE_INTERVAL = Duration.ofSeconds(15);
    private static final Duration SHUTDOWN_TIMEOUT = Duration.ofSeconds(8);
    private static final Duration BIND_ADDRESS_TIMEOUT = Duration.ofSeconds(2);

    final Config config;
    final PlayerMessages playerMessages;
    private final Logger logger;
    final ProtocolRuntime protocolRuntime;
    final ExpectedRedirectRegistry expectedRedirects;
    private final Semaphore connectionSlots;
    private final java.util.Set<Session> acceptedSessions = ConcurrentHashMap.newKeySet();
    private final AtomicReference<State> state = new AtomicReference<>(State.NEW);
    private final ReentrantLock lifecycleLock = new ReentrantLock();
    final AtomicInteger playersInGame = new AtomicInteger();
    private final LongAdder rejectedConnections = new LongAdder();
    final LongAdder invalidRedirects = new LongAdder();
    final LongAdder timedOutConnections = new LongAdder();

    private volatile BoundedNetworkServer server;

    EmbeddedLimboServer(
            Config config,
            ProtocolRuntime protocolRuntime,
            PlayerMessages playerMessages,
            Logger logger) {
        this(config, protocolRuntime, playerMessages, logger, Clock.systemUTC());
    }

    EmbeddedLimboServer(
            Config config,
            ProtocolRuntime protocolRuntime,
            PlayerMessages playerMessages,
            Logger logger,
            Clock clock) {
        this.config = Objects.requireNonNull(config, "config");
        this.protocolRuntime = Objects.requireNonNull(protocolRuntime, "protocolRuntime");
        this.playerMessages = Objects.requireNonNull(playerMessages, "playerMessages");
        this.logger = Objects.requireNonNull(logger, "logger");
        expectedRedirects = new ExpectedRedirectRegistry(
                config.maxConnections(), config.loginTimeout(), Objects.requireNonNull(clock, "clock"));
        connectionSlots = new Semaphore(config.maxConnections());
    }

    void start() {
        if (!state.compareAndSet(State.NEW, State.STARTING)) {
            throw new IllegalStateException("Embedded limbo can only be started once (state=" + state.get() + ')');
        }

        BoundedNetworkServer candidate = null;
        lifecycleLock.lock();
        try {
            if (state.get() != State.STARTING) {
                throw new IllegalStateException(
                        "Embedded limbo startup was cancelled (state=" + state.get() + ')');
            }
            candidate = openServer();
            bindAndRequirePublishedListener(candidate);
            server = candidate;
            requireListeningState();
        } catch (RuntimeException | LinkageError e) {
            state.compareAndSet(State.STARTING, State.FAILED);
            if (candidate != null) {
                closeNetworkServer(candidate);
            }
            throw new IllegalStateException(
                    "Failed to start embedded limbo on IPv4 loopback port " + config.port(), e);
        } finally {
            lifecycleLock.unlock();
        }
    }

    private void requireListeningState() {
        if (!state.compareAndSet(State.STARTING, State.LISTENING)) {
            server = null;
            throw new IllegalStateException(
                    "Embedded limbo startup was cancelled (state=" + state.get() + ')');
        }
    }

    private BoundedNetworkServer openServer() {
        BoundedNetworkServer candidate = BoundedNetworkServer.create(
                LoopbackAddress.socket(config.port()),
                EmbeddedLimboServer::createProtocol,
                protocolRuntime,
                MAX_FRAME_BYTES,
                Math.min(config.maxConnections(), MAX_SOCKET_BACKLOG));
        candidate.setGlobalFlag(BuiltinFlags.READ_TIMEOUT, READ_TIMEOUT_SECONDS);
        candidate.setGlobalFlag(BuiltinFlags.WRITE_TIMEOUT, WRITE_TIMEOUT_SECONDS);
        candidate.addListener(new LimboServerListener());
        return candidate;
    }

    private void bindAndRequirePublishedListener(BoundedNetworkServer candidate) {
        candidate.bind(true);
        requirePublishedListener(candidate);
    }

    private void requirePublishedListener(BoundedNetworkServer candidate) {
        if (!candidate.isListening()) {
            throw new IllegalStateException(
                    "MCProtocolLib did not bind embedded limbo to loopback port " + config.port());
        }
        SocketAddress boundAddress = candidate.awaitLocalAddress(BIND_ADDRESS_TIMEOUT);
        if (!(boundAddress instanceof InetSocketAddress socketAddress)
                || socketAddress.getAddress() == null
                || !socketAddress.getAddress().isLoopbackAddress()
                || socketAddress.getPort() <= 0) {
            throw new IllegalStateException(
                    "Embedded limbo did not publish a valid loopback listener address");
        }
    }

    void expectPlayer(UUID uniqueId, String username) {
        if (state.get() != State.LISTENING) {
            throw new IllegalStateException("Embedded limbo is not accepting redirects");
        }
        expectedRedirects.expect(uniqueId, username);
    }

    boolean isListening() {
        BoundedNetworkServer current = server;
        return state.get() == State.LISTENING && current != null && current.isListening();
    }

    int port() {
        BoundedNetworkServer current = server;
        if (current != null && current.localAddress() instanceof InetSocketAddress address) {
            return address.getPort();
        }
        return config.port();
    }

    int activeConnections() {
        return acceptedSessions.size();
    }

    int playersInGameCount() {
        return playersInGame.get();
    }

    long rejectedConnections() {
        return rejectedConnections.sum();
    }

    long invalidRedirectCount() {
        return invalidRedirects.sum();
    }

    long timedOutConnectionCount() {
        return timedOutConnections.sum();
    }

    @Override
    public void close() {
        lifecycleLock.lock();
        try {
            State previous = state.getAndUpdate(current -> switch (current) {
                case CLOSED, STOPPING -> current;
                default -> State.STOPPING;
            });
            if (previous == State.CLOSED || previous == State.STOPPING) {
                return;
            }

            expectedRedirects.clear();
            BoundedNetworkServer current = server;
            server = null;
            if (current != null) {
                closeNetworkServer(current);
            }
            acceptedSessions.clear();
            playersInGame.set(0);
            state.set(State.CLOSED);
        } finally {
            lifecycleLock.unlock();
        }
    }

    private void closeNetworkServer(BoundedNetworkServer current) {
        try {
            if (!current.closeAndAwait(SHUTDOWN_TIMEOUT)) {
                logger.warn("Embedded limbo Netty event loops did not terminate within {} seconds",
                        SHUTDOWN_TIMEOUT.toSeconds());
            }
        } catch (RuntimeException | LinkageError e) {
            logger.warn("Embedded limbo network shutdown failed", e);
        }
    }

    private static MinecraftProtocol createProtocol() {
        MinecraftProtocol protocol = new MinecraftProtocol(LegacyProtocolCodec.CODEC);
        protocol.setUseDefaultListeners(false);
        return protocol;
    }

    private final class LimboServerListener extends ServerAdapter {
        @Override
        public void sessionAdded(SessionAddedEvent event) {
            Session session = event.getSession();
            if (!isLoopback(session.getRemoteAddress()) || !connectionSlots.tryAcquire()) {
                rejectedConnections.increment();
                session.disconnect(playerMessages.overloaded());
                return;
            }

            acceptedSessions.add(session);
            EmbeddedLimboSession listener = new EmbeddedLimboSession(EmbeddedLimboServer.this);
            session.addListener(listener);
            listener.start(session);
        }

        @Override
        public void sessionRemoved(SessionRemovedEvent event) {
            if (acceptedSessions.remove(event.getSession())) {
                connectionSlots.release();
            }
        }

        private boolean isLoopback(SocketAddress remoteAddress) {
            return remoteAddress instanceof InetSocketAddress socketAddress
                    && socketAddress.getAddress() != null
                    && socketAddress.getAddress().isLoopbackAddress();
        }
    }

    record Config(
            int port, int maxConnections, Duration handshakeTimeout, Duration loginTimeout,
            Duration keepAliveInterval) {

        Config(int port, int maxConnections, Duration handshakeTimeout, Duration loginTimeout) {
            this(port, maxConnections, handshakeTimeout, loginTimeout, KEEP_ALIVE_INTERVAL);
        }

        Config {
            if (port < 0 || port > 65535) throw new IllegalArgumentException("port must be in range 0-65535");
            if (maxConnections <= 0) throw new IllegalArgumentException("maxConnections must be positive");
            if (handshakeTimeout == null || handshakeTimeout.isZero() || handshakeTimeout.isNegative()) {
                throw new IllegalArgumentException("handshakeTimeout must be positive");
            }
            if (loginTimeout == null || loginTimeout.isZero() || loginTimeout.isNegative()) {
                throw new IllegalArgumentException("loginTimeout must be positive");
            }
            if (keepAliveInterval == null || keepAliveInterval.isZero() || keepAliveInterval.isNegative()) {
                throw new IllegalArgumentException("keepAliveInterval must be positive");
            }
        }
    }

    record PlayerMessages(
            Component statusMotd, Component invalidRedirect, Component overloaded, Component timeout) {
        PlayerMessages {
            Objects.requireNonNull(statusMotd, "statusMotd");
            Objects.requireNonNull(invalidRedirect, "invalidRedirect");
            Objects.requireNonNull(overloaded, "overloaded");
            Objects.requireNonNull(timeout, "timeout");
        }
    }

    enum State { NEW, STARTING, LISTENING, STOPPING, FAILED, CLOSED }
}
