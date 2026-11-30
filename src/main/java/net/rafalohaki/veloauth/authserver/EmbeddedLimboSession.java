package net.rafalohaki.veloauth.authserver;

import org.geysermc.mcprotocollib.auth.GameProfile;
import org.geysermc.mcprotocollib.network.NetworkConstants;
import org.geysermc.mcprotocollib.network.Session;
import org.geysermc.mcprotocollib.network.event.session.DisconnectedEvent;
import org.geysermc.mcprotocollib.network.event.session.DisconnectingEvent;
import org.geysermc.mcprotocollib.network.event.session.SessionAdapter;
import org.geysermc.mcprotocollib.network.packet.Packet;
import org.geysermc.mcprotocollib.protocol.MinecraftConstants;
import org.geysermc.mcprotocollib.protocol.MinecraftProtocol;
import org.geysermc.mcprotocollib.protocol.data.ProtocolState;

import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Handshake, login and placeholder-game state for one accepted loopback connection. */
final class EmbeddedLimboSession extends SessionAdapter {

    private static final LegacyProtocolCodec.JoinGame JOIN_GAME = new LegacyProtocolCodec.JoinGame(1);
    private static final LegacyProtocolCodec.PlayerAbilities SPECTATOR_ABILITIES =
            new LegacyProtocolCodec.PlayerAbilities(true, true, true, false, 0.05F, 0.1F);
    private static final LegacyProtocolCodec.PluginMessage SERVER_BRAND =
            new LegacyProtocolCodec.PluginMessage("MC|Brand", "VeloAuth");
    // Modern clients can remain on Loading terrain when spawned inside an unloaded void world.
    // Preserve the native 1.8 position and place translated connections above the world instead.
    private static final LegacyProtocolCodec.PlayerPosition LEGACY_INITIAL_POSITION =
            new LegacyProtocolCodec.PlayerPosition(0.5, 64.0, 0.5, 0.0F, 0.0F);
    private static final LegacyProtocolCodec.PlayerPosition TRANSLATED_INITIAL_POSITION =
            new LegacyProtocolCodec.PlayerPosition(0.5, 400.0, 0.5, 0.0F, 0.0F);

    private final EmbeddedLimboServer owner;
    private final AtomicBoolean enteredGame = new AtomicBoolean();
    private boolean loginReceived;
    private boolean keepAlivePending;
    private int keepAliveChallenge;
    private ScheduledFuture<?> phaseTimeoutTask;
    private ScheduledFuture<?> keepAliveTask;

    EmbeddedLimboSession(EmbeddedLimboServer owner) { this.owner = owner; }

    void start(Session session) {
        phaseTimeoutTask = session.getChannel().eventLoop().schedule(
                () -> timeout(session), owner.config.handshakeTimeout().toMillis(), TimeUnit.MILLISECONDS);
    }

    @Override
    public void packetReceived(Session session, Packet packet) {
        ProtocolState protocolState = session.getPacketProtocol().getInboundState();
        switch (protocolState) {
            case HANDSHAKE -> handleHandshake(session, packet);
            case STATUS -> handleStatus(session, packet);
            case LOGIN -> handleLogin(session, packet);
            case GAME -> handleGame(session, packet);
            case CONFIGURATION -> reject(session);
        }
    }

    private void handleHandshake(Session session, Packet packet) {
        if (!(packet instanceof LegacyProtocolCodec.Handshake handshake)) {
            reject(session);
            return;
        }
        cancelPhaseTimeout();
        MinecraftProtocol protocol = session.getPacketProtocol();
        if (handshake.protocolVersion() != EmbeddedLimboServer.PROTOCOL_VERSION) {
            reject(session);
            return;
        }
        if (handshake.intent() == LegacyProtocolCodec.Intent.STATUS) {
            protocol.setOutboundState(ProtocolState.STATUS);
            session.switchInboundState(() -> protocol.setInboundState(ProtocolState.STATUS));
            return;
        }

        protocol.setOutboundState(ProtocolState.LOGIN);
        phaseTimeoutTask = session.getChannel().eventLoop().schedule(
                () -> timeout(session), owner.config.loginTimeout().toMillis(), TimeUnit.MILLISECONDS);
        session.switchInboundState(() -> protocol.setInboundState(ProtocolState.LOGIN));
    }

    private void handleStatus(Session session, Packet packet) {
        if (packet instanceof LegacyProtocolCodec.StatusRequest) {
            session.send(new LegacyProtocolCodec.StatusResponse(
                    "VeloAuth " + owner.protocolRuntime.minimumVersionName() + '-'
                            + owner.protocolRuntime.maximumVersionName(),
                    owner.playerMessages.statusMotd(), owner.config.maxConnections(),
                    owner.playersInGame.get()));
        } else if (packet instanceof LegacyProtocolCodec.Ping(long value)) {
            session.send(new LegacyProtocolCodec.Pong(value));
        }
    }

    private void handleLogin(Session session, Packet packet) {
        if (!(packet instanceof LegacyProtocolCodec.LoginStart(String username)) || loginReceived) {
            reject(session);
            return;
        }
        loginReceived = true;
        ExpectedRedirectRegistry.ExpectedPlayer expected = owner.expectedRedirects
                .consume(username)
                .orElse(null);
        if (expected == null) {
            owner.invalidRedirects.increment();
            reject(session);
            return;
        }

        GameProfile profile = new GameProfile(expected.uniqueId(), expected.username());
        session.setFlag(MinecraftConstants.PROFILE_KEY, profile);
        owner.protocolRuntime.sendVelocityForwardingRequest(
                session.getChannel(),
                0,
                () -> sendLoginSuccess(session, expected));
    }

    private void sendLoginSuccess(
            Session session, ExpectedRedirectRegistry.ExpectedPlayer expected) {
        if (!session.isConnected()) {
            return;
        }
        session.send(new LegacyProtocolCodec.LoginSuccess(expected.uniqueId(), expected.username()),
                () -> enterGame(session));
    }

    private void enterGame(Session session) {
        if (!session.isConnected() || !enteredGame.compareAndSet(false, true)) {
            return;
        }
        MinecraftProtocol protocol = session.getPacketProtocol();
        protocol.setOutboundState(ProtocolState.GAME);
        session.switchInboundState(() -> protocol.setInboundState(ProtocolState.GAME));
        cancelPhaseTimeout();
        if (session.getChannel().pipeline().get(NetworkConstants.READ_TIMEOUT_NAME) != null) {
            // GAME liveness is owned by the protocol keepalive below. Removing MCProtocolLib's
            // duplicate read timeout also releases its persistent per-channel scheduled task.
            session.getChannel().pipeline().remove(NetworkConstants.READ_TIMEOUT_NAME);
        }
        owner.playersInGame.incrementAndGet();
        session.send(JOIN_GAME);
        session.send(SPECTATOR_ABILITIES);
        session.send(SERVER_BRAND);
        session.send(owner.protocolRuntime.clientProtocol(session.getChannel())
                == EmbeddedLimboServer.PROTOCOL_VERSION
                ? LEGACY_INITIAL_POSITION
                : TRANSLATED_INITIAL_POSITION);
        keepAliveTask = session.getChannel().eventLoop().scheduleAtFixedRate(
                () -> tickKeepAlive(session),
                owner.config.keepAliveInterval().toMillis(),
                owner.config.keepAliveInterval().toMillis(),
                TimeUnit.MILLISECONDS);
    }

    private void handleGame(Session session, Packet packet) {
        if (!(packet instanceof LegacyProtocolCodec.KeepAlive(int challenge))) {
            return;
        }
        if (!keepAlivePending || challenge != keepAliveChallenge) {
            reject(session);
            return;
        }
        keepAlivePending = false;
    }

    private void tickKeepAlive(Session session) {
        if (!session.isConnected()) {
            if (keepAliveTask != null) {
                keepAliveTask.cancel(false);
            }
            keepAliveTask = null;
            return;
        }
        if (keepAlivePending) {
            timeout(session);
            return;
        }
        keepAlivePending = true;
        keepAliveChallenge = ThreadLocalRandom.current().nextInt();
        session.send(new LegacyProtocolCodec.KeepAlive(keepAliveChallenge));
    }

    private void timeout(Session session) {
        owner.timedOutConnections.increment();
        session.disconnect(owner.playerMessages.timeout());
    }

    private void reject(Session session) {
        session.disconnect(owner.playerMessages.invalidRedirect());
    }

    @Override
    public void disconnecting(DisconnectingEvent event) {
        if (event.getSession().getPacketProtocol().getOutboundState() == ProtocolState.LOGIN) {
            event.getSession().send(new LegacyProtocolCodec.LoginDisconnect(event.getReason()));
        }
    }

    @Override
    public void disconnected(DisconnectedEvent event) {
        cancelPhaseTimeout();
        if (keepAliveTask != null) {
            keepAliveTask.cancel(false);
        }
        keepAliveTask = null;
        if (enteredGame.compareAndSet(true, false)) {
            owner.playersInGame.decrementAndGet();
        }
    }

    private void cancelPhaseTimeout() {
        if (phaseTimeoutTask != null) {
            phaseTimeoutTask.cancel(false);
        }
        phaseTimeoutTask = null;
    }
}
