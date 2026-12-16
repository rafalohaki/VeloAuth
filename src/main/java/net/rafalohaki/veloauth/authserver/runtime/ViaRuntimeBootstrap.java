package net.rafalohaki.veloauth.authserver.runtime;

import com.viaversion.viaversion.ViaManagerImpl;
import com.viaversion.viaversion.api.Via;
import com.viaversion.viaversion.api.connection.UserConnection;
import com.viaversion.viaversion.api.platform.ViaPlatformLoader;
import com.viaversion.viaversion.api.protocol.packet.PacketWrapper;
import com.viaversion.viaversion.api.protocol.version.ProtocolVersion;
import com.viaversion.viaversion.api.protocol.version.VersionProvider;
import com.viaversion.viaversion.api.type.Types;
import com.viaversion.viaversion.commands.ViaCommandHandler;
import com.viaversion.viaversion.configuration.AbstractViaConfig;
import com.viaversion.viaversion.platform.NoopInjector;
import com.viaversion.viaversion.platform.UserConnectionViaVersionPlatform;
import com.viaversion.viaversion.platform.ViaChannelInitializer;
import com.viaversion.viaversion.platform.ViaDecodeHandler;
import com.viaversion.viaversion.platform.ViaEncodeHandler;
import com.viaversion.viaversion.protocol.version.BaseVersionProvider;
import com.viaversion.viaversion.protocols.base.ClientboundLoginPackets;
import io.netty.channel.Channel;
import io.netty.channel.ChannelPipeline;
import io.netty.util.AttributeKey;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;

/**
 * Child-classloader entry point for ViaVersion. This class must never be referenced directly by
 * the main plugin; {@code ManagedProtocolRuntime} loads a private copy beside the verified JAR.
 */
public final class ViaRuntimeBootstrap implements AutoCloseable {

    private static final int MINIMUM_PROTOCOL = 47; // Minecraft 1.8.x
    private static final String MINIMUM_VERSION_NAME = "1.8";
    private static final String MC_PROTOCOL_CODEC = "codec";
    private static final String CHANNEL_PARAM = "channel";
    private static final String VIA_VERSION_SYSTEM_PROPERTY = "ViaVersion";
    private static final String ENCODER_NAME = "veloauth-via-encoder";
    private static final String DECODER_NAME = "veloauth-via-decoder";
    private static final String VELOCITY_FORWARDING_CHANNEL = "velocity:player_info";
    private static final AttributeKey<UserConnection> CONNECTION_KEY =
            AttributeKey.valueOf(ViaRuntimeBootstrap.class, "user-connection");
    private static final ReentrantLock SYSTEM_PROPERTY_LOCK = new ReentrantLock();

    private final Set<Integer> supportedProtocols;
    private final int maximumProtocol;
    private final String maximumVersionName;
    private final org.slf4j.Logger logger;
    private final AtomicBoolean closed = new AtomicBoolean();

    /** Initializes the private ViaVersion manager and waits for every required mapping. */
    public ViaRuntimeBootstrap(Path configDirectory, org.slf4j.Logger logger, String pluginVersion) {
        java.util.Objects.requireNonNull(logger, "logger");
        java.util.Objects.requireNonNull(configDirectory, "configDirectory");
        java.util.Objects.requireNonNull(pluginVersion, "pluginVersion");
        this.logger = logger;
        try {
            Files.createDirectories(configDirectory);
        } catch (IOException e) {
            throw new IllegalStateException("Unable to create embedded protocol runtime directory", e);
        }

        EmbeddedPlatform platform = new EmbeddedPlatform(
                configDirectory.toFile(), pluginVersion);
        initializeManager(platform);
        boolean initialized = false;
        try {
            ViaProtocolDiscovery matrix = ViaProtocolDiscovery.awaitReady();
            supportedProtocols = matrix.supportedProtocols();
            maximumProtocol = matrix.maximumProtocol();
            maximumVersionName = matrix.maximumVersionName();
            logger.info("Embedded protocol translator ready (Minecraft {}-{}, {} protocol IDs)",
                    MINIMUM_VERSION_NAME, maximumVersionName,
                    supportedProtocols.size());
            initialized = true;
        } finally {
            if (!initialized) {
                destroyManager();
            }
        }
    }

    public boolean supportsProtocol(int protocol) {
        return !closed.get() && supportedProtocols.contains(protocol);
    }

    public int minimumProtocol() {
        return MINIMUM_PROTOCOL;
    }

    public int maximumProtocol() {
        return maximumProtocol;
    }

    public String minimumVersionName() {
        return MINIMUM_VERSION_NAME;
    }

    public String maximumVersionName() {
        return maximumVersionName;
    }

    /** Adds ViaVersion between MCProtocolLib's frame codecs and packet codec. */
    public void inject(Channel channel) {
        java.util.Objects.requireNonNull(channel, CHANNEL_PARAM);
        if (closed.get()) {
            throw new IllegalStateException("Embedded protocol translator is closed");
        }
        ChannelPipeline pipeline = requireInjectablePipeline(channel);
        UserConnection connection = registerConnection(channel);
        try {
            installHandlers(pipeline, connection);
        } catch (RuntimeException | LinkageError failure) {
            channel.attr(CONNECTION_KEY).compareAndSet(connection, null);
            throw failure;
        }
    }

    private static ChannelPipeline requireInjectablePipeline(Channel channel) {
        ChannelPipeline pipeline = channel.pipeline();
        if (pipeline.get(MC_PROTOCOL_CODEC) == null) {
            throw new IllegalStateException("MCProtocolLib packet codec is missing from the channel pipeline");
        }
        if (pipeline.get(ENCODER_NAME) != null || pipeline.get(DECODER_NAME) != null) {
            throw new IllegalStateException("Embedded protocol translator was already injected");
        }
        return pipeline;
    }

    private static UserConnection registerConnection(Channel channel) {
        UserConnection connection = ViaChannelInitializer.createUserConnection(channel, false);
        if (!channel.attr(CONNECTION_KEY).compareAndSet(null, connection)) {
            throw new IllegalStateException("Embedded protocol connection is already registered");
        }
        return connection;
    }

    private static void installHandlers(ChannelPipeline pipeline, UserConnection connection) {
        pipeline.addBefore(MC_PROTOCOL_CODEC, DECODER_NAME, new ViaDecodeHandler(connection));
        pipeline.addBefore(MC_PROTOCOL_CODEC, ENCODER_NAME, new ViaEncodeHandler(connection));
    }

    /** Returns the protocol negotiated by ViaVersion for this connection. */
    public int clientProtocol(Channel channel) {
        UserConnection connection = requireConnection(channel);
        int protocol = connection.getProtocolInfo().protocolVersion().getVersion();
        if (!supportsProtocol(protocol)) {
            throw new IllegalStateException(
                    "Embedded protocol connection negotiated an unsupported protocol " + protocol);
        }
        return protocol;
    }

    /** Sends a login query directly in the negotiated client protocol without exposing the secret. */
    public void sendVelocityForwardingRequest(
            Channel channel, int transactionId, Runnable loginContinuation) {
        java.util.Objects.requireNonNull(channel, CHANNEL_PARAM);
        java.util.Objects.requireNonNull(loginContinuation, "loginContinuation");
        UserConnection connection = requireConnection(channel);
        if (connection.getProtocolInfo().protocolVersion().olderThan(ProtocolVersion.v1_13)) {
            loginContinuation.run();
            return;
        }

        PacketWrapper request = PacketWrapper.create(ClientboundLoginPackets.CUSTOM_QUERY, connection);
        request.write(Types.VAR_INT, transactionId);
        request.write(Types.STRING, VELOCITY_FORWARDING_CHANNEL);
        request.write(Types.REMAINING_BYTES, new byte[0]);
        request.sendFutureRaw().addListener(result -> handleForwardingRequestCompletion(
                channel, transactionId, loginContinuation, logger, result));
    }

    static void handleForwardingRequestCompletion(
            Channel channel,
            int transactionId,
            Runnable loginContinuation,
            org.slf4j.Logger logger,
            io.netty.util.concurrent.Future<?> result) {
        if (result.isSuccess()) {
            loginContinuation.run();
            return;
        }
        Throwable cause = result.cause();
        if (cause == null) {
            logger.warn("Failed to send Velocity forwarding request {} without a reported cause"
                            + " - closing embedded channel",
                    transactionId);
        } else {
            logger.warn("Failed to send Velocity forwarding request {} - closing embedded channel",
                    transactionId, cause);
        }
        channel.close();
    }

    private UserConnection requireConnection(Channel channel) {
        java.util.Objects.requireNonNull(channel, CHANNEL_PARAM);
        UserConnection connection = channel.attr(CONNECTION_KEY).get();
        if (connection == null) {
            throw new IllegalStateException("Embedded protocol connection is not registered");
        }
        return connection;
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        destroyManager();
    }

    private static void destroyManager() {
        ((ViaManagerImpl) Via.getManager()).destroy();
    }

    private static void initializeManager(EmbeddedPlatform platform) {
        SYSTEM_PROPERTY_LOCK.lock();
        String previous = System.getProperty(VIA_VERSION_SYSTEM_PROPERTY);
        try {
            System.clearProperty(VIA_VERSION_SYSTEM_PROPERTY);
            ViaManagerImpl.initAndLoad(
                    platform,
                    new EmbeddedInjector(),
                    new ViaCommandHandler(false),
                    new EmbeddedPlatformLoader());
        } finally {
            if (previous == null) {
                System.clearProperty(VIA_VERSION_SYSTEM_PROPERTY);
            } else {
                System.setProperty(VIA_VERSION_SYSTEM_PROPERTY, previous);
            }
            SYSTEM_PROPERTY_LOCK.unlock();
        }
    }

    private static final class EmbeddedInjector extends NoopInjector {
        @Override
        public ProtocolVersion getServerProtocolVersion() {
            return ProtocolVersion.v1_8;
        }

        @Override
        public SortedSet<ProtocolVersion> getServerProtocolVersions() {
            TreeSet<ProtocolVersion> protocols = new TreeSet<>();
            protocols.add(ProtocolVersion.v1_8);
            return Collections.unmodifiableSortedSet(protocols);
        }

        @Override
        public String getEncoderName() {
            return ENCODER_NAME;
        }

        @Override
        public String getDecoderName() {
            return DECODER_NAME;
        }
    }

    private static final class EmbeddedPlatformLoader implements ViaPlatformLoader {
        @Override
        public void load() {
            Via.getManager().getProviders().use(VersionProvider.class, new BaseVersionProvider() {
                @Override
                public ProtocolVersion getClosestServerProtocol(UserConnection connection) {
                    return ProtocolVersion.v1_8;
                }
            });
        }

        @Override
        public void unload() {
            // The private ViaVersion scheduler and connection manager are destroyed by the manager.
        }
    }

    private static final class EmbeddedPlatform extends UserConnectionViaVersionPlatform {
        private final String pluginVersion;

        private EmbeddedPlatform(File dataFolder, String pluginVersion) {
            super(dataFolder);
            this.pluginVersion = pluginVersion;
        }

        @Override
        protected AbstractViaConfig createConfig() {
            return new EmbeddedViaConfig(
                    new File(getDataFolder(), "viaversion.yml"), createLogger("ViaVersion-Config"));
        }

        @Override
        public java.util.logging.Logger createLogger(String name) {
            java.util.logging.Logger jul = java.util.logging.Logger.getAnonymousLogger();
            jul.setUseParentHandlers(false);
            jul.setLevel(Level.ALL);
            jul.addHandler(new Slf4jHandler(LoggerFactory.getLogger("VeloAuth." + name)));
            return jul;
        }

        @Override
        public boolean isProxy() {
            return false;
        }

        @Override
        public String getPlatformName() {
            return "VeloAuth Embedded Limbo";
        }

        @Override
        public String getPlatformVersion() {
            return pluginVersion;
        }

        @Override
        public boolean kickPlayer(UserConnection connection, String message) {
            connection.getChannel().close();
            return true;
        }
    }

    private static final class EmbeddedViaConfig extends AbstractViaConfig {
        private EmbeddedViaConfig(File configFile, java.util.logging.Logger logger) {
            super(configFile, logger);
        }

        @Override
        public void reload() {
            super.reload();
            setCheckForUpdates(false);
        }

        @Override
        public boolean isCheckForUpdates() {
            return false;
        }

        @Override
        public boolean isSimulatePlayerTick() {
            return false;
        }

        @Override
        public int get1_13TabCompleteDelay() {
            return 0;
        }

        @Override
        public boolean enforceSecureChat() {
            // Embedded limbo has no player-chat surface; Velocity owns its authentication commands.
            return true;
        }
    }

    private static final class Slf4jHandler extends Handler {
        private final org.slf4j.Logger delegate;

        private Slf4jHandler(org.slf4j.Logger delegate) {
            this.delegate = delegate;
        }

        @Override
        public void publish(LogRecord logRecord) {
            if (logRecord == null || !isLoggable(logRecord)) {
                return;
            }
            String message = logRecord.getMessage();
            Throwable thrown = logRecord.getThrown();
            if (logRecord.getLevel().intValue() >= Level.SEVERE.intValue()) {
                delegate.error(message, thrown);
            } else if (logRecord.getLevel().intValue() >= Level.WARNING.intValue()) {
                delegate.warn(message, thrown);
            } else if (logRecord.getLevel().intValue() >= Level.INFO.intValue()) {
                delegate.info(message, thrown);
            } else {
                delegate.debug(message, thrown);
            }
        }

        @Override
        public void flush() {
            // SLF4J owns flushing.
        }

        @Override
        public void close() {
            // SLF4J owns lifecycle.
        }
    }
}
