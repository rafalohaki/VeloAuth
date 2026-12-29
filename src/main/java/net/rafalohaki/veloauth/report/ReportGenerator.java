package net.rafalohaki.veloauth.report;

import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import com.velocitypowered.api.proxy.server.ServerInfo;
import net.rafalohaki.veloauth.BuildConstants;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.authserver.AuthServerProvider;
import net.rafalohaki.veloauth.config.Settings;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Assembles the full diagnostic report for {@code /vauth report}:
 * <ul>
 *   <li>VeloAuth {@code config.yml} — secrets redacted via {@link ReportRedactor}</li>
 *   <li>Velocity {@code velocity.toml} — secrets redacted via {@link ReportRedactor}</li>
 *   <li>Optional recent proxy logs (tail, capped at 10 MiB) via {@link LogReader}; omitted by default</li>
 *   <li>Metadata: VeloAuth/Velocity/Java versions, online-mode, server count, etc.</li>
 * </ul>
 * The assembled text is ready to be uploaded by {@link McLogsClient}.
 * <p>
 * All file I/O here is blocking — callers must run on a virtual thread.
 */
final class ReportGenerator {

    /** Velocity config file, relative to the proxy root. */
    private static final String VELOCITY_CONFIG_RELATIVE = "velocity.toml";

    private final VeloAuth plugin;
    private final Settings settings;

    ReportGenerator(VeloAuth plugin, Settings settings) {
        this.plugin = plugin;
        this.settings = settings;
    }

    /**
     * Builds the full report text and metadata.
     *
     * @return {@link ReportContent} ready for upload
     */
    ReportContent generate() {
        return generate(captureOperationSettings());
    }

    Settings.OperationSettings captureOperationSettings() {
        return settings.captureOperationSettings();
    }

    ReportContent generate(Settings.OperationSettings operationSettings) {
        StringBuilder sb = new StringBuilder(64 * 1024);

        appendSection(sb, "VeloAuth version", "v" + BuildConstants.VERSION);
        appendSection(sb, "Velocity version", plugin.getServer().getVersion().getVersion());
        appendSection(sb, "Java version", System.getProperty("java.version"));
        appendSection(sb, "Online mode", String.valueOf(plugin.getServer().getConfiguration().isOnlineMode()));
        appendSection(sb, "Server count", String.valueOf(plugin.getServer().getAllServers().size()));
        appendSection(sb, "Players online", String.valueOf(plugin.getServer().getPlayerCount()));
        appendSection(
                sb,
                "Pending restart changes",
                operationSettings.pendingRestartChanges().isEmpty()
                        ? "none"
                        : String.join(", ", operationSettings.pendingRestartChanges()));

        appendSection(sb, "VeloAuth config.yml (secrets redacted)", readAndRedactPluginConfig());
        appendSection(sb, "velocity.toml (secrets redacted)", readAndRedactVelocityConfig());
        appendSection(sb, "Recent proxy logs", readLogs(operationSettings.report()));

        return new ReportContent(sb.toString(), buildMetadata(operationSettings));
    }

    private String readAndRedactPluginConfig() {
        return readAndRedact(settings.getConfigFile(), "config.yml");
    }

    private String readAndRedactVelocityConfig() {
        return readAndRedact(resolveVelocityConfigPath(), VELOCITY_CONFIG_RELATIVE);
    }

    private static String readAndRedact(Path file, String fileName) {
        if (!Files.isRegularFile(file)) {
            return "[" + fileName + " not found at " + file + "]";
        }
        try {
            String raw = Files.readString(file, StandardCharsets.UTF_8);
            return ReportRedactor.redact(raw);
        } catch (IOException e) {
            return "[failed to read " + fileName + ": " + e.getMessage() + "]";
        }
    }

    private String readLogs(Settings.ReportSettings reportSettings) {
        if (!reportSettings.includeLogs()) {
            return "[omitted — set report.include-logs: true to include locally redacted logs]";
        }
        Path logPath = LogReader.resolveLogPath(plugin.getDataDirectory());
        Optional<String> logs = LogReader.readTail(logPath);
        return logs.map(ReportRedactor::redactLog)
                .orElse("[log file not found at " + logPath + "]");
    }

    private Path resolveVelocityConfigPath() {
        return LogReader.resolveProxyRoot(plugin.getDataDirectory()).resolve(VELOCITY_CONFIG_RELATIVE);
    }

    private List<McLogsClient.MetadataEntry> buildMetadata(
            Settings.OperationSettings operationSettings) {
        ProxyServer server = plugin.getServer();
        List<McLogsClient.MetadataEntry> meta = new ArrayList<>();
        addVisible(meta, "veloauth_version", "v" + BuildConstants.VERSION, "VeloAuth");
        addVisible(meta, "velocity_version", server.getVersion().getVersion(), "Velocity");
        addVisible(meta, "java_version", System.getProperty("java.version"), "Java");
        addVisible(meta, "online_mode", server.getConfiguration().isOnlineMode(), "Online mode");
        addVisible(meta, "server_count", server.getAllServers().size(), "Servers");
        addVisible(meta, "players_online", server.getPlayerCount(), "Players online");
        addVisible(meta, "database_type", settings.getDatabaseStorageType(), "Database");
        addVisible(meta, "ping_timeout_ms", operationSettings.connection().pingTimeoutMillis(),
                "Ping timeout (ms)");
        addVisible(meta, "global_fallback", operationSettings.connection().globalFallback(),
                "Global fallback");
        addVisible(meta, "strict_forced_hosts", operationSettings.connection().strictForcedHosts(),
                "Strict forced hosts");
        Settings.PremiumSettings premiumSettings = operationSettings.premium();
        addVisible(meta, "premium_check", premiumSettings.isCheckEnabled(), "Premium check");
        addVisible(meta, "allow_cracked_on_premium_nicks",
                premiumSettings.isAllowCrackedOnPremiumNicks(), "Allow cracked on premium nicks");
        addVisible(meta, "premium_default_mode",
                premiumSettings.getDefaultMode().configName(), "Default premium mode");
        addVisible(meta, "premium_bypass_auth_server",
                premiumSettings.isBypassAuthServer(), "Premium auth-server bypass");
        addVisible(meta, "pending_restart_changes",
                operationSettings.pendingRestartChanges().isEmpty()
                        ? "none"
                        : String.join(",", operationSettings.pendingRestartChanges()),
                "Pending restart");
        addReleaseMetadata(meta);
        // Hidden metadata — useful for support but not displayed on the public page.
        AuthServerProvider authServerProvider = plugin.getAuthServerProvider();
        String authServerName = authServerProvider == null
                ? settings.getAuthServerName() : authServerProvider.serverName();
        String authServerMode = authServerProvider == null
                ? settings.getAuthServerMode().getConfigValue()
                : authServerProvider.mode().getConfigValue();
        addHidden(meta, "auth_server", authServerName);
        addHidden(meta, "auth_server_mode", authServerMode);
        if (authServerProvider != null) {
            addHidden(meta, "auth_server_client_compatibility",
                    authServerProvider.compatibilityDescription());
        }
        addHidden(meta, "try_list", server.getConfiguration().getAttemptConnectionOrder().toString());
        List<String> serverNames = server.getAllServers().stream()
                .map(RegisteredServer::getServerInfo)
                .map(ServerInfo::getName)
                .toList();
        addHidden(meta, "servers", String.join(", ", serverNames));
        return meta;
    }

    private void addReleaseMetadata(List<McLogsClient.MetadataEntry> meta) {
        plugin.getLatestPluginRelease().ifPresent(release -> {
            addVisible(meta, "latest_version", release.latestVersion(), "Latest release");
            addVisible(meta, "update_available", release.updateAvailable(), "Update available");
        });
    }

    private static void addVisible(List<McLogsClient.MetadataEntry> meta, String key, Object value, String label) {
        meta.add(McLogsClient.MetadataEntry.visible(key, value, label));
    }

    private static void addHidden(List<McLogsClient.MetadataEntry> meta, String key, Object value) {
        meta.add(McLogsClient.MetadataEntry.hidden(key, value));
    }

    private static void appendSection(StringBuilder sb, String title, String body) {
        sb.append("===== ").append(title).append(" =====\n");
        sb.append(body);
        if (!body.endsWith("\n")) {
            sb.append('\n');
        }
        sb.append('\n');
    }

    /** Carrier for the assembled report — the text body and the mclo.gs metadata entries. */
    record ReportContent(String body, List<McLogsClient.MetadataEntry> metadata) {
    }
}
