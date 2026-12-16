package net.rafalohaki.veloauth.report;

import com.velocitypowered.api.proxy.ProxyServer;
import net.rafalohaki.veloauth.VeloAuth;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.update.ModrinthVersionClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ReportGeneratorTest {

    @TempDir
    Path tempDir;

    @Test
    void generate_logsDisabledByDefault_doesNotReadProxyLog() throws Exception {
        Path dataDirectory = createProxyLayout("sensitive-runtime-token");
        Settings settings = new Settings(dataDirectory);
        VeloAuth plugin = pluginMock(dataDirectory);

        String report = new ReportGenerator(plugin, settings).generate().body();

        assertFalse(report.contains("sensitive-runtime-token"));
        assertTrue(report.contains("report.include-logs"));
    }

    @Test
    void generate_logsExplicitlyEnabled_appliesBestEffortRedaction() throws Exception {
        Path dataDirectory = createProxyLayout("Authorization: Bearer sensitive-runtime-token");
        Files.writeString(dataDirectory.resolve("config.yml"), "report:\n  include-logs: true\n");
        Settings settings = new Settings(dataDirectory);
        assertTrue(settings.load());
        VeloAuth plugin = pluginMock(dataDirectory);

        String report = new ReportGenerator(plugin, settings).generate().body();

        assertFalse(report.contains("sensitive-runtime-token"));
        assertTrue(report.contains("Bearer <redacted>"));
    }

    @Test
    void generate_premiumBypassEnabled_exposesEffectiveRoutingPolicyInMetadata() throws Exception {
        Path dataDirectory = createProxyLayout("normal log line");
        Files.writeString(dataDirectory.resolve("config.yml"), """
                premium:
                  bypass-auth-server: true
                """);
        Settings settings = new Settings(dataDirectory);
        assertTrue(settings.load());
        VeloAuth plugin = pluginMock(dataDirectory);

        ReportGenerator.ReportContent report = new ReportGenerator(plugin, settings).generate();

        assertTrue(report.metadata().stream().anyMatch(entry ->
                        entry.key().equals("premium_bypass_auth_server")
                                && Boolean.TRUE.equals(entry.value())
                                && entry.visible()),
                "Support metadata should show the effective premium routing policy");
    }

    @Test
    void generate_backendRouting_exposesActiveRoutingFlags() throws Exception {
        Path dataDirectory = createProxyLayout("normal log line");
        Files.writeString(dataDirectory.resolve("config.yml"), """
                connection:
                  global-fallback: false
                  strict-forced-hosts: true
                """);
        Settings settings = new Settings(dataDirectory);
        assertTrue(settings.load());
        VeloAuth plugin = pluginMock(dataDirectory);

        ReportGenerator.ReportContent report = new ReportGenerator(plugin, settings).generate();

        assertTrue(report.metadata().stream().anyMatch(entry ->
                        entry.key().equals("global_fallback") && Boolean.FALSE.equals(entry.value())),
                "Support metadata should show whether the global fallback is enabled");
        assertTrue(report.metadata().stream().anyMatch(entry ->
                        entry.key().equals("strict_forced_hosts") && Boolean.TRUE.equals(entry.value())),
                "Support metadata should show whether strict forced hosts are enabled");
    }

    @Test
    void generate_restartOnlyReload_exposesPendingGroupWithoutMisreportingActiveValue() throws Exception {
        Path dataDirectory = createProxyLayout("normal log line");
        Path configFile = dataDirectory.resolve("config.yml");
        Files.writeString(configFile, """
                connection:
                  ping-timeout-ms: 3000
                """);
        Settings settings = new Settings(dataDirectory);
        assertTrue(settings.load());
        Files.writeString(configFile, """
                connection:
                  ping-timeout-ms: 4000
                """);
        assertTrue(settings.load());
        VeloAuth plugin = pluginMock(dataDirectory);

        ReportGenerator.ReportContent report = new ReportGenerator(plugin, settings).generate();

        assertTrue(report.body().contains("Pending restart changes"));
        assertTrue(report.body().contains("connection"));
        assertTrue(report.metadata().stream().anyMatch(entry ->
                entry.key().equals("ping_timeout_ms") && Integer.valueOf(3000).equals(entry.value())),
                "Report metadata must describe the active connection settings");
        assertTrue(report.metadata().stream().anyMatch(entry ->
                entry.key().equals("pending_restart_changes")
                        && "connection".equals(entry.value())),
                "Report metadata must identify the valid configured change waiting for restart");
    }

    @Test
    void generate_noSuccessfulReleaseComparison_omitsUpdateMetadata() throws Exception {
        Path dataDirectory = createProxyLayout("normal log line");
        Settings settings = new Settings(dataDirectory);
        VeloAuth plugin = pluginMock(dataDirectory);
        when(plugin.getLatestPluginRelease()).thenReturn(Optional.empty());

        ReportGenerator.ReportContent report = new ReportGenerator(plugin, settings).generate();

        assertFalse(report.metadata().stream().anyMatch(entry ->
                entry.key().equals("latest_version") || entry.key().equals("update_available")));
    }

    @Test
    void generate_successfulReleaseComparison_exposesLatestVersionMetadata() throws Exception {
        Path dataDirectory = createProxyLayout("normal log line");
        Settings settings = new Settings(dataDirectory);
        VeloAuth plugin = pluginMock(dataDirectory);
        when(plugin.getLatestPluginRelease()).thenReturn(Optional.of(
                new ModrinthVersionClient.Release("1.4.0", true)));

        ReportGenerator.ReportContent report = new ReportGenerator(plugin, settings).generate();

        assertTrue(report.metadata().stream().anyMatch(entry ->
                        entry.key().equals("latest_version")
                                && "1.4.0".equals(entry.value())
                                && entry.visible()),
                "A successful comparison should expose the observed latest release");
        assertTrue(report.metadata().stream().anyMatch(entry ->
                        entry.key().equals("update_available")
                                && Boolean.TRUE.equals(entry.value())),
                "A successful comparison should expose whether an update is available");
    }

    private Path createProxyLayout(String logLine) throws Exception {
        Path dataDirectory = tempDir.resolve("plugins").resolve("veloauth");
        Files.createDirectories(dataDirectory);
        Files.createDirectories(tempDir.resolve("logs"));
        Files.writeString(tempDir.resolve("logs").resolve("latest.log"), logLine);
        return dataDirectory;
    }

    private static VeloAuth pluginMock(Path dataDirectory) {
        VeloAuth plugin = mock(VeloAuth.class);
        ProxyServer server = mock(ProxyServer.class, RETURNS_DEEP_STUBS);
        when(plugin.getDataDirectory()).thenReturn(dataDirectory);
        when(plugin.getServer()).thenReturn(server);
        when(server.getVersion().getVersion()).thenReturn("test");
        when(server.getAllServers()).thenReturn(Set.of());
        when(server.getConfiguration().getAttemptConnectionOrder()).thenReturn(List.of());
        return plugin;
    }
}
