package net.rafalohaki.veloauth.report;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link ReportRedactor}.
 * Verifies that secrets in YAML ({@code config.yml}) and TOML ({@code velocity.toml})
 * are redacted before upload, and that non-secret values are preserved.
 */
class ReportRedactorTest {

    @Test
    void redactYaml_quotedPassword_replaced() {
        String input = "database:\n  password: \"mySecret123\"\n  user: veloauth\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("password: \"<redacted>\""), () -> "Expected redacted password, got: " + result);
        assertFalse(result.contains("mySecret123"), () -> "Secret leaked in: " + result);
        assertTrue(result.contains("user: veloauth"), () -> "Non-secret user was redacted: " + result);
    }

    @Test
    void redactYaml_unquotedPassword_replaced() {
        String input = "  password: mySecret123\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("password: <redacted>"), () -> "Expected redacted password, got: " + result);
        assertFalse(result.contains("mySecret123"), () -> "Secret leaked in: " + result);
    }

    @Test
    void redactYaml_emptyPassword_replaced() {
        String input = "  password: \"\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("password: \"<redacted>\""), () -> "Expected redacted empty password, got: " + result);
    }

    @Test
    void redactYaml_singleQuotedPassword_replaced() {
        String input = "  password: 'mySecret'\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("password: '<redacted>'"), () -> "Expected single-quoted redacted, got: " + result);
        assertFalse(result.contains("mySecret"), () -> "Secret leaked in: " + result);
    }

    @Test
    void redactYaml_quotedKey_replaced() {
        String input = "database:\n  \"password\": \"hunter2\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("\"password\": \"<redacted>\""), () -> "Expected redacted quoted key, got: " + result);
        assertFalse(result.contains("hunter2"), () -> "Secret leaked in: " + result);
    }

    @Test
    void redactYaml_flowMappingSecret_replaced() {
        String input = "database: { user: u, password: hunter2 }\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("user: u"), () -> "Non-secret flow value was redacted: " + result);
        assertTrue(result.contains("password: <redacted>"), () -> "Expected redacted flow value, got: " + result);
        assertFalse(result.contains("hunter2"), () -> "Secret leaked in: " + result);
    }

    @Test
    void redactYaml_webhookUrl_replaced() {
        String input = "discord:\n  webhook-url: \"https://discord.com/api/webhooks/123/abc\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("webhook-url: \"<redacted>\""), () -> "Expected redacted webhook, got: " + result);
        assertFalse(result.contains("discord.com/api/webhooks"), () -> "Webhook URL leaked in: " + result);
    }

    @Test
    void redactYaml_sslPassword_replaced() {
        String input = "  ssl-password: \"sslSecret\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("ssl-password: \"<redacted>\""), () -> "Expected redacted ssl-password, got: " + result);
        assertFalse(result.contains("sslSecret"), () -> "SSL password leaked in: " + result);
    }

    @Test
    void redactToml_forwardingSecret_replaced() {
        String input = "forwarding-secret = \"mySecret\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("forwarding-secret = \"<redacted>\""), () -> "Expected redacted forwarding-secret, got: " + result);
        assertFalse(result.contains("mySecret"), () -> "Forwarding secret leaked in: " + result);
    }

    @Test
    void redactToml_secret_replaced() {
        String input = "secret = \"mySecret\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("secret = \"<redacted>\""), () -> "Expected redacted secret, got: " + result);
        assertFalse(result.contains("mySecret"), () -> "Secret leaked in: " + result);
    }

    @Test
    void redact_connectionUrlWithCredentials_credentialsReplaced() {
        String input = "  connection-url: \"postgresql://user:pass@host:5432/db\"\n";

        String result = ReportRedactor.redact(input);

        assertFalse(result.contains("user:pass@"), () -> "URL credentials leaked in: " + result);
        assertTrue(result.contains("postgresql://<redacted>@host:5432/db"), () -> "Expected redacted URL, got: " + result);
    }

    @Test
    void redact_connectionUrlWithoutCredentials_preserved() {
        String input = "  connection-url: \"postgresql://host:5432/db\"\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("postgresql://host:5432/db"), () -> "URL without creds was modified: " + result);
    }

    @Test
    void redact_connectionParameters_redactsSecretParametersAndPreservesDiagnostics() {
        String input = "  connection-parameters: \"sslmode=require&sslpassword=p%40ss%3Aword&applicationName=VeloAuth\"\n";

        String result = ReportRedactor.redact(input);

        assertFalse(result.contains("p%40ss%3Aword"), () -> "SSL password leaked in: " + result);
        assertTrue(result.contains("sslpassword=<redacted>"), () -> "Expected redacted parameter, got: " + result);
        assertTrue(result.contains("sslmode=require"), () -> "SSL mode was modified: " + result);
        assertTrue(result.contains("applicationName=VeloAuth"), () -> "Non-secret parameter was modified: " + result);
    }

    @Test
    void redact_connectionUrlQuery_redactsCaseInsensitiveSecretParameters() {
        String input = "connection-url: \"jdbc:postgresql://db.example/veloauth?sslmode=require&SSLPassword=topSecret&client_secret=clientSecretValue\"\n";

        String result = ReportRedactor.redact(input);

        assertFalse(result.contains("topSecret"));
        assertFalse(result.contains("clientSecretValue"));
        assertTrue(result.contains("SSLPassword=<redacted>"));
        assertTrue(result.contains("client_secret=<redacted>"));
        assertTrue(result.contains("sslmode=require"));
    }

    @Test
    void redact_connectionUrlPasswordContainingAtSign_redactsCompleteUserInfo() {
        String input = "connection-url: \"postgresql://user:p@ss@db.example:5432/veloauth\"\n";

        String result = ReportRedactor.redact(input);

        assertFalse(result.contains("user:p@ss@"));
        assertFalse(result.contains("ss@db.example"));
        assertTrue(result.contains("postgresql://<redacted>@db.example:5432/veloauth"));
    }

    @Test
    void redact_connectionUrlPasswordContainingSlash_redactsCompleteUserInfo() {
        String input = "connection-url: \"postgresql://admin:S3cr3t/P@ss@db.example:5432/veloauth\"\n";

        String result = ReportRedactor.redact(input);

        assertFalse(result.contains("S3cr3t/P@ss"), () -> "URL credentials leaked in: " + result);
        assertTrue(result.contains("postgresql://<redacted>@db.example:5432/veloauth"),
                () -> "Expected redacted URL, got: " + result);
    }

    @Test
    void redact_connectionUrlSingleQuoted_redactsCompleteUserInfo() {
        String input = "connection-url: 'postgresql://admin:S3cr3t/P@ss@db.example:5432/veloauth'\n";

        String result = ReportRedactor.redact(input);

        assertFalse(result.contains("S3cr3t/P@ss"), () -> "URL credentials leaked in: " + result);
        assertTrue(result.contains("'postgresql://<redacted>@db.example:5432/veloauth'"),
                () -> "Expected redacted single-quoted URL, got: " + result);
    }

    @Test
    void redact_nonSecretValues_preserved() {
        String input = "  server-name: limbo\n  port: 3306\n  debug-enabled: true\n";

        String result = ReportRedactor.redact(input);

        assertTrue(result.contains("server-name: limbo"), () -> "Non-secret was modified: " + result);
        assertTrue(result.contains("port: 3306"), () -> "Non-secret was modified: " + result);
        assertTrue(result.contains("debug-enabled: true"), () -> "Non-secret was modified: " + result);
    }

    @Test
    void redact_fullVeloAuthConfig_secretsRedactedNonSecretsPreserved() {
        String input = """
                database:
                  storage-type: "postgresql"
                  host: "localhost"
                  port: 5432
                  database: "veloauth"
                  user: "veloauth_user"
                  password: "superSecretDbPassword"
                  connection-url: "postgresql://veloauth_user:superSecretDbPassword@localhost:5432/veloauth"
                alerts:
                  discord:
                    enabled: true
                    webhook-url: "https://discord.com/api/webhooks/999/tokenXYZ"
                ping-timeout-ms: 5000
                debug-enabled: false
                """;

        String result = ReportRedactor.redact(input);

        // Secrets redacted
        assertFalse(result.contains("superSecretDbPassword"), "DB password leaked");
        assertFalse(result.contains("discord.com/api/webhooks/999/tokenXYZ"), "Webhook URL leaked");
        // Non-secrets preserved
        assertTrue(result.contains("storage-type: \"postgresql\""), "DB type was modified");
        assertTrue(result.contains("host: \"localhost\""), "Host was modified");
        assertTrue(result.contains("port: 5432"), "Port was modified");
        assertTrue(result.contains("user: \"veloauth_user\""), "User was modified");
        assertTrue(result.contains("ping-timeout-ms: 5000"), "Ping timeout was modified");
        assertTrue(result.contains("debug-enabled: false"), "Debug flag was modified");
    }

    @Test
    void redact_longUnterminatedQuotedValue_redactsLinearly() {
        // Regression guard for the regex super-linear backtracking fix (Sonar S5852).
        // An opening quote with no closing quote on a very long value used to force the
        // matcher to backtrack quadratically; with the \3 backreference it stays linear.
        String value = "x".repeat(50_000);
        String input = "  password: \"" + value + "\n";

        long start = System.nanoTime();
        String result = ReportRedactor.redact(input);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertFalse(result.contains(value), "Long secret leaked");
        assertTrue(elapsedMs < 1_000, () -> "Redaction took too long (" + elapsedMs + "ms) — possible backtracking");
    }

    @Test
    void redact_nullInput_returnsNull() {
        assertEquals(null, ReportRedactor.redact(null));
    }

    @Test
    void redact_emptyInput_returnsEmpty() {
        assertEquals("", ReportRedactor.redact(""));
    }

    @Test
    void redactLog_commonRuntimeSecrets_replaced() {
        String input = """
                Authorization: Bearer runtime-token-value
                token=plain-token-value
                password: leaked-password
                webhook https://discord.com/api/webhooks/123456/secret-token
                connected to postgresql://user:pass@db.example/veloauth
                """;

        String result = ReportRedactor.redactLog(input);

        assertFalse(result.contains("runtime-token-value"));
        assertFalse(result.contains("plain-token-value"));
        assertFalse(result.contains("leaked-password"));
        assertFalse(result.contains("secret-token"));
        assertFalse(result.contains("user:pass@"));
        assertTrue(result.contains("<redacted>"));
    }

    @Test
    void redactLog_jdbcSslPasswordAndAccessToken_replaced() {
        String input = "jdbc:postgresql://db/veloauth?sslpassword=jdbcSecret&accessToken=apiSecret sslmode=require";

        String result = ReportRedactor.redactLog(input);

        assertFalse(result.contains("jdbcSecret"));
        assertFalse(result.contains("apiSecret"));
        assertTrue(result.contains("sslpassword=<redacted>"));
        assertTrue(result.contains("accessToken=<redacted>"));
        assertTrue(result.contains("sslmode=require"));
    }

    @Test
    void redactLog_authenticationCommandArguments_replaced() {
        String input = """
                [INFO] Alice issued server command: /login loginSecret
                [INFO] Ally issued server command: /l aliasLoginSecret
                [INFO] Bob issued server command: /register registerSecret registerSecret
                [INFO] Billy issued server command: /reg aliasRegisterSecret aliasRegisterSecret
                [INFO] Carol issued server command: /changepassword oldSecret newSecret
                [INFO] Dana issued server command: /2fa verify 123456
                [INFO] Erin issued server command: /2fa disable 654321
                [INFO] Evie issued server command: /totp verify 456789
                """;

        String result = ReportRedactor.redactLog(input);

        assertFalse(result.contains("loginSecret"));
        assertFalse(result.contains("aliasLoginSecret"));
        assertFalse(result.contains("registerSecret"));
        assertFalse(result.contains("aliasRegisterSecret"));
        assertFalse(result.contains("oldSecret"));
        assertFalse(result.contains("newSecret"));
        assertFalse(result.contains("123456"));
        assertFalse(result.contains("654321"));
        assertFalse(result.contains("456789"));
        assertTrue(result.contains("/login <redacted>"));
        assertTrue(result.contains("/l <redacted>"));
        assertTrue(result.contains("/register <redacted> <redacted>"));
        assertTrue(result.contains("/reg <redacted> <redacted>"));
        assertTrue(result.contains("/changepassword <redacted> <redacted>"));
        assertTrue(result.contains("/2fa verify <redacted>"));
        assertTrue(result.contains("/2fa disable <redacted>"));
        assertTrue(result.contains("/totp verify <redacted>"));
    }

    @Test
    void redactLog_namespacedAndPartialAuthCommands_replaced() {
        String input = """
                Notch -> executed command /veloauth:login namespacedSecret
                Notch -> executed command /veloauth:register onlyRegisterSecret
                Notch -> executed command /VeloAuth:changepassword onlyOldSecret
                Notch -> executed command /veloauth:2fa verify 111222
                Notch -> executed command /login "quoted secret"
                Notch -> executed command /logout now
                Notch -> executed command /list players
                Notch -> executed command /2fa status
                Notch -> executed command /vauth reload
                """;

        String result = ReportRedactor.redactLog(input);

        assertFalse(result.contains("namespacedSecret"));
        assertFalse(result.contains("onlyRegisterSecret"));
        assertFalse(result.contains("onlyOldSecret"));
        assertFalse(result.contains("111222"));
        assertFalse(result.contains("quoted secret"));
        assertTrue(result.contains("/veloauth:login <redacted>"));
        assertTrue(result.contains("/veloauth:register <redacted>"));
        assertTrue(result.contains("/VeloAuth:changepassword <redacted>"));
        assertTrue(result.contains("/veloauth:2fa verify <redacted>"));
        assertTrue(result.contains("/login <redacted>"));
        assertTrue(result.contains("/logout now"));
        assertTrue(result.contains("/list players"));
        assertTrue(result.contains("/2fa status"));
        assertTrue(result.contains("/vauth reload"));
    }

    @Test
    void redact_passwordInComment_isRedactedLikeTheLiveOne() {
        // The report is public and an old password behind a # may still be in use elsewhere, so
        // losing an example value from a comment is the safer outcome.
        String input = "# password: example-doc-password\n  password: \"realSecret\"\n";

        String result = ReportRedactor.redact(input);

        // The real password line is redacted
        assertTrue(result.contains("password: \"<redacted>\""), () -> "Real password not redacted: " + result);
        assertTrue(result.contains("# password: <redacted>"), () -> "Commented password leaked: " + result);
    }

    @Test
    void redact_dollarSignsAndBackslashesInNonSecretValues_doNotCrashAndArePreserved() {
        String config = """
                database:
                  password: "secret$1\\path"
                  storage-path: "C:\\Users\\admin\\veloauth"
                  connection-url: "jdbc:postgresql://u:p@host:5432/db?app=$1\\test&password=top$secret\\1"
                motd: "Welcome $100 \\ server $2y$10$abcdef"
                """;

        String redactedConfig = ReportRedactor.redact(config);

        assertFalse(redactedConfig.contains("secret$1\\path"));
        assertFalse(redactedConfig.contains("top$secret\\1"));
        assertTrue(redactedConfig.contains("storage-path: \"C:\\Users\\admin\\veloauth\""),
                () -> "Windows path corrupted: " + redactedConfig);
        assertTrue(redactedConfig.contains("motd: \"Welcome $100 \\ server $2y$10$abcdef\""),
                () -> "Dollar/backslash value corrupted: " + redactedConfig);

        String log = "INFO hash=$2y$10$abcdef path=C:\\Users\\admin\\veloauth token=abc$1\\def";
        String redactedLog = ReportRedactor.redactLog(log);

        assertFalse(redactedLog.contains("abc$1\\def"));
        assertTrue(redactedLog.contains("hash=$2y$10$abcdef"), () -> "Log hash corrupted: " + redactedLog);
        assertTrue(redactedLog.contains("path=C:\\Users\\admin\\veloauth"), () -> "Log path corrupted: " + redactedLog);
        assertTrue(redactedLog.contains("token=<redacted>"), () -> "Log token not redacted: " + redactedLog);
    }

    @Test
    void redact_CommentedOutCredentials_AreRemoved() {
        String redacted = ReportRedactor.redact("database:\n  # password: \"old-pass\"\n  #password: other-pass\n");

        assertFalse(redacted.contains("old-pass"), redacted);
        assertFalse(redacted.contains("other-pass"), redacted);
        assertTrue(redacted.contains("  # password: \"<redacted>\""), redacted);
    }

    @Test
    void redact_JdbcStorePasswords_AreRemoved() {
        String redacted = ReportRedactor.redact(
                "  connection-parameters: \"?trustStorePassword=s3cr3t-a&clientCertificateKeyStorePassword=s3cr3t-b"
                        + "&password2=s3cr3t-c&useSSL=true\"\n");

        assertFalse(redacted.contains("s3cr3t"), redacted);
        assertTrue(redacted.contains("useSSL=true"), redacted);
    }

    @Test
    void redact_SecretContinuedOnIndentedLines_IsRemoved() {
        String redacted = ReportRedactor.redact("""
                database:
                  password: |
                    block-pass

                    second-pass
                  user: "velo"
                  ssl-password:
                    next-line-pass
                port: 25565
                """);

        assertFalse(redacted.contains("-pass\n"), redacted);
        assertTrue(redacted.contains("  user: \"velo\"\n"), redacted);
        assertTrue(redacted.contains("port: 25565"), redacted);
    }

    @Test
    void redact_CommentedSecretContinuedOnIndentedLines_IsRemoved() {
        String redacted = ReportRedactor.redact("""
                database:
                  # password: |
                  #   old-secret
                  #
                  #   second-secret
                  # user: old-user
                  user: veloauth
                #  password:
                #    third-secret
                #token: >
                # fourth-secret
                ## secret: |
                ##   fifth-secret
                    port: 3306
                """);

        assertFalse(redacted.contains("-secret"), redacted);
        assertTrue(redacted.contains("  # user: old-user\n  user: veloauth\n"), redacted);
        assertTrue(redacted.contains("    port: 3306"), redacted);
    }

    @Test
    void redact_PasswordPolicySettings_StayReadable() {
        String config = "security:\n  min-password-length: 8\n  max-password-length: 72\n";

        assertEquals(config, ReportRedactor.redact(config));
    }
}
