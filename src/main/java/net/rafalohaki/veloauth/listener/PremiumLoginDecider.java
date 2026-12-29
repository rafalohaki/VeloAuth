package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.proxy.LoginPhaseConnection;
import net.kyori.adventure.text.format.NamedTextColor;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.database.DatabaseManager.DbResult;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.PlayerAddressUtils;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.InetAddress;
import java.util.concurrent.CompletableFuture;

/** Applies the premium verdict to a PreLoginEvent; ambiguous or failed lookups deny login. */
final class PremiumLoginDecider {

    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");
    private static final String MSG_CONNECTION_ERROR_DATABASE = "connection.error.database";

    private final PreLoginHandler preLoginHandler;
    private final DatabaseManager databaseManager;
    private final Messages messages;
    private final Logger logger;

    PremiumLoginDecider(PreLoginHandler preLoginHandler,
                        DatabaseManager databaseManager,
                        Messages messages,
                        Logger logger) {
        this.preLoginHandler = preLoginHandler;
        this.databaseManager = databaseManager;
        this.messages = messages;
        this.logger = logger;
    }

    /** Resolves premium asynchronously, then applies the result after the authoritative DB lookup. */
    CompletableFuture<Void> resolve(
            PreLoginEvent event, String username, Settings.PremiumSettings premiumSettings) {
        InetAddress sourceAddress = PlayerAddressUtils.getAddressFromPreLogin(event);
        CompletableFuture<PreLoginHandler.PremiumResolutionResult> resolution = presentsSignedKey(event)
                ? preLoginHandler.resolvePremiumStatusForSignedKeyClientAsync(username, sourceAddress)
                : preLoginHandler.resolvePremiumStatusAsync(username, sourceAddress);
        return resolution
                .thenCompose(result -> applyResolution(event, username, result, premiumSettings))
                .exceptionally(throwable -> {
                    logger.error(SECURITY_MARKER,
                            "[ASYNC] Error during premium detection for {} - denying login for safety",
                            username, throwable);
                    event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                            messages.component(MSG_CONNECTION_ERROR_DATABASE, NamedTextColor.RED)));
                    return null;
                });
    }

    private CompletableFuture<Void> applyResolution(
            PreLoginEvent event,
            String username,
            PreLoginHandler.PremiumResolutionResult result,
            Settings.PremiumSettings premiumSettings) {
        if (result == null) {
            denyLoginOnApiFailure(event, username);
            return CompletableFuture.completedFuture(null);
        }
        return databaseManager.findPlayerByNicknameOrPremiumUuidReadOnly(username, result.premiumUuid())
                .thenAccept(dbResult -> applyPremiumDetectionResult(
                        event, username, result, dbResult, premiumSettings));
    }

    private void denyLoginOnApiFailure(PreLoginEvent event, String username) {
        logger.error("[SECURITY] Login DENIED for {} - cannot verify premium status (all API resolvers failed)",
                username);
        event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                messages.component("security.api_failure.denied", NamedTextColor.RED)));
    }

    private void applyPremiumDetectionResult(
            PreLoginEvent event,
            String username,
            PreLoginHandler.PremiumResolutionResult result,
            DbResult<RegisteredPlayer> dbResult,
            Settings.PremiumSettings premiumSettings) {
        if (dbResult == null || dbResult.isDatabaseError()) {
            handlePremiumLookupDatabaseError(event, username, result.premium(), dbResult);
            return;
        }
        if (hasNicknameConflict(event, result, dbResult.getValue())) {
            return;
        }
        boolean playerExistsInDb = dbResult.getValue() != null;
        setPremiumLoginMode(event, username, result.premium(), playerExistsInDb, premiumSettings);
    }

    private void handlePremiumLookupDatabaseError(
            PreLoginEvent event, String username, boolean isPremium, DbResult<RegisteredPlayer> dbResult) {
        logger.error("[DATABASE] Premium detection DB lookup failed for {}: {}",
                username, dbResult != null ? dbResult.getErrorMessage() : "null result");
        if (isPremium) {
            logger.warn("[SECURITY] Denying premium player {} - DB error would corrupt UUID in offline mode",
                    username);
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    messages.component(MSG_CONNECTION_ERROR_DATABASE, NamedTextColor.RED)));
        } else {
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
        }
    }

    private boolean hasNicknameConflict(
            PreLoginEvent event,
            PreLoginHandler.PremiumResolutionResult result,
            RegisteredPlayer existingPlayer) {
        if (existingPlayer == null) {
            return false;
        }
        if (result.premium() && existingPlayer.getPremiumUuid() == null
                && !existingPlayer.isPremiumForced() && presentsSignedKey(event)) {
            // A signed-key client on a nick with a password account: the Mojang handshake decides.
            // The password owner keeps the account and is told about the conflict.
            logger.info(SECURITY_MARKER,
                    "[NICKNAME CONFLICT] Routing signed-key client {} to Mojang authentication",
                    event.getUsername());
            preLoginHandler.markNicknameConflict(existingPlayer, event.getUsername());
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
            return true;
        }

        boolean existingIsPremium = databaseManager.isPlayerPremiumRuntime(existingPlayer);
        if (!preLoginHandler.isNicknameConflict(existingPlayer, result.premium(), existingIsPremium,
                result.premiumUuid())) {
            return false;
        }
        preLoginHandler.handleNicknameConflict(event, existingPlayer, result.premium(), result.premiumUuid());
        return true;
    }

    /**
     * Velocity rejects an invalid key before this event, and the key is only used to select the
     * online-mode handshake that proves possession. Only Minecraft 1.19-1.19.2 carries one.
     */
    private static boolean presentsSignedKey(PreLoginEvent event) {
        return event.getConnection() instanceof LoginPhaseConnection login
                && login.getIdentifiedKey() != null;
    }

    private void setPremiumLoginMode(
            PreLoginEvent event,
            String username,
            boolean premium,
            boolean playerExistsInDb,
            Settings.PremiumSettings premiumSettings) {
        if (!premium) {
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            return;
        }
        // Allow-cracked-on-premium-nicks: an unregistered premium nick stays offline so a
        // cracked client can register first; a registered premium owner takes the handshake.
        if (!playerExistsInDb && premiumSettings.isAllowCrackedOnPremiumNicks()) {
            logger.warn(SECURITY_MARKER,
                    "[PREMIUM BYPASS] Forcing offline mode for premium nick {} (no DB record, allow-cracked-on-premium-nicks=true)",
                    username);
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            return;
        }
        // default-mode=cracked: a new player starts with premium off, so registers first.
        if (!playerExistsInDb
                && premiumSettings.getDefaultMode() == Settings.DefaultPremiumMode.CRACKED) {
            event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
            return;
        }
        event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
    }
}
