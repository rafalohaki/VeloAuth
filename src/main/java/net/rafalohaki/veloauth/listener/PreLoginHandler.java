package net.rafalohaki.veloauth.listener;

import com.velocitypowered.api.event.connection.PreLoginEvent;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.i18n.Messages;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.premium.PremiumResolverService;
import org.slf4j.Logger;

import java.net.InetAddress;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static java.util.Objects.requireNonNull;

/**
 * Entry point for pre-login validation and premium/nickname-conflict decisions.
 * Work is split into {@link UsernamePolicy}, {@link PremiumStatusResolver} and
 * {@link NicknameConflictResolver}.
 */
public class PreLoginHandler {

    private final AuthCache authCache;
    private final UsernamePolicy usernamePolicy;
    private final PremiumStatusResolver premiumStatusResolver;
    private final NicknameConflictResolver nicknameConflictResolver;

    PreLoginHandler(AuthCache authCache,
                    PremiumResolverService premiumResolverService,
                    Settings settings,
                    DatabaseManager databaseManager,
                    Messages messages,
                    Logger logger) {
        this.authCache = requireNonNull(authCache, "authCache");
        requireNonNull(premiumResolverService, "premiumResolverService");
        requireNonNull(settings, "settings");
        requireNonNull(databaseManager, "databaseManager");
        requireNonNull(messages, "messages");
        requireNonNull(logger, "logger");
        this.usernamePolicy = new UsernamePolicy(settings);
        this.nicknameConflictResolver = new NicknameConflictResolver(
                premiumResolverService, settings, databaseManager, messages, logger);
        this.premiumStatusResolver = new PremiumStatusResolver(
                authCache, premiumResolverService, databaseManager, nicknameConflictResolver, logger);
    }

    /** Validates username format (3-16 chars, alphanumeric + underscore). */
    public boolean isValidUsername(String username) {
        return usernamePolicy.isValid(username);
    }

    /** Checks brute-force state. An unknown address is blocked fail-secure. */
    public boolean isBruteForceBlocked(InetAddress address, String username) {
        if (address == null) {
            return true;
        }
        return authCache.isBlocked(address, username);
    }

    public CompletableFuture<PremiumResolutionResult> resolvePremiumStatusAsync(String username) {
        return resolvePremiumStatusAsync(username, null);
    }

    public CompletableFuture<PremiumResolutionResult> resolvePremiumStatusAsync(
            String username, InetAddress sourceAddress) {
        return premiumStatusResolver.resolve(username, sourceAddress, false);
    }

    /** Resolves a client that presented a session-server signed key (Mojang authentication path). */
    public CompletableFuture<PremiumResolutionResult> resolvePremiumStatusForSignedKeyClientAsync(
            String username, InetAddress sourceAddress) {
        return premiumStatusResolver.resolve(username, sourceAddress, true);
    }

    /** Asks for the premium namesake of an existing account's nickname; package-private for tests. */
    CompletableFuture<Optional<UUID>> detectNicknameConflict(
            String username, InetAddress sourceAddress, RegisteredPlayer authPlayer) {
        return nicknameConflictResolver.detectNicknameConflict(username, sourceAddress, authPlayer);
    }

    public boolean isNicknameConflict(RegisteredPlayer existingPlayer, boolean isPremium,
                                      boolean existingIsPremium, UUID currentPremiumUuid) {
        return nicknameConflictResolver.isNicknameConflict(
                existingPlayer, isPremium, existingIsPremium, currentPremiumUuid);
    }

    public void markNicknameConflict(RegisteredPlayer existingPlayer, String username) {
        nicknameConflictResolver.markNicknameConflict(existingPlayer, username);
    }

    public void handleNicknameConflict(PreLoginEvent event, RegisteredPlayer existingPlayer,
                                       boolean isPremium, UUID currentPremiumUuid) {
        nicknameConflictResolver.handleNicknameConflict(
                event, existingPlayer, isPremium, currentPremiumUuid);
    }

    public record PremiumResolutionResult(boolean premium, UUID premiumUuid) {
    }
}
