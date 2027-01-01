package net.rafalohaki.veloauth.listener;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.proxy.InboundConnection;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.util.GameProfile;
import net.rafalohaki.veloauth.cache.AuthCache;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.database.DatabaseManager;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import net.rafalohaki.veloauth.util.FloodgateDetector;
import net.rafalohaki.veloauth.util.UuidUtils;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.net.SocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiFunction;
import java.util.function.Supplier;

/**
 * Binds incoming {@link GameProfileRequestEvent} identities to authoritative {@code AUTH.UUID}
 * values before Velocity constructs {@link Player}, and tracks single-use hand-off tokens for
 * fail-closed enforcement in {@link com.velocitypowered.api.event.connection.LoginEvent}.
 */
final class GameProfileBinder {

    private static final Marker AUTH_MARKER = MarkerFactory.getMarker("AUTH");
    private static final Marker PREMIUM_MARKER = MarkerFactory.getMarker("PREMIUM");
    private static final Marker SECURITY_MARKER = MarkerFactory.getMarker("SECURITY");
    private static final Duration BINDING_TTL = Duration.ofSeconds(30);

    /** Result of binding one connection; everything except {@link #BOUND} denies the login. */
    enum BindingState {
        BOUND,
        /** Not finished, or the database could not answer. */
        FAILED,
        /** The account's backend UUID already belongs to another player. */
        UUID_CONFLICT
    }

    private final Cache<ProfileBinding, BindingState> profileBindings = Caffeine.newBuilder()
            .maximumSize(10_000)
            .expireAfterWrite(BINDING_TTL)
            .build();

    private final DatabaseManager databaseManager;
    private final AuthCache authCache;
    private final BiFunction<String, Settings.FloodgateSettings, CompletableFuture<Boolean>> floodgatePreLoginChecker;
    private final Logger logger;

    GameProfileBinder(
            DatabaseManager databaseManager,
            AuthCache authCache,
            BiFunction<String, Settings.FloodgateSettings, CompletableFuture<Boolean>> floodgatePreLoginChecker,
            Logger logger) {
        this.databaseManager = databaseManager;
        this.authCache = authCache;
        this.floodgatePreLoginChecker = floodgatePreLoginChecker;
        this.logger = logger;
    }

    EventTask bind(
            GameProfileRequestEvent event,
            Settings.PremiumSettings premiumSettings,
            Settings.FloodgateSettings floodgateSettings) {
        if (!event.isOnlineMode()) {
            return bindOfflineProfile(event, premiumSettings, floodgateSettings);
        }
        if (!premiumSettings.isCheckEnabled()) {
            return null;
        }
        return bindOnlineProfile(event, floodgateSettings);
    }

    private EventTask bindOfflineProfile(
            GameProfileRequestEvent event,
            Settings.PremiumSettings premiumSettings,
            Settings.FloodgateSettings floodgateSettings) {
        ProfileBinding binding = beginProfileBinding(event);
        GameProfile currentProfile = event.getGameProfile();
        if (currentProfile == null) {
            logger.error(SECURITY_MARKER,
                    "Missing offline GameProfile for {} - login will be denied",
                    event.getUsername());
            return null;
        }
        return bindAfterFloodgateCheck(
                event, currentProfile.getId(), binding, floodgateSettings, BindingMode.OFFLINE,
                () -> reconcileOfflineProfile(event, premiumSettings, binding));
    }

    private CompletableFuture<Void> reconcileOfflineProfile(
            GameProfileRequestEvent event,
            Settings.PremiumSettings premiumSettings,
            ProfileBinding binding) {
        String username = event.getUsername();
        return databaseManager.findPlayerByNickname(username).thenCompose(dbResult -> {
            if (dbResult == null || dbResult.isDatabaseError()) {
                logOfflineBindingFailure(username);
                return CompletableFuture.completedFuture(null);
            }
            UUID claimedUuid = uuidRequiringOwnerCheck(event, dbResult.getValue(), premiumSettings);
            if (claimedUuid == null) {
                profileBindings.put(binding, BindingState.BOUND);
                return CompletableFuture.completedFuture(null);
            }
            return databaseManager.findOtherUuidOwner(username, claimedUuid)
                    .thenAccept(owner -> bindUnlessOwnedByAnother(event, claimedUuid, owner, binding));
        });
    }

    private void logOfflineBindingFailure(String username) {
        logger.error(SECURITY_MARKER,
                "Unable to bind offline profile for {} to AUTH.UUID - login will be denied", username);
    }

    /**
     * Selects the backend UUID that this offline connection would newly claim. A password account
     * claims its canonical {@code AUTH.UUID}, so case-variant nicknames (e.g. {@code BENIXpolon} vs
     * {@code Benixpolon}) and legacy migrated accounts (e.g. LimboAuth {@code SAVE_UUID} v4 rows)
     * keep their backend playerdata. An unregistered player claims the UUID of the connection,
     * which may still belong to a migrated premium account that was renamed.
     *
     * @return {@code null} when the connection keeps its UUID and claims nothing new: the account
     *         already uses it, or the row is passwordless or Mojang-verified (with premium checks
     *         enabled) and is never bound to offline connections
     */
    @javax.annotation.Nullable
    private UUID uuidRequiringOwnerCheck(
            GameProfileRequestEvent event,
            @javax.annotation.Nullable RegisteredPlayer dbPlayer,
            Settings.PremiumSettings premiumSettings) {
        UUID connectionUuid = event.getGameProfile().getId();
        if (dbPlayer == null) {
            return connectionUuid;
        }
        boolean verifiedPremiumRow = premiumSettings.isCheckEnabled()
                && UuidUtils.parseUuidSafely(dbPlayer.getPremiumUuid()) != null;
        if (!dbPlayer.hasPassword() || verifiedPremiumRow) {
            return null;
        }
        UUID storedUuid = UuidUtils.parseUuidSafely(dbPlayer.getUuid());
        if (storedUuid == null) {
            logger.warn(SECURITY_MARKER,
                    "AUTH row for {} has invalid UUID '{}' - skipping offline GameProfile rewrite",
                    event.getUsername(), dbPlayer.getUuid());
            return null;
        }
        return storedUuid.equals(connectionUuid) ? null : storedUuid;
    }

    /**
     * Gives the claimed UUID to the connection, unless it leads to another player's backend data.
     * This runs before the password is checked, so a taken UUID must never reach the profile.
     */
    private void bindUnlessOwnedByAnother(
            GameProfileRequestEvent event,
            UUID claimedUuid,
            @javax.annotation.Nullable DatabaseManager.DbResult<String> ownerResult,
            ProfileBinding binding) {
        String username = event.getUsername();
        if (ownerResult == null || ownerResult.isDatabaseError()) {
            logOfflineBindingFailure(username);
            return;
        }
        String otherOwner = ownerResult.getValue();
        if (otherOwner != null) {
            logger.error(SECURITY_MARKER,
                    "[UUID CONFLICT] Login of offline player {} denied: backend UUID {} already belongs to {}. "
                            + "Decide who owns its playerdata; to let {} in with separate data, back up the "
                            + "database and give that AUTH row a different UUID",
                    username, claimedUuid, otherOwner, username);
            profileBindings.put(binding, BindingState.UUID_CONFLICT);
            return;
        }
        GameProfile currentProfile = event.getGameProfile();
        if (!claimedUuid.equals(currentProfile.getId())) {
            event.setGameProfile(currentProfile.withId(claimedUuid));
            if (logger.isDebugEnabled()) {
                logger.debug(AUTH_MARKER,
                        "Bound offline GameProfile UUID for {} to AUTH.UUID {} (was {})",
                        username, claimedUuid, currentProfile.getId());
            }
        }
        profileBindings.put(binding, BindingState.BOUND);
    }

    private EventTask bindOnlineProfile(
            GameProfileRequestEvent event,
            Settings.FloodgateSettings floodgateSettings) {
        ProfileBinding binding = beginProfileBinding(event);
        UUID verifiedPremiumUuid = event.getOriginalProfile().getId();
        if (verifiedPremiumUuid == null) {
            logger.error(PREMIUM_MARKER,
                    "Missing Mojang-verified UUID for {} - login will be denied",
                    event.getUsername());
            return null;
        }
        return bindAfterFloodgateCheck(
                event, verifiedPremiumUuid, binding, floodgateSettings, BindingMode.ONLINE,
                () -> reconcileVerifiedProfile(event, verifiedPremiumUuid, binding));
    }

    private ProfileBinding beginProfileBinding(GameProfileRequestEvent event) {
        ProfileBinding binding = profileBinding(event.getUsername(), event.getConnection());
        profileBindings.put(binding, BindingState.FAILED);
        return binding;
    }

    private EventTask bindAfterFloodgateCheck(
            GameProfileRequestEvent event,
            @javax.annotation.Nullable UUID candidateUuid,
            ProfileBinding binding,
            Settings.FloodgateSettings floodgateSettings,
            BindingMode mode,
            Supplier<CompletableFuture<Void>> reconciler) {
        if (candidateUuid != null && isBedrockProfile(candidateUuid, floodgateSettings)) {
            profileBindings.put(binding, BindingState.BOUND);
            return null;
        }

        CompletableFuture<Void> reconciliation = floodgatePreLoginChecker
                .apply(event.getUsername(), floodgateSettings)
                .thenCompose(floodgatePlayer -> {
                    if (Boolean.TRUE.equals(floodgatePlayer)) {
                        profileBindings.put(binding, BindingState.BOUND);
                        return CompletableFuture.completedFuture(null);
                    }
                    return reconciler.get();
                })
                .exceptionally(throwable -> {
                    profileBindings.put(binding, BindingState.FAILED);
                    logger.error(mode.errorMarker,
                            "Unexpected error {} for {} - login will be denied",
                            mode.errorLabel, event.getUsername(), throwable);
                    return null;
                });
        return EventTask.resumeWhenComplete(reconciliation);
    }

    private enum BindingMode {
        OFFLINE(SECURITY_MARKER, "binding offline profile"),
        ONLINE(PREMIUM_MARKER, "reconciling Mojang-verified profile");

        private final Marker errorMarker;
        private final String errorLabel;

        BindingMode(Marker errorMarker, String errorLabel) {
            this.errorMarker = errorMarker;
            this.errorLabel = errorLabel;
        }
    }

    private CompletableFuture<Void> reconcileVerifiedProfile(
            GameProfileRequestEvent event, UUID verifiedPremiumUuid, ProfileBinding profileBinding) {
        return databaseManager.reconcileVerifiedPremiumProfile(event.getUsername(), verifiedPremiumUuid)
                .handle((dbResult, throwable) -> {
                    if (throwable != null || dbResult == null || dbResult.isDatabaseError()
                            || dbResult.getValue() == null) {
                        logger.error(PREMIUM_MARKER,
                                "Unable to bind Mojang-verified profile for {} - login will be denied",
                                event.getUsername(), throwable);
                        return null;
                    }

                    DatabaseManager.PremiumProfileBinding binding = dbResult.getValue();
                    authCache.addPremiumPlayer(event.getUsername(), binding.verifiedPremiumUuid());
                    event.setGameProfile(event.getOriginalProfile().withId(binding.backendUuid()));
                    profileBindings.put(profileBinding, BindingState.BOUND);
                    return null;
                });
    }

    /** Takes the binding result of this connection; a result can be consumed only once. */
    BindingState consume(Player player) {
        Map<ProfileBinding, BindingState> bindings = profileBindings.asMap();
        ProfileBinding binding = profileBinding(player.getUsername(), player);
        BindingState state = bindings.remove(binding);
        if (state != null) {
            return state;
        }
        if (binding.address() == null) {
            return BindingState.FAILED;
        }
        // Another plugin may have renamed the player after GameProfileRequestEvent. The connection
        // is still the same one, so its address identifies the verified profile. A failed check
        // wins over a result that an earlier, interrupted login from this address left behind.
        List<ProfileBinding> sameAddress = bindings.keySet().stream()
                .filter(candidate -> binding.address().equals(candidate.address()))
                .toList();
        return sameAddress.stream()
                .map(bindings::get)
                .filter(candidate -> candidate != null && candidate != BindingState.BOUND)
                .findFirst()
                .orElseGet(() -> sameAddress.stream()
                        .anyMatch(candidate -> bindings.remove(candidate, BindingState.BOUND))
                        ? BindingState.BOUND : BindingState.FAILED);
    }

    void invalidate(Player player) {
        profileBindings.invalidate(profileBinding(player.getUsername(), player));
    }

    private static boolean isBedrockProfile(
            UUID profileUuid,
            Settings.FloodgateSettings floodgateSettings) {
        return floodgateSettings.isEnabled()
                && FloodgateDetector.isBedrockPlayer(profileUuid);
    }

    private static ProfileBinding profileBinding(String username, InboundConnection connection) {
        SocketAddress remoteAddress = connection != null ? connection.getRemoteAddress() : null;
        return new ProfileBinding(username.toLowerCase(Locale.ROOT), remoteAddress);
    }

    private record ProfileBinding(String username, @javax.annotation.Nullable SocketAddress address) {
    }
}
