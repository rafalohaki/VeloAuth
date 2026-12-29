package net.rafalohaki.veloauth.model;

import com.j256.ormlite.field.DatabaseField;
import com.j256.ormlite.table.DatabaseTable;
import net.rafalohaki.veloauth.util.UuidUtils;

import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * Model danych gracza zarejestrowanego w systemie autoryzacji.
 * Zaktualizowany schema z TOTP support i proper NOT NULL constraints.
 * <p>
 * Tabela AUTH zawiera wszystkie dane potrzebne do autoryzacji gracza.
 */
@DatabaseTable(tableName = "AUTH")
public class RegisteredPlayer {

    private static final String NICKNAME_EMPTY_ERROR = "Nickname must not be empty";
    private static final String UUID_INVALID_ERROR = "Player UUID must be valid";
    private static final String PREMIUM_UUID_INVALID_ERROR = "Player premium UUID must be valid";

    /**
     * Oryginalny nickname gracza (może zawierać duże/małe litery).
     */
    @DatabaseField(columnName = "NICKNAME", canBeNull = false)
    private String nickname;

    /**
     * Klucz główny - nickname w lowercase dla case-insensitive wyszukiwania.
     */
    @DatabaseField(columnName = "LOWERCASENICKNAME", id = true, canBeNull = false)
    private String lowercaseNickname;

    /**
     * BCrypt hash hasła użytkownika (nigdy nie przechowuj plaintext!).
     * Może być null dla graczy premium (limboauth compatibility).
     */
    @DatabaseField(columnName = "HASH")
    private String hash;

    /**
     * IP adres z którego gracz się zarejestrował.
     */
    @DatabaseField(columnName = "IP")
    private String ip;

    /**
     * Timestamp rejestracji w milisekundach (System.currentTimeMillis()).
     */
    @DatabaseField(columnName = "REGDATE")
    private long regDate;

    /**
     * UUID gracza Minecraft (może być różne od premium UUID).
     */
    @DatabaseField(columnName = "UUID")
    private String uuid;


    /**
     * IP adres ostatniego logowania gracza (deprecated - will be removed).
     */
    @DatabaseField(columnName = "LOGINIP")
    private String loginIp;

    /**
     * Timestamp ostatniego logowania w milisekundach.
     */
    @DatabaseField(columnName = "LOGINDATE")
    private long loginDate;

    /**
     * Premium UUID gracza (limboauth compatibility).
     * Różni się od UUID - używane do weryfikacji statusu premium.
     */
    @DatabaseField(columnName = "PREMIUMUUID")
    private String premiumUuid;

    /**
     * Whether Velocity should expose the historical AUTH.UUID to backend servers
     * after a successful Mojang authentication.
     *
     * <p>This is enabled during first-time LimboAuth schema import, with a lazy recovery
     * fallback for databases already opened by an older VeloAuth build. LimboAuth retained
     * the pre-existing UUID when premium mode was enabled, so changing to the Mojang UUID
     * would detach the player from UUID-keyed backend data.
     */
    @DatabaseField(columnName = "PRESERVE_UUID", defaultValue = "false")
    private boolean preserveUuid;

    /**
     * TOTP token dla dwuetapowej autoryzacji (limboauth compatibility).
     */
    @DatabaseField(columnName = "TOTPTOKEN")
    private String totpToken;

    /**
     * Timestamp wydania tokenu/premium statusu (limboauth compatibility).
     */
    @DatabaseField(columnName = "ISSUEDTIME")
    private long issuedTime;

    /**
     * Flag for nickname conflict resolution (USE_OFFLINE strategy).
     * true = player is in conflict mode and must use offline authentication
     */
    @DatabaseField(columnName = "CONFLICT_MODE")
    private boolean conflictMode;

    /**
     * Timestamp when conflict was detected (for grace period tracking).
     */
    @DatabaseField(columnName = "CONFLICT_TIMESTAMP")
    private long conflictTimestamp;

    /**
     * Original nickname before conflict (for migration/restore purposes).
     */
    @DatabaseField(columnName = "ORIGINAL_NICKNAME")
    private String originalNickname;

    /**
     * Per-player premium switch, owned by external tools such as a website.
     * {@code null} = automatic detection, {@code true} = require Mojang authentication,
     * {@code false} = require password login.
     *
     * <p>VeloAuth sets it only when it creates the row; its UPDATE statements leave it out,
     * so a cached row can never overwrite a value changed outside the proxy.
     */
    @DatabaseField(columnName = "PREMIUM_MODE")
    private Boolean premiumMode;

    /**
     * Konstruktor bezparametrowy wymagany przez ORMLite.
     */
    public RegisteredPlayer() {
        // ORMLite wymaga pustego konstruktora
    }

    /**
     * Tworzy nowego zarejestrowanego gracza.
     *
     * @param nickname Oryginalny nickname gracza
     * @param hash     BCrypt hash hasła (null dla graczy premium)
     * @param ip       IP adres rejestracji
     * @param uuid     UUID gracza Minecraft
     */
    public RegisteredPlayer(String nickname, String hash, String ip, String uuid) {
        setNickname(nickname);
        setHash(hash);
        this.ip = ip;
        setUuid(uuid);
        this.loginIp = ip; // Początkowo IP logowania = IP rejestracji

        long currentTime = System.currentTimeMillis();
        this.regDate = currentTime;
        this.loginDate = currentTime;
    }

    // Gettery i settery z walidacją

    /**
     * Zwraca oryginalny nickname gracza.
     *
     * @return Nickname gracza
     */
    public String getNickname() {
        return nickname;
    }

    /**
     * Ustawia nickname gracza i automatycznie aktualizuje lowercase version.
     *
     * @param nickname Nowy nickname
     */
    public void setNickname(String nickname) {
        String validatedNickname = ModelValidation.requireNonBlank(nickname, NICKNAME_EMPTY_ERROR);
        this.nickname = validatedNickname;
        this.lowercaseNickname = validatedNickname.toLowerCase(Locale.ROOT);
    }

    /**
     * Zwraca lowercase nickname (klucz główny).
     *
     * @return Lowercase nickname
     */
    public String getLowercaseNickname() {
        return lowercaseNickname;
    }

    /**
     * Zwraca BCrypt hash hasła.
     *
     * @return Hash hasła
     */
    public String getHash() {
        return hash;
    }

    /**
     * Whether a password protects this account, as opposed to a Mojang-verified premium account.
     *
     * @return true when a BCrypt hash is stored
     */
    public boolean hasPassword() {
        return hash != null && !hash.isBlank();
    }

    /**
     * Ustawia nowy hash hasła.
     *
     * @param hash Nowy BCrypt hash (null dla graczy premium)
     */
    public void setHash(String hash) {
        this.hash = normalizeOptionalHash(hash);
    }

    /**
     * Zwraca IP adres rejestracji.
     *
     * @return IP rejestracji
     */
    public String getIp() {
        return ip;
    }

    /**
     * Ustawia IP adres rejestracji.
     *
     * @param ip IP rejestracji
     */
    public void setIp(String ip) {
        this.ip = ip;
    }

    /**
     * Zwraca IP adres ostatniego logowania.
     *
     * @return IP ostatniego logowania
     */
    public String getLoginIp() {
        return loginIp;
    }

    /**
     * Ustawia IP adres ostatniego logowania.
     *
     * @param loginIp IP ostatniego logowania
     */
    public void setLoginIp(String loginIp) {
        this.loginIp = loginIp;
    }

    /**
     * Zwraca UUID gracza Minecraft.
     *
     * @return UUID gracza
     */
    public String getUuid() {
        return uuid;
    }

    /**
     * Ustawia UUID gracza Minecraft.
     *
     * @param uuid UUID gracza
     */
    public void setUuid(String uuid) {
        this.uuid = ModelValidation.requireValidUuid(uuid, UUID_INVALID_ERROR);
    }


    /**
     * Zwraca timestamp rejestracji.
     *
     * @return Czas rejestracji w milisekundach
     */
    public long getRegDate() {
        return regDate;
    }

    /**
     * Ustawia timestamp rejestracji.
     *
     * @param regDate Czas rejestracji w milisekundach
     */
    public void setRegDate(long regDate) {
        this.regDate = regDate;
    }

    /**
     * Zwraca timestamp ostatniego logowania.
     *
     * @return Czas ostatniego logowania w milisekundach
     */
    public long getLoginDate() {
        return loginDate;
    }

    /**
     * Ustawia timestamp ostatniego logowania.
     *
     * @param loginDate Czas ostatniego logowania w milisekundach
     */
    public void setLoginDate(long loginDate) {
        this.loginDate = loginDate;
    }

    /**
     * Zwraca premium UUID gracza.
     *
     * @return Premium UUID gracza
     */
    public String getPremiumUuid() {
        return premiumUuid;
    }

    /**
     * Ustawia premium UUID gracza.
     *
     * @param premiumUuid Premium UUID gracza
     */
    public void setPremiumUuid(String premiumUuid) {
        this.premiumUuid = ModelValidation.normalizeOptionalUuid(premiumUuid, PREMIUM_UUID_INVALID_ERROR);
    }

    /**
     * Returns whether the historical AUTH.UUID must be retained for backend identity.
     *
     * @return true when backend UUID compatibility is enabled
     */
    public boolean isPreserveUuid() {
        return preserveUuid;
    }

    /**
     * Controls whether the historical AUTH.UUID is exposed after online authentication.
     *
     * @param preserveUuid true to retain the historical backend UUID
     */
    public void setPreserveUuid(boolean preserveUuid) {
        this.preserveUuid = preserveUuid;
    }

    /**
     * Returns the per-player premium switch.
     *
     * @return {@code null} for automatic detection, otherwise the forced premium state
     */
    public Boolean getPremiumMode() {
        return premiumMode;
    }

    /**
     * Sets the per-player premium switch; persisted only when the row is first inserted.
     *
     * @param premiumMode {@code null} for automatic detection
     */
    public void setPremiumMode(Boolean premiumMode) {
        this.premiumMode = premiumMode;
    }

    /**
     * Whether premium was switched on for this account.
     *
     * @return true when Mojang authentication is required
     */
    public boolean isPremiumForced() {
        return Boolean.TRUE.equals(premiumMode);
    }

    /**
     * Whether premium was switched off for this account. Without a password the switch is
     * ignored: an offline-mode connection would have nothing to prove ownership with.
     *
     * @return true when password login is required
     */
    public boolean isPremiumDisabled() {
        return Boolean.FALSE.equals(premiumMode) && hasPassword();
    }

    /**
     * Zwraca TOTP token gracza.
     *
     * @return TOTP token
     */
    public String getTotpToken() {
        return totpToken;
    }

    /**
     * Ustawia TOTP token gracza.
     *
     * @param totpToken TOTP token
     */
    public void setTotpToken(String totpToken) {
        this.totpToken = totpToken;
    }

    /**
     * Zwraca timestamp wydania tokenu/premium statusu.
     *
     * @return Timestamp wydania w milisekundach
     */
    public long getIssuedTime() {
        return issuedTime;
    }

    /**
     * Ustawia timestamp wydania tokenu/premium statusu.
     *
     * @param issuedTime Timestamp wydania w milisekundach
     */
    public void setIssuedTime(long issuedTime) {
        this.issuedTime = issuedTime;
    }

    /**
     * Zwraca flagę konfliktu nicknames.
     *
     * @return true jeśli gracz jest w trybie konfliktu
     */
    public boolean getConflictMode() {
        return conflictMode;
    }

    /**
     * Ustawia flagę konfliktu nicknames.
     *
     * @param conflictMode true jeśli gracz jest w trybie konfliktu
     */
    public void setConflictMode(boolean conflictMode) {
        this.conflictMode = conflictMode;
    }

    /**
     * Zwraca timestamp wykrycia konfliktu.
     *
     * @return Timestamp konfliktu w milisekundach
     */
    public long getConflictTimestamp() {
        return conflictTimestamp;
    }

    /**
     * Ustawia timestamp wykrycia konfliktu.
     *
     * @param conflictTimestamp Timestamp konfliktu w milisekundach
     */
    public void setConflictTimestamp(long conflictTimestamp) {
        this.conflictTimestamp = conflictTimestamp;
    }

    /**
     * Zwraca oryginalny nickname przed konfliktem.
     *
     * @return Oryginalny nickname lub null jeśli brak konfliktu
     */
    public String getOriginalNickname() {
        return originalNickname;
    }

    /**
     * Ustawia oryginalny nickname przed konfliktem.
     *
     * @param originalNickname Oryginalny nickname
     */
    public void setOriginalNickname(String originalNickname) {
        this.originalNickname = originalNickname;
    }

    /**
     * Aktualizuje dane logowania - IP i timestamp.
     *
     * @param loginIp IP adres logowania
     */
    public void updateLoginData(String loginIp) {
        this.loginIp = loginIp;
        this.loginDate = System.currentTimeMillis();
    }

    /**
     * Zwraca UUID gracza jako obiekt UUID.
     *
     * @return UUID object lub null jeśli UUID jest nieprawidłowy
     */
    public UUID getUuidAsUUID() {
        return UuidUtils.parseUuidSafely(uuid);
    }


    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        // Java 21: pattern matching instanceof — eliminates explicit cast
        return obj instanceof RegisteredPlayer that
                && Objects.equals(lowercaseNickname, that.lowercaseNickname);
    }

    @Override
    public int hashCode() {
        return Objects.hash(lowercaseNickname);
    }

    @Override
    public String toString() {
        // Java 21: String.formatted() replaces manual + concatenation
        return ("RegisteredPlayer{nickname='%s', lowercaseNickname='%s'," +
                " ip='[REDACTED]', loginIp='[REDACTED]', uuid='%s'," +
                " regDate=%d, loginDate=%d, hasPasswordHash=%b," +
                " hasPremiumUuid=%b, preserveUuid=%b, conflictMode=%b, premiumMode=%s}").formatted(
                nickname, lowercaseNickname, redactValue(uuid),
                regDate, loginDate, hash != null && !hash.isBlank(),
                premiumUuid != null, preserveUuid, conflictMode, premiumMode);
    }

    private static String normalizeOptionalHash(String hash) {
        if (hash == null || hash.isBlank()) {
            return null;
        }
        return hash;
    }

    private static String redactValue(String value) {
        return value == null ? "null" : "[REDACTED]";
    }
}
