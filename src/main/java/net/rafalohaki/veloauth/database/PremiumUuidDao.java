package net.rafalohaki.veloauth.database;

import com.j256.ormlite.dao.Dao;
import com.j256.ormlite.dao.DaoManager;
import com.j256.ormlite.field.SqlType;
import com.j256.ormlite.misc.TransactionManager;
import com.j256.ormlite.stmt.DeleteBuilder;
import com.j256.ormlite.stmt.SelectArg;
import com.j256.ormlite.support.ConnectionSource;
import net.rafalohaki.veloauth.model.PremiumUuid;
import net.rafalohaki.veloauth.model.RegisteredPlayer;
import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Data Access Object dla operacji na tabeli PREMIUM_UUIDS.
 * Oferuje metody do cachowania i odzyskiwania informacji o kontach premium.
 */
public class PremiumUuidDao {

    private static final Marker DB_MARKER = MarkerFactory.getMarker("DATABASE");
    private static final Logger logger = org.slf4j.LoggerFactory.getLogger(PremiumUuidDao.class);

    private static final String UUID_COLUMN = "UUID";
    private static final String LAST_SEEN_COLUMN = "LAST_SEEN";
    private static final int CLEANUP_BATCH_SIZE = 500;

    private final Dao<PremiumUuid, String> dao;
    private final ConnectionSource connectionSource;
    private final ReentrantLock transactionLock;

    /**
     * Tworzy nowy PremiumUuidDao z własną blokadą transakcji.
     *
     * @param connectionSource Źródło połączenia z bazą danych
     * @throws SQLException Jeśli nie można utworzyć DAO
     */
    public PremiumUuidDao(ConnectionSource connectionSource) throws SQLException {
        this(connectionSource, new ReentrantLock());
    }

    /**
     * Tworzy PremiumUuidDao współdzielący blokadę transakcji z innymi użytkownikami tego samego
     * źródła połączeń. Lokalne bazy (H2, SQLite) dają ORMLite jedno fizyczne połączenie JDBC, a
     * {@link TransactionManager} prowadzi transakcję per wątek: dwie nakładające się transakcje
     * na tym połączeniu komitują lub wycofują wzajemnie swoje instrukcje. Wspólna blokada
     * ({@code ReentrantLock}, nie {@code synchronized} — wywołujące są wątkami wirtualnymi)
     * serializuje je w obrębie procesu.
     *
     * @param transactionLock blokada współdzielona przez wszystkie transakcje tego źródła
     * @throws SQLException Jeśli nie można utworzyć DAO
     */
    PremiumUuidDao(ConnectionSource connectionSource, ReentrantLock transactionLock) throws SQLException {
        this.connectionSource = connectionSource;
        this.transactionLock = transactionLock;
        this.dao = DaoManager.createDao(connectionSource, PremiumUuid.class);
        logger.debug(DB_MARKER, "PremiumUuidDao zainicjalizowany");
    }

    /**
     * Znajduje wpis premium UUID po nickname.
     *
     * @param nickname Nickname do wyszukania
     * @return Optional z PremiumUuid jeśli znaleziono
     */
    public Optional<PremiumUuid> findByNickname(String nickname) {
        try {
            return findByNicknameStrict(nickname);
        } catch (SQLException e) {
            logFailOpenLookupFailure("nickname", nickname, e);
            return Optional.empty();
        }
    }

    /**
     * Zapisuje lub aktualizuje wpis premium UUID.
     * Obsługuje zmiany nickname - jeśli UUID istnieje z innym nickname, aktualizuje.
     * Używa transakcji dla atomowości i zapobiegania race conditions.
     *
     * @param uuid     UUID gracza premium
     * @param nickname Aktualny nickname gracza
     * @return true jeśli operacja się powiodła
     */
    public boolean saveOrUpdate(UUID uuid, String nickname) {
        try {
            return saveOrUpdateStrict(uuid, nickname);
        } catch (Exception e) {
            logFailure("Error saving/updating premium UUID mapping: {} -> {}",
                    "Premium UUID save/update failure details for {} -> {}", uuid, nickname, e);
            return false;
        }
    }

    private void logFailOpenLookupFailure(String keyType, Object keyValue, SQLException e) {
        logFailure("Database error looking up premium UUID by {} '{}' — returning empty (fail-open: caller may treat this as 'not premium')",
                "Premium UUID lookup failure details for {} '{}'", keyType, keyValue, e);
    }

    private void logFailure(String errorFormat, String debugFormat,
                            Object firstArgument, Object secondArgument, Exception failure) {
        if (logger.isErrorEnabled()) {
            logger.error(DB_MARKER, errorFormat, firstArgument, secondArgument);
        }
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, debugFormat, firstArgument, secondArgument, failure);
        }
    }

    Optional<PremiumUuid> findByNicknameStrict(String nickname) throws SQLException {
        String normalizedNickname = normalizeNickname(nickname);
        if (normalizedNickname == null) {
            return Optional.empty();
        }

        List<PremiumUuid> results = queryByNicknameIgnoreCase(normalizedNickname);
        if (results.isEmpty()) {
            logger.debug(DB_MARKER, "Nie znaleziono premium UUID dla nickname: {}", nickname);
            return Optional.empty();
        }

        PremiumUuid preferredResult = results.get(0);
        if (results.size() > 1 && logger.isWarnEnabled()) {
            logger.warn(DB_MARKER, "Detected {} PREMIUM_UUIDS rows for nickname {} - using the latest one",
                    results.size(), nickname);
        }
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "Znaleziono premium UUID dla {}: {} -> {}",
                    nickname, preferredResult.getUuid(), preferredResult.getNickname());
        }
        return Optional.of(preferredResult);
    }

    Optional<PremiumUuid> findByUuidStrict(UUID uuid) throws SQLException {
        Objects.requireNonNull(uuid, "uuid must not be null");
        PremiumUuid result = dao.queryForId(uuid.toString());
        if (result == null) {
            logger.debug(DB_MARKER, "Nie znaleziono premium UUID dla UUID: {}", uuid);
            return Optional.empty();
        }

        validateLoadedEntry(result);
        if (logger.isDebugEnabled()) {
            logger.debug(DB_MARKER, "Znaleziono premium UUID dla {}: {}", uuid, result.getNickname());
        }
        return Optional.of(result);
    }

    boolean saveOrUpdateStrict(UUID uuid, String nickname) throws SQLException {
        Objects.requireNonNull(uuid, "uuid must not be null");
        String validatedNickname = requireNickname(nickname);
        String normalizedNickname = normalizeNickname(validatedNickname);

        transactionLock.lock();
        try {
            return TransactionManager.callInTransaction(connectionSource, () -> {
                Optional<PremiumUuid> existing = findByUuidStrict(uuid);
                List<PremiumUuid> conflictingEntries = queryByNicknameIgnoreCase(normalizedNickname);
                deleteNicknameConflicts(uuid, validatedNickname, conflictingEntries);

                if (existing.isPresent()) {
                    PremiumUuid premiumUuid = existing.get();
                    if (!premiumUuid.getNickname().equals(validatedNickname)) {
                        logger.info(DB_MARKER, "Aktualizacja nickname premium: {} -> {} (UUID: {})",
                                premiumUuid.getNickname(), validatedNickname, uuid);
                        premiumUuid.updateNickname(validatedNickname);
                    } else {
                        premiumUuid.updateLastSeen();
                        logger.debug(DB_MARKER, "Zaktualizowano last_seen dla {}: {}", validatedNickname, uuid);
                    }
                    dao.update(premiumUuid);
                    return true;
                }

                PremiumUuid premiumUuid = new PremiumUuid(uuid, validatedNickname);
                dao.create(premiumUuid);
                logger.info(DB_MARKER, "Zapisano nowy premium UUID: {} -> {}", validatedNickname, uuid);
                return true;
            });
        } finally {
            transactionLock.unlock();
        }
    }

    /**
     * Usuwa przestarzałe wpisy (starsze niż podany TTL). Zostawia wpisy, których UUID ma w
     * {@code AUTH.UUID} konto o innym nicku: gracz premium bez wiersza w AUTH jest znany tylko z tej
     * tabeli, a bez tego śladu jego UUID dostałby właściciel tamtego konta.
     *
     * @param ttlMinutes TTL w minutach
     * @return Liczba usuniętych wpisów
     */
    public int cleanExpiredEntries(long ttlMinutes) {
        try {
            long cutoffTime = System.currentTimeMillis() - (ttlMinutes * 60 * 1000);

            List<PremiumUuid> expired = dao.queryBuilder().where().lt(LAST_SEEN_COLUMN, cutoffTime).query();
            int deleted = 0;
            for (int start = 0; start < expired.size(); start += CLEANUP_BATCH_SIZE) {
                deleted += deleteUncontestedEntries(
                        expired.subList(start, Math.min(start + CLEANUP_BATCH_SIZE, expired.size())), cutoffTime);
            }

            if (deleted > 0) {
                logger.info(DB_MARKER, "Cleaned up {} expired premium UUID entries (TTL: {} min)", deleted, ttlMinutes);
            }

            return deleted;

        } catch (SQLException e) {
            logger.error(DB_MARKER, "Error cleaning up expired premium UUID entries", e);
            return 0;
        }
    }

    private int deleteUncontestedEntries(List<PremiumUuid> expired, long cutoffTime) throws SQLException {
        Map<String, String> nicknamesByUuid = new HashMap<>();
        for (PremiumUuid entry : expired) {
            nicknamesByUuid.put(entry.getUuidString(), normalizeNickname(entry.getNickname()));
        }
        List<RegisteredPlayer> accounts = DaoManager.createDao(connectionSource, RegisteredPlayer.class)
                .queryBuilder().where().in(UUID_COLUMN, nicknamesByUuid.keySet()).query();
        for (RegisteredPlayer account : accounts) {
            if (!Objects.equals(account.getLowercaseNickname(), nicknamesByUuid.get(account.getUuid()))) {
                nicknamesByUuid.remove(account.getUuid());
            }
        }
        if (nicknamesByUuid.isEmpty()) {
            return 0;
        }
        // LAST_SEEN is compared again: the player may have joined since the entries were read.
        DeleteBuilder<PremiumUuid, String> deleteBuilder = dao.deleteBuilder();
        deleteBuilder.where().in(UUID_COLUMN, nicknamesByUuid.keySet())
                .and().lt(LAST_SEEN_COLUMN, cutoffTime);
        return deleteBuilder.delete();
    }

    /**
     * Zwraca listę wszystkich wpisów (do debugowania).
     *
     * @return Lista wszystkich PremiumUuid
     */
    public List<PremiumUuid> findAll() {
        try {
            return dao.queryForAll();
        } catch (SQLException e) {
            logger.error(DB_MARKER, "Error fetching all premium UUID entries", e);
            return new ArrayList<>();
        }
    }

    private List<PremiumUuid> queryByNicknameIgnoreCase(String normalizedNickname) throws SQLException {
        StringBuilder sb = new StringBuilder();
        connectionSource.getDatabaseType().appendEscapedEntityName(sb, "NICKNAME");
        String quotedNickname = sb.toString();

        List<PremiumUuid> results = dao.queryBuilder()
                .where()
                .raw("LOWER(" + quotedNickname + ") = ?", new SelectArg(SqlType.STRING, normalizedNickname))
                .query();
        List<PremiumUuid> validatedResults = new ArrayList<>(results.size());
        for (PremiumUuid result : results) {
            validateLoadedEntry(result);
            validatedResults.add(result);
        }
        validatedResults.sort(Comparator
                .comparingLong(PremiumUuid::getLastSeen)
                .thenComparingLong(PremiumUuid::getVerifiedAt)
                .reversed());
        return validatedResults;
    }

    private void deleteNicknameConflicts(UUID authoritativeUuid, String nickname, List<PremiumUuid> nicknameEntries)
            throws SQLException {
        String authoritativeKey = authoritativeUuid.toString();
        List<String> idsToDelete = new ArrayList<>(nicknameEntries.size());
        for (PremiumUuid nicknameEntry : nicknameEntries) {
            String entryKey = nicknameEntry.getUuidString();
            if (authoritativeKey.equalsIgnoreCase(entryKey)) {
                continue;
            }
            logger.warn(DB_MARKER, "Removing nickname conflict {} for UUID {} (authoritative UUID: {})",
                    nickname, entryKey, authoritativeUuid);
            idsToDelete.add(entryKey);
        }

        if (idsToDelete.isEmpty()) {
            return;
        }

        // Single batched DELETE with IN-clause replaces the N-query loop.
        // ORMLite forwards the list to the JDBC driver as parameterized IN(?, ?, ...).
        DeleteBuilder<PremiumUuid, String> deleteBuilder = dao.deleteBuilder();
        deleteBuilder.where().in(UUID_COLUMN, idsToDelete);
        deleteBuilder.delete();
    }

    private void validateLoadedEntry(PremiumUuid entry) throws SQLException {
        if (entry == null) {
            return;
        }
        if (entry.getUuid() == null) {
            throw new SQLException("Invalid PREMIUM_UUIDS row: malformed UUID");
        }
        if (entry.getNickname() == null || entry.getNickname().isBlank()) {
            throw new SQLException("Invalid PREMIUM_UUIDS row: nickname cannot be blank");
        }
    }

    private String normalizeNickname(String nickname) {
        if (nickname == null || nickname.isBlank()) {
            return null;
        }
        return nickname.toLowerCase(Locale.ROOT);
    }

    private String requireNickname(String nickname) {
        if (nickname == null || nickname.isBlank()) {
            throw new IllegalArgumentException("nickname must not be empty");
        }
        return nickname;
    }
}
