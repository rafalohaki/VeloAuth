# Changelog

All notable user-visible changes to VeloAuth are documented in this file.

## [Unreleased]

## [1.6.6] - 2026-12-30

### Added

- Allow disabling individual messages in `messages_*.properties` by setting their value to empty
  (for example `connection.connecting=`) without sending blank lines in chat (#114).

### Security

- Remove more secrets from the public `/vauth report`: commented-out passwords, passwords continued
  on the next lines (also when they are commented out), and driver options such as
  `trustStorePassword`.
- Block proxy chat for unauthenticated players (`PlayerChatEvent`) so mistyped passwords without a
  leading slash cannot leak, and hide non-authentication commands from client tab-completion
  (`PlayerAvailableCommandsEvent`) until authorization completes. Minecraft 1.19.1 and 1.19.2
  clients that sign chat are disconnected with the login message, because Velocity cannot block
  signed messages.
- Never give an offline connection a backend UUID that already belongs to another account or to a
  Mojang-verified player. This covers a password account whose `AUTH.UUID` is also the UUID of a
  premium player, and a new player who takes the old nickname of a renamed LimboAuth premium account.
  The login is denied before the password prompt and the log names the other owner. Expired
  `PREMIUM_UUIDS` entries are kept while another account stores the same UUID.
- Deny login whenever the premium profile check at login did not finish, for example after an
  unexpected error. Players renamed by another proxy plugin during login are still recognized.
- Enforce strict ASCII `0`–`9` digits in TOTP verification (`TotpService`), serialize `/2fa`
  subcommands per player with connection command locks (`TwoFactorCommand`), and reject `null` IP
  addresses in `SessionManager`.

### Changed

- Replace unbounded per-event virtual thread creation in `AuditLogService` with a bounded
  single-writer queue (capacity 4096) and graceful shutdown drain so connection floods cannot
  exhaust the database pool.
- Update bundled dependencies and build tooling: H2 2.6.260, SQLite JDBC 3.55.0.0, HikariCP 7.1.0,
  Mockito 5.25.0, Maven Wrapper 3.10.3, `maven-enforcer-plugin` 3.8.0, `maven-surefire-plugin`
  3.7.0, `jacoco-maven-plugin` 0.8.16, PMD 7.31.0, and `osv-scanner-action` v2.8.1 (with grouped
  Dependabot updates).

### Fixed

- Let offline players in when the letter case of their nickname differs from the registered one, and
  when a migrated password account stores a non-offline UUID. Both were rejected with a UUID mismatch
  after a correct password; they now keep the backend data stored under `AUTH.UUID`.
- Keep players logged in while they stay on a game server. Previously an AFK or silent player lost
  chat and commands after `cache.ttl-minutes` or `cache.session-timeout-minutes` (60 minutes by
  default) and had to reconnect. Disconnecting still ends the session.
- Keep the player logged in after their own `/changepassword`; other sessions of the account are
  still disconnected.
- `/vauth cache-reset` no longer blocks chat and commands of connected players, and it also clears
  cached database rows. `/vauth cache-reset <player>` disconnects an online password player so
  they can log in again.
- Allow `/unregister` to delete an account whose stored UUID is missing or damaged.
- Never serve a password or 2FA change that the database did not store, or an older row read while
  the account was being updated. `/login`, `/register`, `/changepassword` and `/2fa` always read the
  account from the database, so a password changed on another proxy works everywhere at once and the
  old one stops working. Other checks see such changes within one minute.
- On networks with several proxies, a password, 2FA or premium change started for an account that was
  deleted meanwhile no longer changes a new account registered under the same nickname.
- Wait up to 5 seconds for queued audit events when the proxy stops, and log a warning when a slow
  database did not store all of them.
- Fix `MVStoreException` (`The write format 2 is smaller than the supported format 3`) and schema
  incompatibilities when migrating local H2 databases from LimboAuth v1/v2 or older H2 versions:
  automatically detects legacy MVStore format 1/2 files and uppercase `PUBLIC.AUTH` schemas,
  creates a `.bak` backup, converts data in place to H2 2.6.x with row-count verification and
  rollback on failure, and relaxes legacy `AUTH.HASH NOT NULL` constraints across H2, SQLite,
  MySQL/MariaDB, and PostgreSQL (see `docs/migration-limboauth.md`).
- Recover LimboAuth accounts hidden by an empty table that VeloAuth 1.6.5 created in the same H2
  file. If both tables contain accounts, VeloAuth keeps the current ones and logs a warning.
- Refuse to convert an H2 database that another proxy still has open, and replace the file in one
  step so an interrupted upgrade cannot leave the server without its database.
- Do not overwrite an H2 database that another proxy converted at the same moment.
- Keep audit log events that are recorded at the moment the proxy shuts down.
- Keep custom indexes and triggers when relaxing `AUTH.HASH` in SQLite databases.
- Log a warning when `database.connection-url` has no `user:pass@`. As before, only the database type
  is taken from such a URL and the proxy connects to the address from the separate settings.
- A Mojang-verified player whose account row holds an unrelated UUID that was never linked to a
  premium profile now joins with their own Mojang UUID. The log shows both UUIDs. Players who already
  joined as premium on an older version keep the UUID they had.
- Use port 5432 for a PostgreSQL `connection-url` without a port instead of the MySQL default 3306,
  log a warning when the URL has an unsupported prefix such as `jdbc:`, and accept IPv6 database
  addresses.
- Read unquoted `database.user`, `database.password`, `ssl-password`, `server-name`, `issuer` and
  `language` values exactly as written. YAML turned a password such as `0123456` or `1e5` into a
  different number.
- Show Slovenian messages to players whose Minecraft language is Slovenian (`sl_si`).
- Read `storage-type` and `language` correctly, and build database addresses correctly, on systems
  with a Turkish or Arabic locale.
- Restore JDBC `autoCommit` state in `finally` inside `JdbcAuthDao.insertPlayerIfAbsent`, normalize
  leading `?`/`&` in `database.connection-parameters`, widen `database.max-lifetime-millis` from
  `int` to `long` to prevent overflow truncation, and warn about negative values.
- Quote regex replacements in `ReportRedactor` so `$` and `\` in Windows paths, BCrypt hashes, or
  MOTD text never crash `/vauth report`, and cap tail reads in `LogReader` with `readNBytes`.
- Handle `null` database UUID rows gracefully in `/vauth cache-reset`, normalize
  `/vauth` subcommands with `Locale.ROOT`, unwrap `CompletionException` in `CommandHelper` async
  timeout/overload handling, and validate passwords against the captured policy snapshot.
- Complete single-flight futures in `ExternalLookupGate` on `Error` so follower threads cannot hang,
  guard `AuthTimeoutScheduler` reminder cleanup and cancel existing timers when rescheduled with
  `<= 0`, use safe player IP resolution in `BackendTransferCoordinator`, and treat blank database
  UUID strings consistently in `NicknameConflictResolver`.

## [1.6.5] - 2026-12-24

### Security

- Block unauthenticated players from executing proxy and plugin commands before dispatch via a
  high-priority `CommandExecuteEvent` guard (including `/velocity`, `/lpv`, `/server`,
  `/unregister`, `/vauth`, `/changepassword`, and non-`verify` `/2fa` subcommands), regardless of
  LuckPerms permissions such as `*` (#111). Only `/login` (`log`, `l`), `/register` (`reg`),
  `/logout`, and `/2fa verify` (`totp`, `twofa`) during a pending `LOGIN` TOTP challenge remain
  reachable pre-authentication; online-mode players and Floodgate bypass players retain access.
- Require full authorization and an active session for player callers on `/unregister`, `/vauth`
  (including `2fa-remove`, `reload`, `cache-reset`, `stats`, `conflicts`, and `report`),
  `/changepassword` (both `hasPermission` and `execute`), and `/2fa` non-pending flows (#111).
  Console execution is unchanged.

## [1.6.4] - 2026-12-16

### Added

- VeloAuth checks Modrinth for newer stable releases. It logs a notice in the Velocity console
  and notifies players with `veloauth.admin` when they join. Checks are enabled by default and
  never download or install updates. Set `updates.check-enabled: false` and restart the proxy
  to disable them.

- `connection.strict-forced-hosts` (default `false`): a player who joined through a Velocity
  forced host is only sent to that host's servers, in the configured order, and waits on the auth
  server while all of them are down instead of falling back to `try` or another server. This is
  what Velocity does on a first connection. A `[forced-hosts]` entry that lists only the auth
  server is reported at startup and with a dedicated rate-limited warning; a missing
  `[forced-hosts]` table is reported the same way while the option is enabled.
- `connection.global-fallback` (default `true`): set it to `false` to stop VeloAuth from picking
  servers outside the Velocity `try` list (and the server Velocity first picked) when `try` is
  empty or unreachable.
- Both options apply to post-login transfers, the backend wait loop and the premium/Floodgate
  auth-server bypass, require a full proxy restart, and warn at most once every 30 seconds per
  kind when they block a transfer. `/vauth report` metadata shows both flags as `global_fallback`
  and `strict_forced_hosts`. Both keys take a YAML boolean; any other value, including an empty
  one, rejects the configuration instead of silently restoring the default routing. A misspelled
  key under `connection` is reported with a warning, and the effective routing is logged when
  the proxy starts.
- Thanks to @valenvives for the report, the option design and the test scenarios in #93; the
  change landed as maintainer-authored commits.

### Changed

- The bundled MySQL driver is now Connector/J 26.10.0 and PostgreSQL JDBC is 42.7.15.

- A nickname is classified as offline only by Mojang or Minecraft Services. When both are
  unreachable, a mirror can still report an account as premium; that answer only sends the
  player through the Mojang session handshake and never grants premium access by itself, so
  an offline client is denied.
- A nickname that has a password account and a Mojang owner no longer locks the Mojang owner out.
  A client that presents a session-server signed key in its login packet (Minecraft 1.19 to
  1.19.2 only; later versions do not send one) goes through the Mojang handshake and plays with
  its own UUID and data, while the account owner keeps the password login. Both cannot be online
  under the nickname at the same time.

### Fixed

- An inconclusive premium namesake lookup (Mojang outage, rate limit or exhausted lookup budget)
  is no longer cached as "no Mojang account" for six hours. A Mojang-verified owner of a nickname
  that also has a password account can now join as soon as the resolver answers again, instead of
  being sent down the password flow until the negative entry expires.
- A Mojang-verified player who shares a nickname with a password account can no longer manage
  that account's password or two-factor settings.
- Premium accounts are no longer flagged as nickname conflicts with themselves when the resolver
  returns their own Mojang UUID.
- Saving the two-factor secret or clearing a nickname conflict no longer ends the player's
  authenticated session.
- Nickname conflicts between a password account and a Mojang account of the same nickname are
  detected and listed in `/vauth conflicts` again, and each side is told what is happening.
- Failed password attempts count towards brute-force and IP rate limits when the client
  disconnects before the password check finishes.
- A password-only `/login` on a two-factor account no longer overwrites the stored last-login
  address and date.
- The last-login update writes only its own columns, so a login can no longer restore a stale
  password hash or re-create an unregistered account.
- `/2fa` and `/vauth reload` no longer block the proxy thread while the database or the
  configuration files are read.
- A player who logs in again on the same connection can reach a backend after an earlier
  transfer or after exhausted transfer retries.
- A failed startup no longer stalls for ten seconds and logs a misleading "Shutdown interrupted"
  error.
- Diagnostic reports redact credentials in connection URLs whose password contains `/`, quoted
  secret keys and inline YAML mappings.
- A `+` or a malformed `%` escape in a connection-URL password is kept as typed.
- Invalid `alerts` settings are rejected when the configuration is loaded instead of failing
  during startup, and resolver limits are also validated when the premium check is disabled.
- A malformed Discord webhook URL is rejected without writing its token to the log.
- Embedded runtime downloads abort when the repository stalls, and a trickling resolver response
  no longer holds a lookup permit.
- ORMLite transactions on the local H2 and SQLite backends run one at a time, so concurrent
  premium logins can no longer commit or roll back each other's statements.
- The premium/Floodgate auth-server bypass disconnects the player with a localized message instead
  of leaving the client connected to the proxy without a server until the read timeout:
  `connection.error.no_servers` when no backend can be selected, and `connection.error.generic`
  when the selection fails or the bypass is no longer allowed.
- The "forced host target is offline" warning is rate-limited while a player waits for a backend
  instead of repeating every 5 seconds per waiting player.
- An embedded limbo that fails to bind its port is closed again instead of leaving its
  listener and event loops behind.
- Blocking an unauthenticated backend connection no longer prepends a hardcoded red `❌ ` before
  `auth.must_login`, avoiding duplicate markers and respecting custom locale colors (#101).

### Upgrade notes

- Configuration and database files from earlier releases load unchanged. A `config.yml` written
  by 1.3.x keeps every value it set, keys added since then start at their defaults, and an H2
  file written by 1.3.x opens through the schema migration with every account intact; both paths
  are covered by tests against real 1.3.3 artifacts. Three defaults apply to such installations
  from now on: messages follow the player's client language (`detect-client-language`), and
  premium lookups are capped at 30 per IP per minute and 120 Mojang requests per minute.
- Upgrading from 1.6.2 or earlier also requires Java 25 and a Velocity 4 proxy; see the 1.6.3
  notes.

## [1.6.3] - 2026-11-28

### Added

- Embedded limbo supports Minecraft 26.3 through checksum-pinned ViaVersion 5.12.3;
  the loopback probe now logs in with a 26.3 client.

### Changed

- Update bundled database and cache dependencies: MySQL Connector/J 9.7.0, PostgreSQL JDBC
  42.7.14, H2 2.5.252, SQLite JDBC 3.54.1.0, HikariCP 6.3.3 and Caffeine 3.3.1.
- Update test dependencies to Mockito 5.24.0 and align slf4j-simple with slf4j-api 2.0.20.
- Update to Velocity API 4.3.1 and align the provided Gson (2.14.0) and Netty (4.2.19.Final)
  versions with that proxy. Operators must update Velocity itself to get its patched Guava.
- Require Java 25 and a Velocity proxy that provides the Velocity 4 API (the build moved from
  Java 21 and the Velocity 3.5 API to the Velocity 4.2 API in this release).
- Update the compiler and JAR plugins and the pinned GitHub Actions for Java setup,
  Dependency Review and OSV-Scanner.
- Require a passing OSV dependency scan before updating the rolling download.

### Fixed

- Use the Minecraft client language for player-facing command results, authentication prompts,
  connection messages and backend welcomes when client-language detection is enabled.
- Stop restoring deleted translation files in existing `lang/` directories. Missing built-in
  files are read from the JAR without writing them back.
  Custom language files must be created explicitly before selecting their language code.
- Keep the previous language bundles and locale cache if reloading translations fails.

### Upgrade notes

- VeloAuth 1.6.3 and later need Java 25 and a Velocity 4 proxy (4.3.1 or newer is recommended).
  A proxy still running Java 21 or Velocity 3.x cannot load the plugin: it is skipped with an
  `UnsupportedClassVersionError` or a missing-API error, and nothing then intercepts logins.
  Update the proxy and its Java runtime before replacing the plugin JAR.

## [1.6.2] - 2026-10-07

### Added

- Auth messages in the client's Minecraft locale via `detect-client-language` (default on),
  with fallback to the configured `language`.

### Changed

- Auth reminder now follows account status (`/login` vs `/register`); session TTL enforced
  on the auth-server fast path.
- Provided API pins: Netty 4.2.18.Final and slf4j-api 2.0.20. Build plugins: maven-enforcer-plugin
  3.6.3 and maven-artifact-plugin 3.7.0. Also Caffeine 3.2.4, slf4j-simple 2.0.18, maven-shade
  3.6.2 and PMD 7.26.0.

### Fixed

- Premium resolver `UNKNOWN` results are no longer cached as non-premium. If Mojang is temporarily
  unavailable, VeloAuth tries the official Minecraft Services profile endpoint; it shares Mojang's
  request budget, is skipped on rate-limit responses and reports per-endpoint failure reasons.
- Premium resolver cache bypass for `hit-ttl-minutes=0`; concurrent DB init race; SQLite
  WAL-relocation guard; reopening a shut-down database.

### Security

- MySQL connections now default to TLS with server identity verification unless an explicit SSL
  option is configured. Opt-in diagnostic log redaction also masks authentication-command arguments.

## [1.6.1] - 2026-08-25

### Fixed

- A player could sit on the auth server without ever seeing the register/login instructions
  when the one-shot prompt was lost — reported for the first join after proxy startup (#48).
  The prompt now has two safety nets: a failed database lookup falls back to the generic
  instructions instead of logging silently, and a repeating reminder re-sends the
  instructions every 10 seconds until the player authenticates, leaves the auth server or
  disconnects.

- Local H2/SQLite database files were created under `data/` in the proxy working directory
  instead of the plugin data directory (#48). New installations now store them under
  `plugins/veloauth/data/`. Existing installations are migrated automatically on startup by
  moving the files once; the migration is fail-safe — if the files cannot be moved, if the
  target already holds a database, or if an H2 lock file suggests the legacy copy is still
  in use, VeloAuth keeps using the previous location unchanged, so no upgrade can lose an
  existing database. When downgrading below 1.6.1, stop the proxy and move the database
  files from `plugins/veloauth/data/` back to `data/` in the proxy working directory first —
  older versions only look in the old location and would otherwise start with an empty
  database (the migrated file itself is never deleted).

## [1.6.0] - 2026-08-21

### Added

- Per-upstream ceiling on outbound premium API traffic: `premium.resolver.mojang-requests-per-minute`
  (default 120), `ashcon-requests-per-minute` (60), `wpme-requests-per-minute` (60) and
  `rate-limit-max-wait-ms` (1000). The existing limits bound how many *lookups* run;
  these bound how many *requests* those lookups send. One cold lookup asks every enabled
  resolver and each retry costs another request, so a join wave previously produced a
  multiple of itself upstream with nothing capping the rate — enough to cross Mojang's
  limit, whose 429 responses were then retried, deepening the block until every unverified
  player was refused. A lookup that finds the budget spent waits up to
  `rate-limit-max-wait-ms` (max 2000) for a slot and is otherwise refused, which keeps a
  burst to a slightly slower login for some players instead of a proxy-wide outage. Only
  the first attempt waits, so the delay lands at most once per lookup and stays clear of
  Velocity's `connection-timeout`. Set a budget to `0` to disable that upstream's ceiling.

- Startup warnings for request ceilings that are likelier to be a mistake than a choice: a
  disabled ceiling on an enabled resolver, a ceiling too low to pace ordinary logins, and a
  Mojang ceiling above the commonly reported per-IP limit.

### Fixed

- **Security:** premium players connecting during the startup window — after Velocity binds
  its port but before VeloAuth finishes asynchronous initialization — were released from the
  startup queue without any premium check and, on proxies with `online-mode = false`, were
  assigned an offline UUID. Velocity snapshots an event's handler list at fire time, so the
  auth listener registered at the end of initialization never saw an event that was already
  suspended in the queue. The startup queue now runs each released event through the full
  PreLogin auth pipeline itself, so a queued premium nickname resumes with forced Mojang
  verification exactly as if it had arrived after startup. If the pipeline is unavailable
  when the queue drains, the connection is denied instead of released unchecked. The window
  recurred on every proxy restart and could be timed deliberately, so treat this as a
  name-sniping vector, not a cosmetic race.

### Changed

- The versioned release channel works again alongside the rolling `latest` build. Rolling keeps
  the `latest` tag and the permanent `/releases/latest/download/veloauth-latest.jar` URL;
  releases cut from `v*` tags are published once, attested, and no longer claim the latest
  marker. The release job no longer requires GitHub's immutable-releases repository setting
  (it must stay off for the rolling channel); a versioned release is protected instead by the
  refuse-to-mutate gate, the protected `v*` tag ruleset, and byte-for-byte published-asset
  verification. Previously the two channels conflicted: any versioned release would fail the
  rolling job's release-count check on the next `main` push, and the versioned path could not
  pass its own immutability gate at all.

### Upgrade notes

- No database changes. The new keys are written into freshly generated configs; existing
  `config.yml` files keep working and take the defaults above.
- An idle budget banks a quarter of a minute's worth of requests, so a burst can briefly
  push a rolling minute to 1.25x the configured value (150 at the default 120).
- Servers that legitimately exceed 120 Mojang lookups per minute — several hundred *new*
  (unregistered) players joining per minute — should raise `mojang-requests-per-minute`
  only if their outbound IP has the headroom. Returning players do not consume the budget:
  a player with an AUTH row never reaches the resolver.
- Restart-required, like every resolver setting and every VeloAuth upgrade.

## [1.5.1] - 2026-08-16

### Fixed

- `security.ip-limit-registrations: 0` no longer refuses every registration. The value is the
  documented way to disable the per-IP cap, but the limit check compared `count >= limit`, which is
  always true at `0`, so disabling the feature silently bricked `/register` for every player.
  Non-positive values now disable the cap, matching the reading already used elsewhere in the
  registration flow. Positive limits are unchanged and still refuse at the configured threshold.

### Changed

- Release notes now contain only the changelog section for the version being released instead of
  the entire file, and tagging fails when that section is missing. The newest release is marked as
  `Latest` on GitHub so `/releases/latest` resolves to a current build.
- Release tooling derives the project version from `pom.xml` instead of hardcoding it. Version bumps
  no longer desynchronise the SBOM inventory, the release fixtures or the OSV lockfile name.

### Upgrade notes

- No configuration or database changes. Operators who set `security.ip-limit-registrations: 0` to
  disable the cap should verify that registration works again after upgrading.
- A full proxy restart is required, as for every VeloAuth upgrade.

## [1.5.0] - 2026-08-11

### Added

- `/logout` as a terminal, self-service proxy disconnect. The owning disconnect cleanup invalidates
  authorization, session, pending 2FA, auth timeout and transfer work, and records a `LOGOUT` audit
  event without transferring the player back to auth/limbo.
- Optional `premium.bypass-auth-server` routing for Mojang-verified Java players. The default is
  `false`; cracked players and unverified premium candidates still use the auth server.
- Loopback-only embedded auth/limbo with a native Minecraft 1.8 protocol base and a private,
  checksum-verified ViaVersion runtime covering the pinned 1.8-26.2 range.
- Optional restart-staged ViaVersion updates from a maintainer-reviewed version, HTTPS URL and
  SHA-256 embedded in the VeloAuth release; activation still requires isolated initialization on a
  later restart.
- Embedded runtime status, compatibility and topology details in `/vauth report` and startup logs.
- Privacy-safe bStats custom charts for online client protocol versions, auth topology, database
  family, language bucket and premium/Floodgate/2FA feature adoption.
- An opt-in embedded listener/framing benchmark with configurable held connections and login
  concurrency for repeatable before/after capacity checks.
- An opt-in real Velocity capacity profile with 1k/5k/10k Minecraft 26.2 plateaus, socket and heap
  budgets, JFR/NMT/GC evidence, candidate re-hashing and clean-shutdown verification. The recorded
  10k reference run completed every login and keepalive with zero client failures; production caps
  still require a target-Linux soak.
- A disposable real-proxy client audit covering two complete connections each for Minecraft 1.8.9,
  1.12.2, 1.16.5, 1.20.1 and 1.21.4, including End spectator state, stable position, keepalive,
  authentication-command response and reconnect. The temporary Node harness is not shipped.
- `connection.auto-transfer-delay-ms` (default `1500`, range `0-30000`) controls the compatibility
  buffer before automatic auth/limbo-to-backend transfers.
- Protocol-47 embedded limbo sends explicit spectator `PlayerAbilities` and `MC|Brand`
  (`VeloAuth`) packets before the initial position.

### Changed

- Fresh configurations and upgraded configurations without `auth-server.mode` both use `external`.
  Existing explicit `embedded` selections remain embedded; configuration files are not rewritten.
- Embedded runtime updates no longer follow Maven `latest` metadata or trust a checksum served by
  the artifact origin. `auth-server.embedded.reviewed-runtime-updates` is a restart-only opt-in and
  defaults to `false`; the release-pinned runtime and valid reviewed caches continue to work offline.
- Automatic auth/limbo-to-backend routing now waits `1500` ms by default instead of the historical
  `300` ms. Upgraded files are not rewritten, but the new in-memory default applies when the key is
  absent; operators can set `connection.auto-transfer-delay-ms` explicitly after canary testing.
- Auth-server identity is now owned by one restart-scoped provider so forced hosts, Velocity `try`
  fallback and backend exclusion use the same external or embedded target.
- Embedded protocol responsibilities are separated behind `ProtocolRuntime`; remote repository
  resolution and verified artifact publication have independent, testable boundaries.
- MCProtocolLib and Adventure now share Velocity's Gson runtime instead of relocating a private
  copy, preventing a shaded `NoSuchMethodError` while decoding modern play packets.
- Configuration now uses Velocity's Configurate 4.2 YAML stack and the three small HTTP clients use
  Velocity's Gson. Existing files are still read without rewriting, while private Jackson and
  SnakeYAML copies are no longer shipped in the plugin JAR.
- Embedded limbo presents its chunk-free holding state as `minecraft:the_end` for a darker
  authentication backdrop. It does not create a world or change the backend dimension after
  transfer.
- Embedded limbo now uses spectator Join Game state so idle vanilla clients remain suspended in
  the void instead of continuously falling. The backend replaces that temporary game mode during
  the normal server switch.
- Ordered backend selection now completes as soon as the highest-priority reachable result is
  known and avoids pinging `try` candidates again during the immediate all-server fallback.
- The repeated diagnostic warning for switching from the Velocity `try` list to registered-server
  fallback is globally aggregated to one warning per 30 seconds; retry timing and player messages
  are unchanged.
- bStats Velocity was updated to 3.2.1, its lifecycle is closed explicitly, and fresh generated
  configs now explain telemetry privacy, global opt-out, embedded forwarding and restart semantics.
- Existing external `lang/messages_*.properties` values remain operator-owned. In the 17 built-in
  locale files, startup upgrades only the exact historical stock defaults for `2fa.qr.warning`,
  `admin.report.generating` and `admin.report.warning`, and only when the key has one exact canonical
  physical line. Custom, empty, reformatted, duplicate and all custom-language entries remain
  untouched. Missing bundled keys are still appended, and both changes are validated and atomically
  published so a failed update leaves the original file intact.

### Fixed

- Embedded limbo completes Velocity/Velocity-CTD modern forwarding automatically by sending the
  standard login query before login success. Velocity keeps exclusive ownership of the forwarding
  secret; no additional VeloAuth configuration is required.
- Embedded limbo advertises its deliberately chat-free state as secure to modern clients, avoiding
  the misleading "Chat messages can't be verified" toast during authentication. This does not
  change signed-chat policy on real backends or how Velocity handles authentication commands.
- Minecraft 1.8 keepalive challenges now use the protocol-47 VarInt wire format in both directions.
  Cracked players can remain in embedded limbo beyond the first 15-second keepalive, authenticate,
  and then follow the existing post-auth backend transfer instead of being disconnected by Velocity.
- Translated clients now spawn above the unloaded void world instead of at Y=64, preventing modern
  cracked clients from remaining on "Loading terrain" before they can use `/login` or `/register`.
  Native Minecraft 1.8 keeps its previous spawn height.
- Removing premium security opt-ins from a valid reload restores their safe `false` defaults.
- Concurrent runtime preparation in one proxy process no longer downloads or publishes the same
  artifact twice.
- Corrupt, malformed or off-repository runtime manifests are removed before the pinned/active
  fallback is selected.
- Legacy pending/active manifests from the previous same-origin-checksum update model are rejected.
  The new manifest format is not trusted by itself: its complete version, URL and SHA-256 must
  exactly match an immutable runtime descriptor compiled into the installed VeloAuth release.
- Future timestamped runtime versions with three or four numeric release components are ordered
  monotonically and unknown formats fail closed.
- A staged ViaVersion runtime now completes a bundled-client loopback login and keepalive before
  selection and is promoted only after the real embedded listener is published successfully.
  Failed preflights fall back to the previous active or build-pinned runtime in the same startup.
- Concurrent proxy shutdown can no longer resurrect a partially initialized embedded provider,
  listener or protocol classloader after it has entered the closed state.
- A stale auth/transfer retry callback can no longer remove or execute over a newer per-player task
  after rapid reconnect, rescheduling or cancellation.
- Connection and authentication task registries now close atomically with plugin shutdown, so a
  late asynchronous completion cannot publish new work after cleanup.
- GAME sessions no longer retain both MCProtocolLib's read-timeout timer and VeloAuth's keepalive
  timer; handshake/login remain timeout-protected and an unanswered keepalive still disconnects.
- Removed the duplicate premium-cache cleanup thread; `AuthCache` already maintains the same cache
  on its bounded scheduler.
- LimboAuth and early VeloAuth premium rows now receive the lineage-safe `PRESERVE_UUID` backfill
  even when older schema provenance already exists. The eligible shape is a passwordless row whose
  `PREMIUMUUID` is null or equal to `AUTH.UUID`; each run counts and marks only eligible rows whose
  `PRESERVE_UUID` is null or false, so already-true rows are not repeat candidates. Account UUIDs,
  hashes, IPs, TOTP data and timestamps are not rewritten.
- Concurrent manual login, automatic transfer and retry callbacks now share one identity-owned
  backend connection slot, preventing duplicate Velocity `connect()` attempts for one player.
- Backend results, auth fallback, timeout and wait callbacks from a replaced player connection can
  no longer cancel, message or reschedule work owned by the current connection.
- Failed embedded Velocity forwarding writes log their cause before the channel is closed.
- Expired one-time embedded redirect expectations are cleaned during normal redirect traffic,
  instead of waiting until the registry reaches capacity.

### Security

- Embedded redirects require a bounded, one-time Velocity UUID/username correlation and accept
  loopback connections only.
- Runtime metadata, checksums and JARs use bounded responses, strict origin validation, disabled XML
  external entities, SHA-256 verification and atomic publication.
- Minecraft frames, unauthenticated connections and handshake/login durations are bounded.
- Custom metrics use fixed or allow-listed aggregate categories and never read player identity,
  addresses, virtual hosts, custom operator names or secrets.

### Upgrade notes

- Requires Java 21 and a Velocity 3.5 API-compatible proxy.
- A full proxy restart is required. Do not use `/vauth reload` as a plugin-upgrade substitute.
- Back up the database, backend player data, `config.yml`, external language files and
  `velocity.toml`. Run the LimboAuth/pre-1.4 lineage preflight on a copy and review the logged
  candidate/marked counts before accepting traffic.
- Existing `config.yml` and language values remain intact. Missing built-in language keys are
  appended; review those additions and the new `1500` ms transfer default before rollout.
- Canary premium, cracked, Floodgate, 2FA, forced-host and backend-fallback journeys with the exact
  checksummed candidate. Prefer rollback to the previous 1.4 JAR in `external` mode with a full
  proxy restart if the canary fails.
- Candidate identity is `1.5.0`, immutable tag `v1.5.0`, and artifact
  `veloauth-1.5.0.jar`. Confirmation that no private 1.5.0 binary was distributed remains an
  external release gate; if one was, the candidate must become 1.5.1 before tagging.
