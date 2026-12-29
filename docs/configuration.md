# Configuration

This document covers the recommended `premium` operating profiles and the complete `plugins/veloauth/config.yml` reference: auth server settings, reload behavior, diagnostics, bStats, password policy, message colors, languages, Floodgate, Discord alerts, Modrinth update notifications and database storage.

Part of the [VeloAuth documentation](../README.md#documentation).

## Recommended configuration

VeloAuth ships three sensible operating modes. Pick one based on how strict you want nickname-theft protection to be. All settings live under `premium:` in `plugins/veloauth/config.yml`.

### Profile 1 — **Mixed strict** (default, recommended)

```yaml
premium:
  check-enabled: true
  allow-cracked-on-premium-nicks: false
  bypass-auth-server: false
```

- **What you get:** premium players are verified by Mojang and auto-login (no `/login` prompt); new accounts use their Mojang UUID, while LimboAuth-migrated `/premium` accounts keep their historical backend UUID so existing progress remains attached; cracked players go through `/register` + BCrypt; **premium nicknames are reserved** for their Mojang owners.
- **What you lose:** cracked clients trying to connect with a premium-looking nickname (e.g. someone else's name) are rejected with *"You are not logged into your Minecraft account."*
- **Use when:** public server accepting both premium and cracked players, where nickname ownership matters.

### Profile 2 — **Cracked-only**

```yaml
premium:
  check-enabled: false
```

- **What you get:** zero HTTP traffic to Mojang/Ashcon, zero writes to `PREMIUM_UUIDS`, every player forced into offline mode with deterministic offline UUID. All registrations go through `/register`.
- **What you lose:** **premium auto-login is gone for everyone** — even existing premium owners with a `PREMIUMUUID` record will be downgraded to offline UUID. Nickname-theft protection no longer exists; whoever registers a nickname first owns it.
- **Use when:** cracked-only server, dev/test environment, or any setup where you explicitly don't want Mojang in the loop.

### Profile 3 — **Permissive mixed**

```yaml
premium:
  check-enabled: true
  allow-cracked-on-premium-nicks: true
```

- **What you get:** existing premium owners (those already in `AUTH` with `PREMIUMUUID`) keep their established backend UUID identity and skip `/login`. Cracked clients **can** register a premium-looking nickname if it's not yet in the database.
- **What you lose:** **new premium players connecting for the first time get offline UUIDs permanently** — Velocity's PreLoginEvent has no "try online, fallback offline" mode ([PaperMC/Velocity#1590](https://github.com/PaperMC/Velocity/pull/1590), closed), so VeloAuth must pick one mode per connection. Once a nickname is registered as offline in VeloAuth, the real Mojang owner can no longer take it back automatically — they will hit the nickname-conflict path (`/vauth conflicts`).
- **Use when:** cracked-first server that wants to accept premium-looking nicknames without kicking anyone, and you accept that new premium owners may lose their premium UUID.

### Quick decision guide

| If you want… | Use profile |
|---|---|
| Strongest protection, premium UUIDs preserved | **1 — Mixed strict** |
| No Mojang contact at all, fully cracked | **2 — Cracked-only** |
| Accept everyone, premium nicks not reserved | **3 — Permissive mixed** |

There is no profile that "gives premium owners premium UUID *and* lets cracked clients on the same nickname through" — that requires a Velocity API feature that does not exist yet.

`premium.bypass-auth-server` is independent from the three nickname-protection profiles. Keep it
`false` to preserve the established flow where every Java connection briefly visits auth/limbo.
Set it to `true` only if Mojang-verified Java players should connect directly to Velocity's
forced-host/`try` backend target. Cracked players still use auth/limbo, and resolver/cache/name
matches never grant this bypass.

## Per-player premium switch

A website or admin tool can turn premium on or off for one account by changing
`AUTH.PREMIUM_MODE` in the configured database. VeloAuth adds the column on startup and only ever
reads it. The new value applies from the player's next connection; a player who is already online
is not affected until they reconnect.

| `PREMIUM_MODE` | Behaviour |
|---|---|
| `NULL` (default) | Automatic detection, as described above |
| `1` / `TRUE` | Premium: Mojang verification, no `/login` |
| `0` / `FALSE` | Cracked: offline mode with `/login` |

```sql
UPDATE AUTH SET PREMIUM_MODE = 1    WHERE LOWERCASENICKNAME = 'steve'; -- on
UPDATE AUTH SET PREMIUM_MODE = 0    WHERE LOWERCASENICKNAME = 'steve'; -- off
UPDATE AUTH SET PREMIUM_MODE = NULL WHERE LOWERCASENICKNAME = 'steve'; -- automatic
```

- **Only switch premium on for the real owner of the Minecraft account.** The next
  Mojang-verified login under that nickname takes over the account and its backend data. If the
  nickname has no Mojang account, or the player uses a cracked client, they cannot connect until
  the value is changed back.
- An account switched on keeps its existing `AUTH.UUID`, so backend data stays attached.
- Use `0`, not `NULL`, to switch off: once a Mojang UUID is bound, automatic detection treats the
  account as premium.
- `0` is ignored (with a warning in the log) for an account without a password, which would
  otherwise have no way to log in.
- The switch exists only for accounts with an `AUTH` row. Premium players who never registered
  have none.
- `premium.check-enabled: false` disables premium for everyone, whatever the column says.

### Default for new players

```yaml
premium:
  default-mode: auto # auto | cracked | premium
```

The value is written when a player registers. Existing rows are not changed, and `/vauth reload`
applies a new value.

| `default-mode` | New account gets | Notes |
|---|---|---|
| `auto` (default) | `NULL` | Behaves as before |
| `cracked` | `0` | Mojang owners without an account also have to `/register`, which gives them a row you can switch on. Anyone can register a premium nickname first |
| `premium` | `1` | Mojang authentication from the next login. Cracked players can register but **cannot join again** |

## VeloAuth Config

Minimal auth server configuration in `plugins/veloauth/config.yml`:

```yaml
language: en
# Set to false to use this language for every player instead of the Minecraft client locale.
detect-client-language: true
# Built-in language codes: "en", "pl", "si", "ru", "tr", "fr", "de", "fi", "nl", "es", "it", "cs", "ro", "sk", "zh_cn", "zh_hk", "ja", "hi", "vi", "ko", "th", "id", "pt_br"

auth-server:
  # Fresh configs and files without this key use external. Embedded is an explicit canary opt-in.
  mode: external
  # External mode only; ignored in embedded mode.
  server-name: limbo
  # Seconds before an unauthenticated player is kicked from the auth server.
  # Set to 0 to disable the kick (player can stay on auth/limbo indefinitely).
  timeout-seconds: 300
  embedded:
    # 0 = automatically select a free loopback port. The bind address is never public.
    # For modern forwarding, Velocity owns the existing forwarding secret and answers
    # VeloAuth's velocity:player_info query; do not copy any secret into this config.
    port: 0
    # This is a holding-session cap, not a promise that every host can absorb the same-size burst.
    # Through Velocity, budget roughly three socket descriptors per waiting player and stage-test
    # heap, ViaVersion path length, OS limits and event-loop latency before raising this value.
    max-connections: 512
    handshake-timeout-seconds: 10
    login-timeout-seconds: 15

# Optional tuning for heavy backend servers (large JVM heap, long GC pauses).
# VeloAuth pings the auth server, forced-host target and try-list/fallback
# backends before transferring a player. The default 3000ms may be too tight
# for big Paper/Spigot servers that don't answer a ping within 3s during a
# GC pause or warmup — raise it (e.g. 5000) so they aren't flagged offline.
# connection:
#   ping-timeout-ms: 3000
#   # Compatibility buffer before automatic auth/limbo -> backend transfer.
#   # 0-30000ms; default 1500ms. This is especially useful for modded clients.
#   auto-transfer-delay-ms: 1500

# Optional premium passthrough. Missing key means false, so existing configs keep
# their current routing after an upgrade. No database migration is involved.
premium:
  bypass-auth-server: false
```

Upgraded files are not rewritten to add `auto-transfer-delay-ms`; when it is absent, 1.5 still uses
the new 1500 ms default. The same holds for `connection.global-fallback` and
`connection.strict-forced-hosts`: without them, routing works as described above. Connection
tuning is restart-scoped, so changing it requires a full proxy restart rather than `/vauth reload`.

Player-facing messages use the Minecraft client language when `detect-client-language` is
enabled and a locale is available. Missing translations fall back to `language`, then English.
The first startup creates `plugins/veloauth/lang/` with editable templates. If the directory
already exists, deleted built-in files are not recreated; absent translations are read from the JAR.
To use a custom language, create its `messages_<code>.properties` file before selecting it.
An unrecognized language code with no custom file falls back to English without creating a file.

The embedded limbo's protocol and runtime model are described in [Architecture](architecture.md#embedded-limbo-runtime).

### Premium passthrough

With `premium.bypass-auth-server: true`, only a connection whose final
`Player#isOnlineMode()` is true skips auth/limbo. This is an opt-in resource trade-off: bots using
valid paid accounts can reach backend resources directly. `/vauth reload` applies this core
premium routing flag immediately; an invalid reload leaves the previous valid configuration active.

### Reload and restart behavior

`/vauth reload` parses and validates an unpublished configuration candidate first. If config
validation fails, all previously active **configuration values** remain in use. Language bundles
are reloaded as a separate step and are not part of the same transaction; they may refresh even
when config validation fails. Conversely, if config publication succeeds but language reload
fails, the command reports failure and keeps the previous language bundles, although the new
hot-reloadable config values may already be live. Removing `premium.allow-cracked-on-premium-nicks`
or `premium.bypass-auth-server` from a valid config restores the safe `false` default.

Only premium core routing flags, debug, report controls and language apply immediately. All
password and registration policy (BCrypt, length, complexity and per-IP limits) is restart-only.
Database/pool, auth-server topology (including the embedded runtime), connection tuning,
premium-resolver limits and sources, Floodgate, cache/session/brute-force policy, alerts, audit,
the complete two-factor/TOTP tree and the Modrinth update-check settings also require a full proxy
restart. A successful reload preserves those active values, validates and records the configured
candidate, and reports the exact groups waiting for restart. Invalid candidates leave both active
values and pending status unchanged.

### Diagnostic report (`/vauth report`)

`/vauth report` generates a diagnostic bundle and uploads it to [mclo.gs](https://mclo.gs) so you can share it with support. The report contains:

- **VeloAuth `config.yml`** — secrets redacted (`password`/`passwd`, webhook URLs, SSL passwords, API/access tokens, client secrets, forwarding secrets and connection-URL/query credentials → `<redacted>`)
- **`velocity.toml`** — secrets redacted (same redaction rules)
- **Active/pending settings status** — restart-only groups configured but not yet active
- **Recent proxy logs (opt-in)** — omitted by default because logs can contain IPs, chat and third-party secrets. With `include-logs: true`, the tail of `logs/latest.log` is capped at 10 MiB and passed through local best-effort redaction before upload, including login, registration, password-change and TOTP command arguments.
- **Metadata** — VeloAuth/Velocity/Java versions, online-mode, server count, database type, ping timeout, backend routing flags (`global_fallback`, `strict_forced_hosts`) and effective premium routing flags (visible); active auth-server name/mode/client compatibility, try-list and backend names (hidden, without backend addresses).

```yaml
report:
  enabled: true
  include-logs: false # privacy-safe default
```

Set `enabled: false` to disable the command entirely. Even with local redaction, treat every
generated link as public and share it only with trusted support staff.

### Update notifications

VeloAuth checks Modrinth for a newer stable VeloAuth release. The check is enabled by default:
60 seconds after a successful startup it sends one anonymous request to
[`api.modrinth.com`](https://docs.modrinth.com/api/operations/getprojectversions/) for the
`veloauth` project's published versions. Every later check is scheduled
`updates.check-interval-hours` (default 24) after the previous attempt completes, not on a fixed
wall-clock cadence, so a slow request never overlaps the next one. The request contains no
player, server, address or token data, and VeloAuth only compares the newest stable release with
the running version. It never downloads or installs an update — download releases from
[Modrinth](https://modrinth.com/plugin/veloauth) and replace the jar manually. Players with the
`veloauth.admin` permission receive a join notice when a newer stable release is available.
Builds whose version is not a plain numeric `x.y.z` release (for example SNAPSHOT or pre-release
builds) skip the check entirely and make no Modrinth request.

```yaml
updates:
  check-enabled: true
  check-interval-hours: 24
```

Set `check-enabled: false` to prevent all Modrinth traffic. `check-interval-hours` takes whole
hours (an integer); `0` performs only the single check 60 seconds after startup, with no periodic
requests, and negative values are invalid and reject the configuration. Both settings are
restart-only: `/vauth reload` keeps the running schedule, records the candidate values, and lists
`updates` in the pending-restart metadata. Because the setting is restart-scoped, disabling the
checker takes effect only after the next proxy restart.

### Anonymous bStats metrics

VeloAuth uses bStats' proxy-wide setting and does not add a second telemetry switch to
`config.yml`. Server owners retain the standard global control in
`plugins/bStats/config.txt`; change `enabled` there and restart Velocity. A missing VeloAuth
configuration key therefore cannot accidentally override the operator's global bStats choice.

The standard bStats Velocity payload already contains aggregate player count, registered backend
count, online mode, Velocity/plugin/Java versions and coarse OS/runtime information. VeloAuth adds
these bounded custom charts:

| Chart ID | bStats type | Reported value |
|---|---|---|
| `client_versions` | Advanced Pie | Current online players grouped only by Velocity protocol version |
| `auth_server_mode` | Simple Pie | `embedded` or `external` active at startup |
| `database_backend` | Simple Pie | `H2`, `SQLITE`, `MYSQL`, `POSTGRESQL`, or `OTHER` |
| `language` | Simple Pie | One of the 23 built-in codes, otherwise the single `custom` bucket |
| `premium_routing` | Simple Pie | `disabled`, `auth-server`, or `verified-bypass` |
| `floodgate_routing` | Simple Pie | `disabled`, `auth-server`, or `verified-bypass` |
| `two_factor_support` | Simple Pie | `enabled` or `disabled` |

`client_versions` is a point-in-time distribution of players online when bStats samples the proxy;
it is not a unique-player counter or session history. VeloAuth never reads or submits player names,
UUIDs, IP addresses, virtual hosts, database names, custom language names, passwords, forwarding
secrets or webhook URLs for these charts. The custom values are public aggregate project metrics.

Code registration alone does not create the visual cards on bStats. The VeloAuth project owner must
open the plugin's bStats page, choose **Edit**, and add the seven chart IDs above with the matching
types once. bStats normally sends its first sample a few minutes after startup and then roughly
every 30 minutes; metrics initialization failures are logged and isolated from player authentication.

### Password complexity policy (optional, off by default)

Default policy is **length-only** (8–72 chars) — friendly for casual servers, backward-compatible with LimboAuth. **If a player sets a weak password under default rules, that's on them.** Enable stricter rules only when you actually need them.

```yaml
security:
  min-password-length: 8
  max-password-length: 72
  # All counters default to 0 = no extra constraint.
  # Set any to >0 to require that many characters of the given class.
  password-policy:
    min-digits: 0       # 0 = off, e.g. 1 = require at least one digit
    min-uppercase: 0    # 0 = off, e.g. 1 = require at least one uppercase letter
    min-lowercase: 0    # 0 = off, e.g. 1 = require at least one lowercase letter
    min-special: 0      # 0 = off, e.g. 1 = require at least one special character
                        # (special = anything that is NOT a letter or digit)
```

**Profiles you can copy in:**

| Profile | digits | upper | lower | special | When to use |
|---|---|---|---|---|---|
| Relaxed (default) | 0 | 0 | 0 | 0 | Casual SMP, friendly servers, lobby networks |
| Standard | 1 | 1 | 1 | 0 | Mid-sized servers with staff accounts |
| Strict | 1 | 1 | 1 | 1 | Servers with economy/premium tiers or regulated regions |

Counters apply **on top of** `min-password-length`. Validation error messages (`validation.password.needs_digit/upper/lower/special`) are localized to all 23 supported languages.

### Message colors and HEX gradients

Player-facing messages in `plugins/veloauth/lang/messages_<lang>.properties` support legacy colors, decorations, and six-digit RGB colors. The recommended HEX form is `<#RRGGBB>`; legacy `&#RRGGBB`, `§#RRGGBB`, and `§x§R§R§G§G§B§B` forms are also accepted.

During an upgrade, existing external values remain authoritative except for three known historical
stock defaults. In the 23 built-in locales, exact unchanged values of `2fa.qr.warning`,
`admin.report.generating` and `admin.report.warning` are upgraded to the bundled 1.5 wording.
Only one exact canonical physical line is eligible; VeloAuth preserves custom, empty, reformatted
and duplicate entries byte-for-byte. Custom languages never receive this replacement. Missing
bundled keys are appended (custom languages receive English fallback keys). Publication uses a
validated sibling file and atomic replacement; a failed publication leaves the original untouched.
Back up and review `lang/` before the full restart because language-file migration is separate from
transactional config loading.

```properties
auth.header=<#FF6700>&lS<#FF7312>&le<#FF8024>&lc<#FF8C36>&lu<#FF9848>&lr<#FFA45A>&li<#FFB16C>&lt<#FFBD7E>&ly
```

Use `&l` for bold, `&o` for italic, `&n` for underline, and `&r` to reset formatting. Colors must contain exactly six hexadecimal digits: `<#FF6700>` is valid, while `<#HEX>` is not. This compact syntax is supported, but arbitrary MiniMessage tags such as `<gradient:...>` are not. Run `/vauth reload` after editing the active language file.

### Silencing "no server available" notifications

If your setup runs DiscordSRV or another plugin that kicks players before VeloAuth's backend-wait flow finishes, you can silence the in-chat "Waiting for a server…" notifications without forking the plugin: open the language file under `plugins/veloauth/lang/messages_<lang>.properties` and set the keys to empty values:

```properties
connection.waiting_for_server=
connection.error.no_servers=
```

Empty value = `sendMessage` is suppressed; logs are still written. Backend transfer retries continue regardless.

### Languages

Built-in language codes you can copy directly into config:

| Code | Language |
|------|----------|
| `en` | English |
| `pl` | Polish |
| `si` | Slovenian |
| `ru` | Russian |
| `tr` | Turkish |
| `fr` | French |
| `de` | German |
| `fi` | Finnish |
| `nl` | Dutch |
| `es` | Spanish |
| `it` | Italian |
| `cs` | Czech |
| `ro` | Romanian |
| `sk` | Slovak |
| `zh_cn` | Chinese Simplified |
| `zh_hk` | Chinese Traditional (Hong Kong) |
| `ja` | Japanese |
| `hi` | Hindi |
| `vi` | Vietnamese |
| `ko` | Korean |
| `th` | Thai |
| `id` | Indonesian |
| `pt_br` | Brazilian Portuguese |

### Floodgate

Optional Floodgate integration:

```yaml
floodgate:
  enabled: true
  username-prefix: "."
  bypass-auth-server: true
```

Install Floodgate on the Velocity proxy and set Geyser's `auth-type` to `floodgate` as described in the [official proxy setup guide](https://geysermc.org/wiki/floodgate/setup/proxy-servers/). VeloAuth reads the effective prefix and active player registry from Floodgate's live API. `username-prefix` is retained as a fallback for startup/API-unavailable scenarios; a mismatch is logged and the live Floodgate value wins.

Bedrock handling is deliberately split into two checks:

1. During `PreLoginEvent`, a live Floodgate player (including a linked Java account) is forced into offline mode and never queried against Mojang. This prevents linked Bedrock users from accidentally entering the Java-premium handshake.
2. Auth-server bypass is granted only after Floodgate confirms the final player UUID. A Java/cracked client cannot obtain bypass merely by copying the configured prefix. This check also applies when Velocity's initial target is the auth server; a confirmed Floodgate player is sent to a reachable non-auth backend or, when none is available, disconnected with a localized message.

With `bypass-auth-server: false`, Floodgate identities are still kept out of Mojang reconciliation, but they follow the normal VeloAuth auth-server flow. With it enabled, Bedrock players go directly to the forced-host/`try` target selected by Velocity.

## Discord Webhooks

VeloAuth posts Discord webhook alerts when premium-resolver failure rates breach a threshold. Wired through `PremiumResolverAlertService` and triggered on every Mojang/Ashcon resolver attempt.

```yaml
alerts:
  enabled: true                 # master switch; false disables all alerting
  discord:
    enabled: true
    webhook-url: "https://discord.com/api/webhooks/.../..."
  failure-rate-threshold: 0.5   # alert when ≥50% of resolutions fail
  min-requests-for-alert: 10    # don't alert until at least N attempts in the window
  check-interval-minutes: 5     # rolling metric window
  alert-cooldown-minutes: 30    # minimum gap between two alerts
```

The cooldown begins only after Discord accepts the webhook. A timeout, rejected request or executor
failure leaves the alert eligible for retry; only one delivery attempt can be in flight at a time.

## Database Config

Supported: H2 (default, local), SQLite (local), MySQL and PostgreSQL. Remote databases use HikariCP;
local databases use direct JDBC. A minimal PostgreSQL configuration is:

```yaml
database:
  storage-type: POSTGRESQL
  hostname: db.example.com
  port: 5432
  database: veloauth
  user: veloauth
  password: "replace-me"
  connection-pool-size: 20
  postgresql:
    ssl-enabled: true
    ssl-mode: "require"
```

Prefer the structured fields above. For MySQL with a private CA, add that CA to the JVM trust store
or configure an explicit `sslMode` in `connection-parameters`. If `connection-url` is used, put
query parameters in `connection-parameters`; credentials and SSL secrets are redacted from
`/vauth report`. Always back up the database before changing storage type, importing LimboAuth data
or upgrading a release that contains schema changes.

H2 and SQLite live under `plugins/veloauth/data/` inside the plugin data directory. Installations
upgraded from releases that used `./data` relative to the proxy working directory are migrated
automatically on startup: the database files are moved once, and if the move fails (or an H2 lock
file suggests another process still owns the database) VeloAuth keeps using the legacy location
unchanged, so an upgrade can never lose an existing database. When downgrading below 1.6.1, stop
the proxy and move the files from `plugins/veloauth/data/` back to `data/` in the proxy working
directory first — older versions only look there. Registration uses an insert-only database
operation, so two concurrent proxies/clients cannot replace the first account owner. Normal
authenticated account updates still use UPSERT, with duplicate-race recovery in a fresh transaction
for PostgreSQL compatibility and a bounded retry for standard transaction deadlocks/serialization
failures. Migration metadata is limited to the active catalog/schema, so unrelated tables in another
PostgreSQL schema cannot suppress an additive migration.
