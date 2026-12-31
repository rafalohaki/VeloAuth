# Setup

This document covers installing, updating and upgrading VeloAuth, choosing between an external and the embedded auth server, and the Velocity-side routing that delivers players to your backends.

Part of the [VeloAuth documentation](../README.md#documentation).

## When to use VeloAuth

- **You run a Velocity proxy** with one or more backend servers and need authentication at the proxy layer (not per-backend).
- **You accept both premium and cracked players** and need automatic, fail-secure routing — premium players skip `/login`, cracked players go through BCrypt-hashed registration.
- **You already use LimboAuth** and want to migrate without losing data — VeloAuth reads the same database schema.
- **You want predictable performance** — premium status is resolved through a three-layer cache (in-memory → DB → Mojang/Ashcon API), while HTTP, Floodgate registry scans, database calls and backend pings stay off Velocity event threads.

If you only run a single backend server (Paper/Spigot/Folia) without a proxy, you don't need VeloAuth — use a backend-side auth plugin instead.

## Installation

1. Prepare a Velocity-compatible external limbo and register it as `limbo` in `velocity.toml`.
2. Download VeloAuth from Modrinth and place the file in your Velocity `plugins/` folder.
3. Start Velocity. A new installation creates `config.yml` with `auth-server.mode: external` and
   uses the registered `limbo` server. Embedded mode remains an explicit staging/canary opt-in.
4. Stop Velocity and configure the database in `plugins/veloauth/config.yml`.
5. Restart Velocity. Plugin upgrades and auth-topology changes always require a full proxy restart.

**Note:** Floodgate support is disabled by default. Enable it only if you actually use Geyser/Floodgate.

## Updating an existing 1.6.x installation

1. Back up `config.yml` and `lang/` and keep the previous VeloAuth JAR. Update Velocity itself
   to 4.3.1 or newer for the patched proxy libraries and Minecraft 26.3 support.
2. Replace the VeloAuth JAR and restart the proxy. Existing auth-server modes do not change.
   An embedded installation without a cached ViaVersion 5.12.3 artifact needs outbound HTTPS
   to `repo.viaversion.com` for its first startup. External mode still depends on the external
   limbo's own client-version support.
3. Canary the exact JAR: register or log in with a non-default client language, verify the
   backend transfer and welcome, and check that a verified premium player follows the existing
   route. With embedded limbo, check a 26.3 client and at least one older client.
4. If the update fails, put back the previous VeloAuth JAR and restart. Keep the patched proxy
   if it is compatible with the previous JAR. This update does not require a database migration.

## Upgrading from 1.4 or a LimboAuth lineage

1. Stop the proxy and take restorable backups of the authentication database, backend player data,
   `config.yml`, `lang/`, and `velocity.toml`. Keep the previous 1.4 JAR and external-limbo profile.
2. Test a copy first. Inventory passwordless legacy rows and distinguish the lineage-safe eligible
   shape: `HASH` is null/blank, `AUTH.UUID` is an offline (version 3) UUID, and `PREMIUMUUID` is
   null/blank or equal to `AUTH.UUID`. A passwordless row
   with a different premium UUID is deliberately ineligible; hashed offline accounts are controls.
3. Start the new version against the copy and review the `VA-1501 legacy UUID preservation
   marked=...` log. The per-run count includes only eligible rows whose `PRESERVE_UUID` is null or
   false; an already-true eligible row is not counted again on a rerun. The idempotent
   backfill sets only `PRESERVE_UUID=true` and records schema provenance version 2 after success. It
   does not rewrite account UUIDs, hashes, IPs, TOTP values, registration dates or login dates.
4. Existing configurations without `auth-server.mode` and freshly generated configurations both
   use `external`; an existing explicit `embedded` selection remains embedded. Files are not
   rewritten. The absent-key automatic-transfer delay changes from the historical 300 ms to 1500 ms;
   set `connection.auto-transfer-delay-ms` explicitly only after testing the desired dwell time.
5. Existing external language values remain operator-owned, with one narrow 1.5 repair: in the 23
   built-in locale files VeloAuth replaces the exact historical stock defaults for
   `2fa.qr.warning`, `admin.report.generating` and `admin.report.warning` with their corrected 1.5
   defaults. Only one exact canonical physical line is eligible; custom, empty, reformatted or
   duplicate entries are preserved byte-for-byte. Custom-language files are never stock-migrated.
   Missing bundled keys are still appended. Back up and review the resulting `lang/` files before
   production rollout.
6. Replace the JAR and perform a full restart. Canary premium, cracked register/login/reconnect,
   2FA, optional Floodgate, forced hosts, Velocity `try` fallback and backend outage recovery with
   the exact checksummed candidate.
7. If the canary fails, restore the previous database/config copy and 1.4 JAR, select `external`
   mode, and perform another full restart. `/vauth reload` is neither an upgrade nor rollback path.

For the database-side migration steps and UUID-preservation rules, see [LimboAuth Migration](migration-limboauth.md).

## Velocity Config

The default external mode requires the configured auth server in `velocity.toml`; keep it out of
the backend `try` list. If you explicitly opt in to embedded mode, do not add the reserved
`veloauth-embedded-limbo` name: VeloAuth registers and removes it atomically at runtime. When
Velocity or Velocity-CTD uses `player-info-forwarding-mode = "modern"`, clients on 1.13 or newer
complete the standard `velocity:player_info` login query automatically. Velocity reads
`forwarding-secret-file` and signs its response; VeloAuth never copies, logs or adds that secret to
`config.yml`. Modern forwarding itself does not support 1.8-1.12 clients, independently of the
embedded limbo's wider protocol matrix.

The embedded limbo has no player-chat surface; `/login`, `/register` and `/2fa` remain
Velocity-owned commands. Its private protocol translator marks that temporary, chat-free state as
secure so modern clients do not show the misleading "Chat messages can't be verified" toast. The
real backend still supplies its own signed-chat policy after transfer; VeloAuth does not change it.
Cracked players deliberately stay connected in this limbo, including across recurring keepalives,
until the required authentication steps succeed; only the existing post-auth flow transfers them
to a real backend.

The chunk-free holding state is presented to clients as `minecraft:the_end`, giving the temporary
authentication screen a darker backdrop without creating or saving an End world. This is not a
configuration option and affects only embedded limbo: after authentication the backend sends its
own dimension, game mode and world state normally. Embedded Join Game uses spectator mode so an
idle vanilla client remains suspended instead of producing continuous fall movement. The limbo
still has no blocks, world ticks, physics, fall damage or persisted gameplay state.

```toml
[servers]
limbo = "127.0.0.1:25566"  # Default external auth server; keep it out of try
lobby = "127.0.0.1:25565"  # Typical backend server
survival = "127.0.0.1:25567" # Another backend server

try = ["lobby", "survival"]  # Backend fallback order

[forced-hosts]
# VeloAuth fully respects Velocity's forced hosts!
# With the default premium routing, players connecting via this host visit the auth server
# and are then transferred to 'survival'. Verified premium players can keep the
# direct 'survival' target only when premium.bypass-auth-server is explicitly true.
"survival.example.com" = ["survival"]
```

VeloAuth preserves a forced-host target across the auth flow. With premium passthrough enabled, a
Mojang-verified player keeps Velocity's original backend target; if Velocity initially selected an
auth server, VeloAuth asynchronously selects a backend as described below.

### Backend selection after authentication

When VeloAuth moves a player off the auth server (after `/login` or `/register`, automatic
transfer, the background wait loop, or the premium/Floodgate bypass when Velocity's first target
is the auth server), it pings the servers of each step and takes the first available one in list
order:

1. The server Velocity first picked for the player (a `[forced-hosts]` entry or the first `try`
   entry), stored before the redirect to the auth server.
2. The Velocity `try` list, in order.
3. Global fallback: every other registered server, in Velocity's order.

The auth server is never selected. When nothing answers, the player stays on the auth server, is
told that no game server is available yet, and VeloAuth retries every 5 seconds for up to 5
minutes. The bypass is the exception: a premium or Floodgate player who cannot be placed is
disconnected with the localized `connection.error.no_servers` message.

Velocity itself never moves a player from a forced host to `try`. Two restart-scoped options in
`config.yml` bring that behaviour to VeloAuth and bound the global fallback; both default to the
ordering above:

```yaml
connection:
  # false = no server outside the Velocity `try` list is tried. The server Velocity first
  # picked and, with strict-forced-hosts, the player's forced-host list still apply. When
  # nothing is available, the player waits on the auth server instead of being sent elsewhere.
  global-fallback: true
  # true = a player who joined through a [forced-hosts] hostname only goes to that host's
  # servers, in the configured order, with no `try` list and no global fallback. Other
  # hostnames keep the ordering above.
  strict-forced-hosts: false
```

With `strict-forced-hosts`, independent servers behind their own hostnames never receive each
other's players: while `a` is down, a player who joined through `a.example.com` waits on the auth
server instead of being sent to `b`. Every `[forced-hosts]` entry that players join through must
then list at least one server other than the auth server. An entry such as
`"play.example.com" = ["limbo"]` can never move its players off the auth server; VeloAuth warns
about each such entry at startup and, rate-limited, when it blocks a transfer. Fix the mapping by
adding a game server to the entry, for example `["limbo", "lobby"]`.

Whenever one of the options blocks a transfer, VeloAuth logs a warning, at most one every 30
seconds per kind. Both keys take a YAML boolean (`true` or `false`; `yes`, `no`, `on` and `off`
count as well). Any other value, including an empty one, rejects the configuration instead of
silently restoring the default routing. A misspelled key under `connection` is ignored with a
warning, and the effective routing is logged as `Backend routing: ...` when the proxy starts.

`[forced-hosts]` is keyed by the hostname the client sends, so strict routing separates servers
by join address. It is not an access-control boundary: a client presenting an unlisted hostname
gets the normal `try` flow.

## Auth server modes

VeloAuth runs with either an external auth server (the default) or its optional embedded limbo.
Both modes are configured through the `auth-server` block in [Configuration](configuration.md#veloauth-config);
the embedded runtime model is described in [Architecture](architecture.md#embedded-limbo-runtime).

### External auth server

To retain an existing standalone limbo, use:

```yaml
auth-server:
  mode: external
  server-name: limbo
  timeout-seconds: 300
```

Register `limbo` in `velocity.toml` and keep it out of the backend `try` list. External mode keeps
the historical routing and does not download or initialize the managed protocol runtime.
