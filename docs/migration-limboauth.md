# LimboAuth Migration

This document walks through moving an existing LimboAuth database to VeloAuth, including the UUID-preservation rules and the rollback requirements.

Part of the [VeloAuth documentation](../README.md#documentation).

VeloAuth is schema-compatible with supported LimboAuth databases and performs required additive
changes automatically. Always test the exact lineage on a database and backend-player-data copy:

1. Stop LimboAuth on your backend servers
2. Install VeloAuth on Velocity
3. Configure VeloAuth to use the same database as LimboAuth
4. Before startup, inventory passwordless rows. The lineage-safe eligible shape has `HASH` null/blank,
   an offline (version 3) `AUTH.UUID`, and `PREMIUMUUID` null/blank or equal to `AUTH.UUID`
5. Start Velocity and verify the marked count in the log before allowing players to connect. Only
   eligible rows whose `PRESERVE_UUID` is null or false are counted on that run; already-true rows
   are excluded on rerun

Players who previously used LimboAuth's `/premium` keep the historical `AUTH.UUID` exposed to
backend servers, while the Mojang-verified UUID is stored separately in `AUTH.PREMIUMUUID`.
`AUTH.PRESERVE_UUID`, `AUTH.HASH` nullability relaxation (for LimboAuth's `HASH NOT NULL`
constraint), and supporting indexes are applied automatically and idempotently. Schema provenance
version 2 is recorded only after the required backfill succeeds. Passwordless rows with a distinct
existing premium UUID and ordinary hashed accounts are not auto-marked. A Mojang (version 4)
`AUTH.UUID` without a stored owner may belong to a previous owner of the nickname, so a different
verified player joins with their own UUID and the log shows both. No manual UUID rewrite is
required. This is still a database migration: keep the previous 1.4 JAR/config and an
external-limbo rollback profile available for a full-restart rollback.

## Automatic H2 Database Format Upgrade (LimboAuth v1 / v2)

LimboAuth v1 (`limboauth.mv.db`, H2 1.4.200 / MVStore format 1) and LimboAuth v2
(`limboauth-v2.mv.db`, H2 2.1.214 / MVStore format 2) use older H2 storage formats and an
uppercase `PUBLIC.AUTH` table schema, whereas VeloAuth bundles H2 2.6.x (MVStore format 3) with
`MODE=MySQL;DATABASE_TO_LOWER=TRUE`.

When you copy a LimboAuth `.mv.db` file into `plugins/veloauth/data/<database>.mv.db` (default:
`veloauth.mv.db`), VeloAuth automatically detects and converts it on startup before opening the
database:

- **MVStore format 1 or 2**: VeloAuth downloads the SHA-256-pinned legacy H2 driver from Maven
  Central into `plugins/veloauth/data/h2-upgrade-cache/`, exports `AUTH` from an isolated working
  copy into a format 3 database using VeloAuth's lowercase schema, verifies the exact row count,
  saves the original file as `<database>.mv.db.legacy-format<N>.bak`, and swaps the upgraded file
  into place.
- **Format 3 with uppercase `PUBLIC.AUTH`**: If you previously converted a LimboAuth H2 file to
  format 3 without `DATABASE_TO_LOWER=TRUE`, VeloAuth detects `PUBLIC.AUTH`, migrates it using the
  bundled H2 driver (no download required), and preserves the original as
  `<database>.mv.db.legacy-uppercase.bak`.
- **Air-gapped / offline servers**: Pre-place the verified driver JAR in
  `plugins/veloauth/data/h2-upgrade-cache/` before starting Velocity:
  - LimboAuth v2 (format 2): `h2-2.1.214.jar` — SHA-256
    `d623cdc0f61d218cf549a8d09f1c391ff91096116b22e2475475fce4fbe72bd0`
  - LimboAuth v1 (format 1): `h2-1.4.200.jar` — SHA-256
    `3ad9ac4b6aae9cd9d3ac1c447465e1ed06019b851b893dd6a8d76ddb6d85bca6`

Stop LimboAuth and every other proxy that uses the file before starting VeloAuth. VeloAuth refuses to
convert a database that is still open, and leaves it unchanged.

### Accounts missing after an earlier VeloAuth version

VeloAuth 1.6.5 could open an uppercase LimboAuth database and create its own empty account table next
to the original one, so every player looked unregistered. What happens on the next start depends on
that new table:

- **No accounts in it yet**: the original accounts are converted automatically. Other VeloAuth data,
  such as the audit log, is kept.
- **Players already registered in it**: VeloAuth changes nothing, keeps using the current accounts,
  and logs a warning with both account counts. To go back to the LimboAuth accounts, stop the proxy,
  move `<database>.mv.db` somewhere safe, copy the original LimboAuth file in its place, and start
  again. Accounts registered in the meantime are not carried over.
