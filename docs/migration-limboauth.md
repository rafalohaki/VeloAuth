# LimboAuth Migration

This document walks through moving an existing LimboAuth database to VeloAuth, including the UUID-preservation rules and the rollback requirements.

Part of the [VeloAuth documentation](../README.md#documentation).

VeloAuth is schema-compatible with supported LimboAuth databases and performs required additive
changes automatically. Always test the exact lineage on a database and backend-player-data copy:

1. Stop LimboAuth on your backend servers
2. Install VeloAuth on Velocity
3. Configure VeloAuth to use the same database as LimboAuth
4. Before startup, inventory passwordless rows. The lineage-safe eligible shape has `HASH` null/blank
   and `PREMIUMUUID` null or equal to `AUTH.UUID`
5. Start Velocity and verify the migration candidate/marked counts before allowing players to
   connect. Only eligible rows whose `PRESERVE_UUID` is null or false are outstanding candidates on
   that run; already-true rows are excluded on rerun

Players who previously used LimboAuth's `/premium` keep the historical `AUTH.UUID` exposed to
backend servers, while the Mojang-verified UUID is stored separately in `AUTH.PREMIUMUUID`.
`AUTH.PRESERVE_UUID` and supporting indexes are created automatically and idempotently; schema
provenance version 2 is recorded only after the required backfill succeeds. Passwordless rows with
a distinct existing premium UUID and ordinary hashed accounts are not auto-marked. No manual UUID
rewrite is required. This is still a database migration: keep the previous 1.4 JAR/config and an
external-limbo rollback profile available for a full-restart rollback.
