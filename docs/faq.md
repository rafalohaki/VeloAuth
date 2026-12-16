# FAQ / Troubleshooting

This document answers common VeloAuth questions and troubleshooting scenarios, from nickname-protection kicks and reconnect messages to logging and filesystem errors.

Part of the [VeloAuth documentation](../README.md#documentation).

**Q: A cracked player tries to join with a premium nickname and gets "You are not logged into your Minecraft account."**
This is **VeloAuth actively enforcing nickname-theft protection**, not Velocity's own online-mode check. When premium detection finds the nickname in Mojang's database and no record exists in VeloAuth's DB yet, VeloAuth calls Velocity's `PreLoginComponentResult.forceOnlineMode()` — which forces Mojang session-server auth **regardless** of `online-mode = false` in `velocity.toml`. A cracked client cannot pass that handshake and gets kicked.

If your server explicitly accepts cracked players on premium nicknames, you have three options:

1. **Recommended — opt in per-nickname behavior:** set `premium.allow-cracked-on-premium-nicks: true` in `plugins/veloauth/config.yml`. Premium nicks with no DB record will be forced into offline mode so a cracked client can register first. Premium owners returning to a nickname that's *already registered as premium* still get the normal Mojang handshake.
2. **Disable premium detection entirely:** set `premium.check-enabled: false`. Removes nickname-theft protection for **all** nicks — every connection is forced offline.
3. **Pre-register the nickname:** have an admin (or the cracked player) register the nickname through `/register` before the premium owner tries to join. The existing nickname-conflict path then routes that nickname to offline mode automatically.

Important trade-off for options 1 and 2: once a premium nickname is registered as offline in VeloAuth, the real Mojang owner does not take over that account. A client that presents a Mojang-signed key in its login packet is routed through the Mojang handshake and joins with its own UUID and data, while the account owner keeps the password login. Only Minecraft 1.19 to 1.19.2 send such a key at login: since 1.19.3 the profile key is no longer part of the login packet, so on current client versions the Mojang owner of an offline-registered nickname still gets the password flow. A client without such a key on that nickname also gets the offline flow, and the conflict is listed in `/vauth conflicts`.

**Q: A reconnect says "You are already connecting" or "You are already connected to this proxy" even though the player left.**
These messages come from different layers:

- `You are already connecting. Please wait.` is VeloAuth's concurrent `PreLogin` guard. Since 1.4, an abandoned connection releases ownership immediately; a genuinely active login attempt is still denied to prevent concurrent authentication races. The log contains `[DUPLICATE PRELOGIN]` when this guard is responsible.
- `You are already connected to this proxy!` is Velocity's duplicate-player check after login. For cracked players VeloAuth must not automatically kick the existing session merely because another client supplied the same nickname — that would let anyone disconnect an authenticated player without knowing their password. If this persists beyond a normal network timeout, inspect Velocity's connection logs for a connection that never closed cleanly.

VeloAuth 1.4+ invalidates offline authorization, session state and pending 2FA as soon as Velocity
emits the disconnect event. A cracked player therefore has to `/login` again after reconnecting;
this prevents another client on the same public IP from inheriting a previous connection's session.

**Q: What does `/logout` do for cracked, premium and 2FA-enabled players?**
`/logout` ends the invoking player's current proxy connection; it never transfers that connection
back to auth/limbo. Disconnect cleanup invalidates that concrete connection's authorization,
session, pending 2FA challenge, auth timeout and transfer work. Cracked players must enter their
password (and TOTP when enabled) after reconnecting. Premium and Floodgate clients still perform
their normal upstream identity handshake and may be authorized automatically under the configured
bypass policy. Disconnecting discards an unfinished setup challenge but does not remove an already
stored TOTP secret or reset one-time-code replay protection. If auth/limbo is unavailable on
reconnect, normal fail-secure
routing applies; `/logout` does not keep or resurrect the old session. A delayed disconnect from a
replaced connection cannot clear the newer connection's state.

**Q: The `Failed to transfer player X: TextComponentImpl{content="...", style=StyleImpl{...}}` spam in logs is gone — anything I need to do?**
No action needed. VeloAuth 1.2.0+ renders kick reasons as plain text via `KickReasonRenderer`. Log lines now read e.g. `Failed to transfer player Alice to server lobby (Status: CONNECTION_CANCELLED): You must link your Discord account to play.`

**Q: My `language: en` config still shows Polish strings in some logs.**
Fixed in 1.2.0 — all operator-facing log messages and exception strings are now English regardless of `language` setting. The `language` key only controls **player-facing** messages.

**Q: "Database not connected" right after Velocity startup.**
Fixed in 1.2.0 — health check runs once synchronously before the 30s scheduler kicks in. The `isConnected()` gate used by admin commands now reflects pool state (initialized + not shut down) rather than waiting for the first health check.

**Q: Shutdown prints `FileNotFoundException: logs/latest.log (Permission denied)`.**
This path is Velocity's global Log4j output, not a VeloAuth log file. Stop the proxy and verify that
the same OS/container user that launches Java can traverse the proxy directory and create, append
and rename files under `logs/`. In a hosting panel, repair the owner/group through its file manager
or support tooling; do not grant world-writable permissions and do not make VeloAuth change host
filesystem ownership. The embedded smoke test checks that VeloAuth itself closes cleanly and that
this error is absent in a writable runtime directory, but it cannot repair permissions outside the
plugin data directory.
