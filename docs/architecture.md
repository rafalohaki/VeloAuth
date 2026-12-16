# Architecture

This document explains VeloAuth's release model, the embedded limbo's protocol runtime, and how authentication, premium resolution and nickname protection work.

Part of the [VeloAuth documentation](../README.md#documentation).

## Architecture and releases

- Published release notes and downloadable artifacts are available on
  [GitHub Releases](https://github.com/rafalohaki/VeloAuth/releases) and
  [Modrinth](https://modrinth.com/plugin/veloauth).

Every `main` push that passes the full verify matrix and the OSV dependency scan republishes the
single `latest` release in place. Its title and notes carry the exact Maven version and source commit
(`Rolling Latest Build — <version> @ <sha>`), and it owns the permanent download URL
`https://github.com/rafalohaki/VeloAuth/releases/latest/download/veloauth-latest.jar`. The `latest`
tag is repointed through the git ref API and the asset is replaced with `--clobber`, so watchers
are not notified again on every push and the rolling build is the only release on the page.

The earlier versioned channel — immutable `v*` tag releases with attestation, a protected
environment and operator sign-off evidence — is discontinued: the workflow no longer runs on tag
pushes, so nothing else can publish a release. Previously published versioned artifacts (for
example `v1.6.0`) can still be verified offline with `verify-release-candidate.sh --existing` and
`gh attestation verify` as documented in [Verification](verification.md), and
`verify-release-identity.sh` still checks that a built JAR's internal identity matches the Maven
version.

## Embedded limbo runtime

Embedded limbo uses a minimal Minecraft 1.8 (protocol 47) server codec. A private ViaVersion runtime
translates every newer release for which ViaVersion exposes a complete path back to 1.8. The pinned
runtime in this release supports **1.8 through 26.3**; later support requires a maintainer-reviewed
ViaVersion artifact rather than an MCProtocolLib protocol constant. ViaBackwards is intentionally
not used: it translates older clients to a newer server, the opposite of this 1.8-base topology.
MCProtocolLib remains the embedded listener/session/framing engine and hosts VeloAuth's custom
protocol-47 `PacketCodec`; ViaVersion transforms packets inside that already-created Netty channel.
Because MCProtocolLib always sees the fixed 1.8 codec, a new client release normally requires only a
new ViaVersion mapping, not an MCProtocolLib update.

In embedded mode, startup may use a previously activated reviewed runtime only when its complete
version, HTTPS URL and SHA-256 still exactly match an immutable descriptor compiled into the
installed VeloAuth release; the release's checksum-pinned ViaVersion `5.12.3` remains the final
fallback. `reviewed-runtime-updates: false` is the default and performs no remote update check. When
an operator explicitly enables that restart-only setting, VeloAuth may stage only the exact
candidate descriptor embedded by the VeloAuth maintainers in the installed release. It does not
read Maven `latest` metadata or a same-origin checksum sidecar. The artifact download has no
redirects, is time/size bounded, structurally validated and atomically published; legacy manifests
and self-asserted descriptors are rejected.

A staged candidate never replaces classes serving current players. On the next full restart,
VeloAuth initializes every advertised translation path and completes a real loopback login plus
keepalive with the bundled client (currently 26.3) before selecting it. Pending remains staged until
the actual embedded listener is published in Velocity; only then is it promoted. An incompatible,
corrupt or behaviorally broken candidate falls back to an active descriptor still approved by the
installed release and then the build-pinned runtime in the same startup. Approved cached candidates
continue to start offline. A plugin upgrade that no longer embeds an old active descriptor removes
that manifest and safely returns to the new release's build pin.
Corrupt or off-repository manifests are removed automatically, and concurrent runtime preparation
is serialized so one proxy process cannot download/publish the same artifact twice.

External mode performs no runtime check, download, directory creation, or ViaVersion classloading.
Neither auth-server mode reads or generates a Velocity forwarding secret, and installing the
ViaVersion proxy plugin is not required. In embedded mode the proxy-owned modern-forwarding
handshake uses Velocity's configured secret without exposing it to VeloAuth. Protocol support cannot
precede upstream ViaVersion support or maintainer review. ViaVersion is separately licensed under
GPL-3.0; see [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## How It Works

### Authentication Flow
1. **Player connects** to Velocity
2. **VeloAuth checks** authoritative premium state in `AUTH`, then the in-memory premium cache
3. If **not in memory**, checks the `PREMIUM_UUIDS` database cache (persistent across restarts, but never authoritative over `AUTH`)
4. If **not in DB cache**, resolves via Mojang and the configured mirrors in parallel using virtual threads. If Mojang is temporarily unavailable, VeloAuth tries the official Minecraft Services profile endpoint. A mirror can confirm a premium account, but only Mojang or Minecraft Services can classify a nickname as offline: when both are silent, the login is denied with "Cannot verify your account" until one answers
5. Velocity completes the selected online/offline handshake; premium Java identity is trusted only when the final `Player#isOnlineMode()` is `true`
6. By default **every Java player** is sent through the auth server. A confirmed Floodgate UUID can use its separate bypass; a Mojang-verified Java player can preserve the original forced-host/`try` target only with `premium.bypass-auth-server: true`
7. Premium players on auth/limbo are transferred automatically; cracked players type **/login** or **/register**, are verified with BCrypt, and first registration ownership is committed atomically by the database
8. **VeloAuth connects** the authorized player to the first available non-auth backend, following the order in [Backend selection after authentication](setup.md#backend-selection-after-authentication)

### Premium Resolution (3 layers)
```
Connect → [In-memory cache] → [Database cache] → [Mojang + mirror APIs]
              ~0ms                ~1ms                    ~200-500ms
                                                           `- official Minecraft Services fallback on transient Mojang failure
```
API calls run in parallel on virtual threads. Concurrent requests for the same cold nickname
share one lookup; per-IP and global admission limits prevent one source from consuming resolver
capacity for the whole proxy. The official fallback shares Mojang's outbound request budget and is
not used to bypass local or upstream rate limits. Transient `UNKNOWN` results are not cached as
offline misses, so a later join can retry. Confirmed results are cached in the database and survive
proxy restarts.

Only Mojang and Minecraft Services classify a nickname as offline. Mirrors such as Ashcon and WPME
are consulted for premium confirmation only, so a stale mirror can never hand a premium nickname
to a cracked client while Mojang is unreachable. Players whose nickname is cached keep joining
during such an outage; a nickname without a cache entry is denied until a first-party endpoint
answers.

### Nickname Change Detection
When a premium player logs in with a different username than what is stored (Mojang account rename), VeloAuth automatically detects the mismatch and updates the database record, keeping the UUID-to-username mapping accurate without any admin intervention.

### Nickname Protection System
- **Premium nicknames are reserved** unless already registered by cracked players
- **Nickname conflicts** when a password account's nickname also belongs to a Mojang account: the
  account owner keeps logging in with the password, and the Mojang owner joins through the Mojang
  handshake with their own UUID and data. They cannot be online under the nickname at the same
  time. The conflict is listed in `/vauth conflicts`.
- **Admin tools** for managing nickname conflicts
- **Automatic blocking** of cracked players trying premium nicknames
