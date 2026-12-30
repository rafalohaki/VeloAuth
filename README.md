<p align="center">
  <img src="https://cdn.modrinth.com/data/cached_images/a31eec688d48cffe2770bd961e5d134c71b8b662.png" alt="VeloAuth">
</p>

# VeloAuth

[![Modrinth](https://img.shields.io/badge/Modrinth-00AF5C?style=for-the-badge&logo=modrinth&logoColor=white)](https://modrinth.com/plugin/veloauth)
[![Discord](https://img.shields.io/badge/Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/e2RkPbc3ZR)
[![License](https://img.shields.io/github/license/rafalohaki/veloauth?style=for-the-badge)](LICENSE)
[![bStats](https://img.shields.io/badge/bStats-Tracked-blue?style=for-the-badge)](https://bstats.org/plugin/velocity/VeloAuth)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-FF5E5B?style=for-the-badge&logo=kofi&logoColor=white)](https://ko-fi.com/rafalo)

**Complete Velocity authentication plugin** with intelligent nickname protection, premium auto-login, and secure offline player management.

## What is VeloAuth?

VeloAuth is a comprehensive authentication system for Velocity proxy that handles all player authorization before they reach your backend servers. It includes a loopback-only embedded limbo and can also keep using an existing external limbo server, while protecting nickname ownership through intelligent conflict resolution.

## Live test server

**[2b2t.pl](https://2b2t.pl)** runs VeloAuth in production and tests release candidates before publication. Join the server to try premium auto-login, offline registration, and nickname protection on a live network.

## Key Features

- 🔒 **Intelligent Nickname Protection** - Premium nicknames are reserved unless already registered by cracked players
- ⚡ **Premium Auto-Login** - Mojang account owners skip password entry after Velocity verifies their session; auth/limbo passthrough is a separate opt-in
- 🔄 **Automatic Nickname Change Detection** - Detects when a premium player renames their Mojang account and updates the database record automatically
- 🛡️ **Secure Offline Auth** - BCrypt password hashing, brute-force protection, and atomic first-owner registration enforced by the database
- 📱 **Optional Floodgate Support** - Bedrock and linked Floodgate accounts are detected before Mojang resolution; only UUIDs confirmed by Floodgate can bypass the auth server
- 🧩 **Optional Self-Contained Limbo** - Explicitly enabled installations can use the built-in 1.8-base limbo with a reviewed, checksum-pinned ViaVersion runtime; external limbo remains the default
- 🗺️ **Forced Hosts Support** - Players connect via custom domains (e.g., `pvp.server.com`) and are properly routed to their intended server *after* authentication
- 🚫 **Smart Command Hiding** - Authentication commands (`/login`, `/register`) are hidden while authorization and the matching login session are active; expired sessions expose the recovery commands again
- 🚀 **High Performance** - Bounded three-layer premium cache, non-blocking ordered backend selection and ownership-safe per-player tasks keep proxy event loops free
- 🔐 **Optional 2FA (TOTP)** - Opt-in RFC 6238 second factor compatible with Google Authenticator, Authy, Aegis. See [docs/two-factor.md](docs/two-factor.md) for the operator + player handbook.
- 🔄 **Conflict Resolution** - Smart handling of premium/cracked nickname conflicts
- 📊 **Admin Tools** - Complete conflict management with `/vauth conflicts`
- 🗄️ **Multi-Database** - MySQL, PostgreSQL, H2, SQLite
- 🌍 **23 Languages** - EN, PL, DE, FR, RU, TR, SI, FI, NL, ES, IT, CS, RO, SK, ZH_CN, ZH_HK, JA, HI, VI, KO, TH, ID, PT_BR
- 🔄 **LimboAuth Schema Compatible** - existing accounts are upgraded in place with additive, automatic schema changes; no manual UUID rewrite
- 📢 **Discord Alerts** - Webhook notifications for security events; failed deliveries are retried instead of consuming the alert cooldown
- 🧵 **Virtual Threads** - Built on Java 25 for maximum performance
- 📈 **bStats Analytics** - Anonymous aggregate usage statistics, including privacy-safe client-version and feature-adoption charts; metrics can never block authentication startup

## Documentation

Detailed guides live in `docs/`. Start with the one that matches your task:

| Document | What it covers | Who it is for |
|---|---|---|
| [Setup](docs/setup.md) | Installing, updating and upgrading, external vs embedded auth server, `velocity.toml` and backend routing. | Server owners preparing or upgrading a proxy. |
| [Configuration](docs/configuration.md) | Recommended `premium` profiles and the full `config.yml` reference, including reloads, reports, bStats, languages, Floodgate, Discord and the database. | Operators tuning an existing installation. |
| [Architecture](docs/architecture.md) | Release model, embedded limbo runtime, authentication flow, premium resolution and nickname protection. | Readers who want to understand how VeloAuth works. |
| [FAQ / Troubleshooting](docs/faq.md) | Common symptoms and fixes, including nickname-protection kicks, reconnect messages and logging errors. | Anyone diagnosing a problem in production. |
| [LimboAuth migration](docs/migration-limboauth.md) | Moving a LimboAuth database to VeloAuth with UUID preservation and rollback guidance. | Admins migrating from LimboAuth. |
| [Verification](docs/verification.md) | Build, database, end-to-end, dependency, release and capacity checks, and what each proves. | Contributors and release verifiers. |
| [Two-factor authentication](docs/two-factor.md) | Player enrollment and login, plus the operator handbook for TOTP. | Players enabling 2FA and admins supporting them. |

## Requirements

- **Java 25 or newer**
- **Velocity proxy** (4.3.1 or newer recommended; VeloAuth builds against the 4.3.1 API).
  Upgrade the proxy itself to pick up its patched Guava; updating the plugin does not replace
  host-provided libraries.
- **Database**: MySQL, PostgreSQL, H2, or SQLite
- **Default external mode:** NanoLimbo, LOOHP/Limbo, LimboService, PicoLimbo, hpfxd/Limbo, or
  another Velocity-compatible auth server registered in `velocity.toml`
- **Optional embedded mode:** outbound HTTPS access to `repo.viaversion.com` for the first verified,
  release-pinned runtime. Cached startup remains independent of repository availability. Reviewed
  runtime staging is a separate restart-only opt-in and never follows mutable `latest` metadata.

## Quick start

1. Prepare a Velocity-compatible external limbo and register it as `limbo` in `velocity.toml`.
2. Download VeloAuth from Modrinth and place the JAR in your Velocity `plugins/` folder.
3. Start Velocity once, stop it, and configure the database in `plugins/veloauth/config.yml`.
4. Restart Velocity. Plugin upgrades and auth-topology changes always require a full proxy restart.

The [Setup](docs/setup.md) guide covers the complete installation, updates, upgrades and `velocity.toml` routing. [Configuration](docs/configuration.md) covers the recommended operating profiles and every `config.yml` key.

## Player Commands

| Command | Description | Restrictions |
|---------|-------------|--------------|
| `/register <password> <confirm>` | Create new account | Hidden only while authorization + the matching session are active. Premium nicknames are blocked in strict mode; permissive mixed mode explicitly allows first registration |
| `/login <password>` | Login to your account | Available to registered password accounts while they are on the auth server |
| `/logout` | End the current proxy connection and invalidate its authentication state | Self-service; no permission required. Reconnect is a new authentication attempt |
| `/changepassword <old> <new>` | Change your password | Must be logged in |
| `/2fa setup` | Enroll a TOTP authenticator (see [docs/two-factor.md](docs/two-factor.md)) | Must be logged in. Disabled when `two-factor.enabled: false` |
| `/2fa verify <code>` | Confirm enrollment OR pass 2FA at login | — |
| `/2fa disable <code>` | Disable 2FA on your account | Requires a valid code |
| `/2fa qr` / `/2fa status` | Explain secure re-enrollment / show 2FA status | Must be logged in. Existing secrets are never re-displayed |

## Admin Commands

| Command | Permission | Description |
|---------|------------|-------------|
| `/unregister <nickname>` | `veloauth.admin` | Remove player account (resolves conflicts) |
| `/vauth reload` | `veloauth.admin` | Reload configuration |
| `/vauth cache-reset [player]` | `veloauth.admin` | Clear cached data without logging out connected players; with a player name, log that player out (they must log in again) |
| `/vauth stats` | `veloauth.admin` | Show plugin statistics |
| `/vauth conflicts` | `veloauth.admin` | List nickname conflicts |
| `/vauth 2fa-remove <nickname>` | `veloauth.admin` | Recovery: wipe a player's 2FA token (see [docs/two-factor.md](docs/two-factor.md)) |
| `/vauth report` | `veloauth.admin` | Generate a diagnostic report and upload to [mclo.gs](https://mclo.gs) |

If `/register` times out before its database commit permit is claimed, VeloAuth rolls the insert
back and the localized response explicitly allows a retry. If the commit has already started, the
response instead says **not to retry**: reconnect and use `/login` to check the account. A JDBC
commit error is reported as an unknown outcome rather than a false success or a retry-safe failure.

## Contributing

**Issues are the best way to contribute.** A bug report with reproduction steps (configuration,
proxy and plugin logs) or a feature proposal with the problem, the expected behaviour and the
trade-offs is enough; the maintainer designs and lands the change.

**Pull requests are proposals.** You may open one, but it will not be merged: the maintainer
reviews it, verifies it on a real proxy and lands accepted changes as maintainer-authored commits,
reworked where needed. Open an issue first for changes to routing, authentication or the database.

**Credit.** Accepted proposals are credited in [CHANGELOG.md](CHANGELOG.md) and in the commit
message that lands the change. By opening a pull request you agree that your submission may be
used and modified under the project's [MIT License](LICENSE).

The coding rules are in `.github/skills/java-coding-standards/SKILL.md`, and the verification
commands are listed under [Verification](docs/verification.md). Workflow runs for pull requests from new
contributors start only after a maintainer approves them.

Release impact and upgrade notes are maintained in [CHANGELOG.md](CHANGELOG.md).

## Support

Need help? Found a bug? Open an issue on GitHub or join our Discord server. Never attach database
passwords, forwarding secrets, webhook URLs, TOTP secrets, current TOTP codes or complete
`otpauth://` URIs. Use `/vauth report` with logs disabled unless trusted support explicitly needs
sanitized logs.

For questions about how VeloAuth works internally, DeepWiki answers against this repository:

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/rafalohaki/VeloAuth)

## License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.
