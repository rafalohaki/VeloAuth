# Verification

This document lists the build, database, end-to-end, dependency, release-identity, reproducibility and capacity checks used to verify VeloAuth, and explains what each gate does and does not prove.

Part of the [VeloAuth documentation](../README.md#documentation).

## Build and database gates

Run the normal Java/H2/SQLite gates and the explicit duplication gate together with
`mvnd clean verify pmd:cpd-check`. With Docker available, run both real-driver harnesses:

```bash
./scripts/test-postgresql.sh
./scripts/test-mysql.sh
```

## End-to-end auth-flow tests

End-to-end auth-flow verification drives real Mineflayer bots through a real Velocity proxy with
the plugin installed, against both auth-server topologies (`embedded` limbo and external
PicoLimbo). The first bot connects while VeloAuth is still initializing, exercising the startup
queue and asserting that the register/login instructions, the repeating reminder, `/register`
and a reconnect `/login` all work end to end. Offline mode only — premium Mojang session auth
cannot be simulated by a bot. Requires Node.js 22+, Java 25+ and network access on first run
(downloads Velocity, PicoLimbo and the embedded ViaVersion runtime, all checksum-pinned):

```bash
./scripts/test-e2e-mineflayer.sh            # both topologies
./scripts/test-e2e-mineflayer.sh embedded   # embedded limbo only
./scripts/test-e2e-mineflayer.sh picolimbo  # external PicoLimbo only
```

`VELOAUTH_E2E_JAR=/path/to/veloauth.jar` overrides the plugin jar under test (useful for
verifying a released artifact).

Routing-specific coverage lives in `./scripts/test-routing-lab.sh`: six checksum-pinned Velocity 4.3.1 / NanoLimbo 1.13.0 groups assert forced-host order, `try` and global fallback, strict forced-host waiting and recovery (single- and multi-server lists), omitted 1.6.3-shaped routing keys, embedded-limbo recovery and the 30 s warning limiter. Bots use Minecraft 1.20.2 — the closest NanoLimbo-supported protocol with stable Velocity server switches (1.20.4 maps to NanoLimbo's `V1_20_3` and intermittently fails configuration-state decoding). Logs stay under `${TMPDIR:-/tmp}/veloauth-routing-lab.*`; `VELOAUTH_PLUGIN_JAR` skips the build.

## Dependency policy

Dependency declarations are a release gate, not documentation-only metadata. The build pins
[Maven Dependency Plugin 3.11.0](https://maven.apache.org/plugins/maven-dependency-plugin/analyze-only-mojo.html)
and runs `analyze-only` during `verify` with warnings fatal and non-compile scopes included. The
same check can be reproduced directly:

```bash
./mvnw -B test-compile dependency:analyze-only \
  -DfailOnWarning=true -DignoreNonCompile=false
```

The only unused-declaration exceptions are runtime-discovered dependencies: the four JDBC drivers
(`java.sql.Driver` SPI and trusted driver class names), the Velocity-provided Netty handler module
used through embedded-runtime descriptors, and the JUnit Jupiter `TestEngine` SPI. Configurate 4.2
and Gson are direct `provided` APIs because configuration and JSON data share Velocity's type
universe; neither is bundled in the plugin. The dependency tree proves `netty-resolver` is already
supplied by `netty-transport`; the broad `netty-codec` aggregator is replaced by the directly used
`netty-codec-base` module.

[CycloneDX Maven Plugin 2.9.3](https://github.com/CycloneDX/cyclonedx-maven-plugin/releases/tag/cyclonedx-maven-plugin-2.9.3)
generates `target/veloauth-<version>.cdx.json` as a CycloneDX 1.6 production SBOM during `package`.
Compile, runtime and provided dependencies are included; test-only dependencies are excluded.
After packaging, this fixture verifies the SBOM, the shaded inventory, all four original JDBC
drivers and their merged SPI descriptor, relocated private libraries, and absence of proxy-owned
SLF4J, Jakarta Inject, Adventure, Gson, Configurate, SnakeYAML and Netty classes:

```bash
./scripts/test-dependency-hygiene.sh
```

CI pins [Dependency Review v5.0.1](https://github.com/actions/dependency-review-action/releases/tag/v5.0.1)
to `bbc44d14a204704ccc493733616cd1e93a0321ec` for pull requests and pins
[OSV-Scanner v2.7.1](https://github.com/google/osv-scanner-action/releases/tag/v2.7.1) to
`32d3cd482bdadfb38b186c0ad1b031902d55d932` for full `pom.xml` scans on pushes and the weekly
schedule. The workflow resolves Maven's complete production graph into the tested CycloneDX SBOM.
OSV scans both the direct POM inventory and that same-run transitive inventory with external
re-resolution disabled; this avoids silently dropping custom-repository dependencies.
There are no vulnerability allowlists. Any future vulnerability exception must include an
advisory ID, reason, owner and expiry date; an expired or incomplete exception is invalid.

## Release identity and reproducibility

To check that a built JAR's internal identity matches the Maven version before any smoke or
publication step:

```bash
./scripts/verify-release-identity.sh v1.5.0
```

A downloaded versioned-candidate directory (for example the published `v1.6.0` artifacts) can be
checked without rebuilding or running either smoke test:

```bash
./scripts/verify-release-candidate.sh --existing /absolute/candidate-directory v1.5.0
gh attestation verify /absolute/candidate-directory/veloauth-1.5.0.jar \
  --repo rafalohaki/VeloAuth \
  --signer-workflow rafalohaki/VeloAuth/.github/workflows/build-and-release.yml \
  --source-ref refs/tags/v1.5.0 \
  --source-digest <40-character-source-commit>
```

The verifier requires exactly three flat files, canonical JSON, a decimal workflow run ID, the POM
version/output timestamp, current source commit, fixed signer workflow and an exact checksum. In
GitHub Actions it additionally matches every available `GITHUB_*` identity field. It also runs the
read-only Task5 internal identity check for `velocity-plugin.json`, packaged `pom.properties` and
`BuildConstants.VERSION` using exact Temurin 25. The root POM version is parsed directly as XML;
the identity verifier neither invokes Maven nor reads Maven settings or repositories. `--existing`
performs zero builds and zero smoke tests; it is the offline candidate handoff contract and
requires exact Temurin 25.0.4+7 to be discoverable or supplied through `VELOAUTH_JAVA25_HOME`.

Prove byte-for-byte reproducibility from a clean committed HEAD with the exact Temurin 25.0.4+7
toolchain. The verifier creates two local, no-hardlink clones, gives each build an isolated Maven
repository, builds both through the checked-in wrapper and compares their JAR bytes:

```bash
VELOAUTH_JAVA25_HOME=/path/to/temurin-25.0.4+7/Contents/Home \
  ./scripts/verify-reproducible-jar.sh
```

For a locally produced candidate, `verify-release-candidate.sh --build` first performs the one
canonical full build, copies that exact JAR into the candidate directory, then invokes the
verifier with `--compare-existing /absolute/candidate.jar`. Both fresh clone builds must match
the canonical JAR directly before either real-proxy smoke or manifest creation; the verifier
never replaces the candidate.

On macOS the verifier also checks `java_home`, then `JAVA_HOME` and `PATH`, but accepts only that
exact Temurin build. It never installs a JDK silently. Maven and Java option environment variables
must be empty or unset, and Maven user/system RC files are disabled for the controlled builds; the
verifier fails instead of silently producing a different but internally repeatable artifact. This
identity and reproducibility evidence is necessary but not sufficient for production: provenance
and explicit operator approval remain separate gates.

## Database harnesses

The PostgreSQL harness verifies case-insensitive premium nickname reconciliation, batched conflict
deletion, idempotent LimboAuth migration, insert-only registration ownership, explicit transaction
commit/cancellation semantics and concurrent AUTH UPSERT. The MySQL harness verifies the same
registration/UPSERT invariants on Connector/J. Both use ephemeral containers and remove them
afterwards. GitHub Actions runs the normal build and both database gates before uploading a release
artifact.

## External-mode canary

`./scripts/test-velocity-external.sh` is the external-mode release canary. It downloads only the
hard-pinned, SHA-256-verified Velocity 4.3.1 build 45 and NanoLimbo 1.13.0, starts distinct auth and
backend servers, then drives a real Minecraft 26.2 cracked connection through register, logout,
login, disconnect, reconnect, reauthentication and backend transfer. It scans generated files for
the disposable password and retains the process logs plus hashes in `target/external-smoke-evidence.*`.
This does not impersonate a paid Mojang session or Floodgate identity; those two journeys still
require real staging credentials/infrastructure.

## Protocol regression coverage

The normal suite also performs a native 1.8 login, bidirectional protocol-47 keepalive checks,
translated status handshakes for representative 1.12.2, 1.16.5, 1.20.1 and 1.21.4 clients, and a
complete MCProtocolLib 26.3 login held through the first keepalive. That latest-client path also
requires the translated End registry/type/world identifiers, ViaVersion's level-loading event and a
spectator spawn above the unloaded void, preventing gravity-driven idle movement and the client from
remaining on "Loading terrain". Regression tests also cover the GAME read-timeout handoff, ordered
early backend selection, per-player task ownership and shutdown-safe task publication. The real
Velocity smoke proves pinned startup with updates disabled and a second restart that rejects a
legacy origin-trusted pending manifest while retaining client availability through the same
keepalive boundary. It also checks that a Polish client gets Polish `/login` usage on an
English-configured proxy, without VeloAuth populating an existing empty `lang/` directory.

A disposable Mineflayer 4.37.1 release audit additionally completed two full connections each for
1.8.9, 1.12.2, 1.16.5, 1.20.1 and 1.21.4 through the real pinned Velocity proxy. Every probe reached
the End spectator holding state, received the VeloAuth brand, kept a stable position through the
first keepalive and received the expected authentication-command response; the second pass covered
reconnect. This temporary Node harness is not shipped or declared as a VeloAuth dependency.

## Staging validation

Automated tests do not prove the real Velocity protocol flow. Before production, test premium,
cracked and Floodgate clients on a staging proxy with forced hosts, `try` fallback, reconnects,
backend outages and both values of `premium.bypass-auth-server`.

## Capacity and runtime labs

### Embedded runtime preflight

Maintainers can preflight a current snapshot only after obtaining and reviewing its SHA-256 through
an independent channel:

```bash
./scripts/build-latest-protocol.sh --reviewed-sha256 <64-hex-digest>
```

The manual-only script refuses network access without that digest, pins the resolved timestamp, URL
and hash into
`META-INF/veloauth/embedded-runtime.properties`, runs Maven/JaCoCo/PMD/CPD and uses the resulting JAR
in a real Velocity smoke test. CI instead runs `test-protocol-build-resolver.sh`, a local XML fixture
that downloads and executes no JAR. `--skip-smoke` is intended only for local diagnostics. An
ordinary `./mvnw clean verify` proves the test, coverage
and static-analysis gates; it does not by itself prove byte-for-byte reproducibility or publication
provenance. Those are separate release-candidate gates. The checked-in Maven Wrapper pins Maven
3.10.0 and verifies the official distribution checksum before use.

### Embedded limbo benchmark

For a repeatable local direct-listener baseline, run:

```bash
./scripts/benchmark-embedded-limbo.sh
```

`VELOAUTH_BENCHMARK_CONNECTIONS` controls held connections and
`VELOAUTH_BENCHMARK_CONCURRENCY` controls the login burst. Framing uses
`VELOAUTH_BENCHMARK_FRAMES` measured operations after `VELOAUTH_BENCHMARK_WARMUP` warm-up
operations. The benchmark intentionally isolates native protocol 47 and includes test-client
overhead, so it is useful for before/after regression checks but does not certify the full Velocity
+ ViaVersion topology. Production capacity still requires a real-proxy load test with
representative protocol versions, file-descriptor monitoring, JFR, heap/RSS, GC and event-loop lag.

### Full-proxy capacity profile

The opt-in full-proxy profile supplies that repeatable release baseline for held authentication
clients:

```bash
JAVA_HOME=/absolute/path/to/temurin-25 \
VELOAUTH_CAPACITY_JAVA=/absolute/path/to/temurin-25/bin/java \
VELOAUTH_PLUGIN_JAR=/absolute/path/to/veloauth.jar \
./scripts/profile-velocity-embedded.sh
```

It starts checksum-pinned Velocity 4.3.1 build 45, drives real Minecraft 26.3 logins through
Velocity and the translated embedded endpoint, and holds plateaus of 1,000, 5,000 and 10,000
clients. Every client must join, receive a keepalive and remain connected; each plateau also proves
the Velocity-owned command path. The gate validates socket ratios, status latency, heap headroom,
candidate immutability and clean shutdown, and retains JFR, NMT, GC, heap, class-histogram, RSS and
socket evidence below `target/velocity-capacity-evidence.*`.

The 2026-08-12 macOS reference run used exact Temurin 21.0.12+8, a 10 GiB proxy heap and candidate
SHA-256 `81b2670c017f4f92d7226b0ad3713ee1597364c724d6186ffc12db1a7f3b1d64`:

| Held clients | Joined / keepalive | Unexpected disconnects / failures | Proxy TCP delta | Heap used | Status p95 / max |
|---:|---:|---:|---:|---:|---:|
| 1,000 | 1,000 / 1,000 | 0 / 0 | 3,000 | 36.85% | 0.644 / 7.098 ms |
| 5,000 | 5,000 / 5,000 | 0 / 0 | 14,999 | 72.92% | 0.432 / 2.760 ms |
| 10,000 | 10,000 / 10,000 | 0 / 0 | 29,999 | 85.29% | 0.357 / 4.036 ms |

This is a capacity regression baseline, not a universal hosting promise. The 10k run requires a
high file-descriptor limit and enough separate loopback ephemeral-port capacity; the harness uses
IPv6 for the client-to-proxy leg on macOS so it does not consume the same IPv4 port pool as the
proxy-to-limbo leg. One recoverable macOS kqueue `EINVAL` warning occurred during the 10k ramp with
zero lost clients. Before selecting a production cap, repeat the profile and a longer soak on the
actual Linux kernel, JVM flags, forwarding mode and plugin set. Keep at least 20% measured heap
headroom; 12 GiB is the conservative starting heap for a 10k canary even though the reference gate
passed with 10 GiB.
