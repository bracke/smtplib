# Release

The release process, the release gates, and reproducibility.

## Release status

`smtplib` is **feature-complete for its V1 scope, except the concrete TLS
backend, which is a documented deferred seam** (registry entry
[`TLS-BACKEND-001`](../architecture/invariants.smtplib), status `deferred`). The
stack has no TLS library yet, so **V1 ships without a live TLS backend**: the
bundled default (`Smtplib.Backends.Default_Tls`) does not perform TLS — it fails
closed, and `Configuration.Finalize` rejects any TLS-required setup that relies
on it. Real encrypted submission requires supplying a concrete `Tls_Backend`, a
future adapter. Everything else — the full protocol, message, auth,
configuration, pooling, and diagnostics stack — is complete and tested. Its
public release is otherwise **deferred**: it is one library in a larger Ada stack
and ships when that stack does. `Library_Version` is `0.1.0-dev`. This section
describes the discipline the release will follow, not a shipped tag.

## Release process

1. Land the change with its tests and, where it introduces a release-critical
   property, its invariant-registry entry (both the machine-readable
   [`invariants.smtplib`](../architecture/invariants.smtplib) and the human
   [`mapping.md`](../../invariant-registry/mapping.md)).
2. Update [`CHANGELOG.md`](../../CHANGELOG.md) — current state only, no historical
   "formerly/removed" narrative.
3. Keep the version consistent across `alire.toml`, `Smtplib.Library_Version`,
   and the changelog.
4. Run the release gate green on a clean working tree.

## Release gates

The release gate is `tools/check_smtplib`, written entirely in Ada (it invokes no
shell utilities such as `openssl`, `sendmail`, `curl`, `nc`, or `base64`).

**Default run** — `./bin/check_smtplib`:

- **required-surface check** — the required files and directories are present;
- **dependency-boundary audit** — the core (`src/`) never reaches up into the
  application stack, and general core sources never leak a host/backend transport
  concern (sockets / a concrete TLS library / the filesystem) outside the
  exempted spool, file-source, and file-sink units;
- **invariant-registry check** — every entry in `invariants.smtplib` is
  well-formed and carries all required fields.

**Release run** — `./bin/check_smtplib --release` additionally:

- builds the core library in the release configuration;
- builds and runs the test suite (`smtplib_tests`);
- builds and runs the examples (`smtplib_examples`).

```sh
cd tools/check_smtplib && alr build && ./bin/check_smtplib --release
```

A non-zero exit means at least one gate failed; the tool prints each failure.

### The full mandatory gate set (target)

The project's specification defines a broader mandatory gate set for a tagged
release — clean working tree, version consistency, full release-profile build,
the unit/component/state-machine/serialization/security/fault-injection/
concurrency suites, the deterministic fuzz corpus, GNATprove, style and public-API
documentation checks, dependency and license audits, fixture-provenance
verification, a documentation build, package-content verification, invariant- and
acceptance-matrix verification, reproducibility verification, archive verification,
checksums, and changelog verification. Live provider tests remain opt-in. These
are the target for the deferred public release; `check_smtplib` is the current,
runnable subset that guards day-to-day work.

## Reproducibility guide

Determinism is designed in, which makes reproducible releases achievable:

- **Deterministic serialization** — the same finalized message and profile
  always yield byte-identical output; the plan carries a stable fingerprint
  (invariant SER-001). Date, Message-ID, and MIME boundaries are frozen at
  finalization from injected providers, never from an ambient clock or random
  source (MIME-003).
- **No ambient state** — the foundation is Pure/Preelaborate with no library-level
  mutable state (CORE-002); every external input is injected.
- **Offline, deterministic tests** — every suite runs against scripted doubles
  with a fixed clock and a deterministic random source, so a green run is
  reproducible.
- **Ada-only tooling** — the gate depends on no shell utility, so it behaves the
  same across environments given the same Alire-managed toolchain.

For a release archive, normalize timestamps and file ordering and record
checksums so the archive is bit-reproducible where the platform permits.

## Contribution and security policy

- Contributions: [`CONTRIBUTING.md`](../../CONTRIBUTING.md).
- Reporting a vulnerability: [`SECURITY.md`](../../SECURITY.md).
