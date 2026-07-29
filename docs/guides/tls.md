# TLS guide

Transport security lives in `Smtplib.Tls`. It carries the settings, the
handshake metadata, and the **backend seam** — and nothing of any concrete TLS
library.

## The concrete backend is deferred (you inject it)

`smtplib` bundles **no** TLS implementation. There is no OpenSSL, GnuTLS, or any
native handshake type in the core. `Smtplib.Tls.Tls_Backend` is a limited
interface; a concrete backend is a caller-injected dependency (attached via
`Configuration.Make_Runtime`). The library and its tests are written against a
scripted test double, so everything is exercisable with no real cryptography.
Until you inject a real backend, TLS cannot actually be established.

**V1 ships without a live TLS backend.** Real encrypted submission requires you
to supply a `Tls_Backend`. The only backend shipped in the box,
`Smtplib.Backends.Default_Tls.Unavailable_Tls_Backend`, is a deliberate,
honest placeholder: it performs no cryptography, writes no octet, and its
`Establish` always fails closed with `Handshake_No_Backend` (the structured
error `smtplib.tls.no-backend-available`) — it never pretends a handshake
succeeded. Its capability query reports every TLS property unsupported, so a
STARTTLS or implicit-TLS configuration wired to only this backend is **rejected
at `Configuration.Finalize`** with `Tls_Backend_Cannot_Verify`. You can never
accidentally send credentials or mail believing TLS is active when it is not. A
real TLS backend is a documented **future adapter**, isolated the same way the
host/network and crypto/random backends are; until it lands, implicit-TLS and
STARTTLS submission cannot complete, and SCRAM-SHA-256-PLUS's live channel
binding (built and vector-tested) awaits it.

## Two transport modes

| Mode | `Connection_Security` | Default port | Constructor |
|------|-----------------------|--------------|-------------|
| STARTTLS | `Starttls` | 587 | `Configuration.Starttls_Submission` |
| Implicit TLS (SMTPS) | `Implicit_Tls` | 465 | `Configuration.Implicit_Tls_Submission` |

Both convenience constructors apply the secure defaults below.

## Verification is on by default and cannot be silently disabled

`Tls.Make_Settings` **always** verifies the peer certificate and the hostname,
requires a minimum of TLS 1.2, and trusts the system store. There is no
parameter to turn verification off (invariant TLS-001). The secure posture is
fixed by construction.

```ada
S : constant Tls.Tls_Settings :=
  Tls.Make_Settings (Security    => Network.Starttls,
                     Min_Version => Tls.Tls_1_2,   -- or Tls_1_3
                     Trust       => Tls.System_Trust);
```

Trust anchors may come from `System_Trust` (default), a `Custom_File`,
`Custom_Dir`, or a backend-seeded `Memory_Store`. An SNI name and an opaque
client-certificate reference are optional.

## Backend honesty is mandatory

A `Tls_Backend` that cannot enforce a requested property — verification, the
minimum version, or channel binding — **must** report a non-`Handshake_Ok`
status (`Handshake_Verification_Failed`, `Handshake_Unsupported`,
`Handshake_No_Backend`, or `Handshake_Failed`) and leave the secured connection
null. The orchestration
treats every non-`Handshake_Ok` status as a **fail-closed** error and never
proceeds unverified. `Configuration.Finalize` additionally checks, up front,
that the declared backend capabilities actually satisfy the requested security
(`Tls_Backend_Cannot_Verify`).

## STARTTLS has no plaintext fallback

On a successful STARTTLS upgrade, all pre-TLS capabilities are discarded, a
fresh capability generation is issued, and EHLO is re-sent on the encrypted
connection *before* any authentication (invariants TLS-003, CAP-INV-002). On a
**failed** STARTTLS — the server refuses the 220, the handshake or verification
fails, or re-negotiation breaks — the connection is closed, the session is
marked not reusable, and **no plaintext command is ever issued afterward**
(invariant TLS-002). There is no downgrade-to-plaintext path.

Use `Starttls_Policy => Required` for authenticated submission; `Opportunistic`
upgrades when advertised but stays plaintext otherwise (not for credentials).

## Disabling verification (unsafe, traceable)

The **only** way to obtain settings without verification is
`Smtplib.Tls.Unsafe.Settings_Without_Verification`. It records the
`Tls_Without_Verification` unsafe choice in the settings, which propagates into
the configuration and every submission result as a `Tls_Verification_Disabled`
warning. There is no way to disable verification without leaving that trace. See
[secret handling](../security/secret-handling.md) and the
[threat model](../security/threat-model.md).

## Handshake metadata

After a successful handshake, `Tls.Tls_Metadata` exposes a locale-neutral
summary only — negotiated version, cipher, certificate subject/issuer/validity
text, fingerprint, verification outcome, resumption flag, and any channel-binding
octets. It never holds a backend-native certificate object.
