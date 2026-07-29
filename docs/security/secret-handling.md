# Secret-handling guide

Secrets in `smtplib` are SMTP passwords, OAuth bearer tokens, and proxy
credentials. They are handled by construction so that they cannot be copied,
imaged, logged, or retained.

## The `Secret` type

Passwords and tokens live inside a limited, noncopyable
`Smtplib.Internal.Secrets.Secret`:

- **no `To_String`**, no imaging, no concatenation, no equality operator;
- **no accessor** that yields the raw bytes as a public `String`;
- **limited** — it is never copied by value;
- owned storage is wiped through the non-elidable `CryptoLib.Secure_Wipe` on
  reassignment, on `Clear`, and on finalization;
- every mechanism working buffer is scrubbed after use.

`Authentication.Credentials` and proxy `Proxy_Settings` hold their secret
privately behind this type. Credentials are limited and are discarded when an
exchange ends — the engine never retains them (invariant AUTH-002).

## Secrets never enter diagnostics (invariant DIAG-002, AUTH-002, PROXY-001)

- No error, warning, context, argument, pool key, or fingerprint carries a secret
  octet. A rejected AUTH surfaces a structured authentication-domain error free
  of credential bytes.
- Proxy credentials have **no** text accessor — only `Has_Credentials`; every
  proxy error is credential-free.
- Diagnostic redaction scrubs `Secret_Field` values **before** any sink is
  called, and secrets are emitted under **no** privacy mode.

## Acquisition ordering

A password mechanism is refused unless TLS is active, and credentials are
acquired only after the final post-TLS EHLO (invariants AUTH-001, SMTP-OPEN-001).
The `Credential_Provider.Provide` seam is called on demand with a
`Credential_Request` (server host, requested mechanism, TLS active, verified
identity, channel-binding availability, attempt number) — so the provider can
mint or refresh a token per attempt without the library ever storing it.

## What the library cannot promise

`smtplib` wipes the storage **it owns**. It **cannot** guarantee erasure of
copies made outside its control — by the Ada runtime, the OS (swap, core dumps),
or an injected TLS/crypto backend or network stack. Treat a process that has held
a secret as potentially retaining it in memory until exit. This residual risk is
restated in the [threat model](threat-model.md).
