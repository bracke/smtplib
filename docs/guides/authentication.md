# Authentication guide

SASL authentication lives in `Smtplib.Authentication` (and its mechanisms in
`Smtplib.Authentication.Mechanisms`). Credentials are supplied on demand through
an injected `Credential_Provider`, and are acquired only after the final
security negotiation.

## Mechanisms

`Mechanism_Name`: `Mech_Plain`, `Mech_Login`, `Mech_Scram_Sha_256`,
`Mech_Scram_Sha_256_Plus`, `Mech_Xoauth2`, `Mech_Oauthbearer`, `Mech_Cram_Md5`.

| Class | Mechanisms | Notes |
|-------|-----------|-------|
| Password | PLAIN, LOGIN, SCRAM-SHA-256(-PLUS), CRAM-MD5 | Refused without active TLS (invariant AUTH-001). |
| Bearer token (OAuth) | XOAUTH2, OAUTHBEARER | See below. |
| Channel-binding | SCRAM-SHA-256-PLUS | Additionally requires channel binding to be available. |

`Default_Mechanisms` enables everything **except** the legacy, weak CRAM-MD5,
which is opt-in only (`Allow_Insecure_Legacy`).

## Security rules

- **No plaintext credentials.** A password mechanism is refused unless TLS is
  active; the engine gates the transport **before writing any byte** and returns
  a `Tls_Required` outcome (invariant AUTH-001).
- **Only after final security negotiation.** Automatic authentication runs only
  after the final post-TLS EHLO settles the session in `Ready`; the state
  machine also rejects an AUTH command from any other state (invariant
  SMTP-OPEN-001).
- **Mechanisms cannot touch the network.** A `Sasl_Mechanism` is a pure state
  machine turning a decoded challenge into the next response; the engine alone
  owns AUTH framing, base64 wrapping, and reply handling (invariant AUTH-003).
  All cryptography is delegated to `cryptolib`; nothing is hand-rolled. SCRAM
  verifies the server signature with a constant-time comparison.
- **Secrets never leak.** Credentials live in a limited, noncopyable secret that
  is wiped after use and never imaged; no error, warning, pool key, or diagnostic
  carries a secret octet (invariant AUTH-002). See
  [secret handling](../security/secret-handling.md).

## Selection policy

`Selection_Policy` chooses a mechanism from the server's advertised set:

| `Selection_Strategy` | Behaviour |
|----------------------|-----------|
| `Strongest_Available` | **Default** — the strongest mutually supported mechanism. |
| `First_Preferred` | The first mutually supported entry of your `Preferences`. |
| `Require_Specific` | Exactly one named mechanism, or fail. |
| `Oauth_Only` | Only bearer-token mechanisms. |
| `Password_Only` | Only password mechanisms. |
| `No_Authentication` | Do not authenticate. |

By default there is no downgrade after a rejection
(`Allow_Downgrade_After_Reject => False`) and legacy CRAM-MD5 is disabled.

## Supplying credentials

Attach a `Credential_Provider` to the runtime and set `Auto => True`:

```ada
Cfg.Set_Authentication (Bld, Auto => True, Policy => Auth.Default_Policy);
```

The engine calls `Provide` with a `Credential_Request` describing the server
host, the requested mechanism, whether TLS is active, whether the identity was
verified, whether channel binding is available, and the attempt number — so the
provider can decide what to hand back (a password, or a token). The provider
sets a `Credentials` value (username/authzid/password *or* token); it is limited
and discarded when the exchange ends.

Authenticating over a **plaintext** transport is possible only with an explicit
`Plaintext_Auth_Permission` (`Set_Authentication`'s `Permission` parameter),
which records the `Plaintext_Authentication_Permitted` unsafe choice and warns
`Insecure_Authentication_Enabled`. Without it, `Finalize` rejects the
combination.

## OAuth (XOAUTH2 / OAUTHBEARER)

Bearer-token authentication uses the same seam. Set the provider to return a
**token** (`Set_Token`) rather than a password, and select an OAuth mechanism
(`Oauth_Only`, or a preference/required mechanism of `Mech_Xoauth2` /
`Mech_Oauthbearer`).

- Tokens are secrets: they live in the same limited, wiped, never-imaged secret
  as passwords, and never enter a diagnostic (invariant AUTH-002).
- OAuth mechanisms still require an active TLS transport.
- `smtplib` does **not** fetch, refresh, or validate tokens — it transmits the
  token your provider supplies. Token acquisition and refresh are the
  application's responsibility; the `Credential_Request` gives your provider the
  attempt number and server host so it can refresh on a retried attempt.
