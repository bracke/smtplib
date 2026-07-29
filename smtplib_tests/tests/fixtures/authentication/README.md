# Authentication (SASL) fixtures

Reference vectors for the SASL layer (`Smtplib.Authentication`,
`Smtplib.Authentication.Mechanisms`).

**Provenance / license.** All authentication vectors are hand-authored for this
repository from the mechanism specifications: RFC 4616 (PLAIN), the LOGIN
mechanism, RFC 5802 / 7677 (SCRAM-SHA-256 and the `-PLUS` channel-binding
variant), RFC 7628 (OAUTHBEARER), the XOAUTH2 convention, and RFC 2195
(CRAM-MD5). The SCRAM test vectors use the worked example from RFC 7677 §3.
They contain no third-party or copyrighted content beyond those public
specification examples and are released under the repository's MIT license.

**Where the vectors live.** The SASL exchanges are held **inline** in the AUnit
suite `auth_tests.adb` (test IDs `AUTH-*`) — driven as pure mechanism state
machines and through the authentication engine against a scripted server. **No
fixture ever contains a real credential**: passwords and tokens are test
constants held only inside the non-copyable `Smtplib.Internal.Secrets.Secret`,
and the suites assert that no secret octet reaches any error, log, or diagnostic
(invariant `AUTH-002`). This directory holds no data files today; it is the
documented home for a future **imported** SASL corpus, which must arrive with its
own source + license note and carry no live secret.

| Field | Value |
|-------|-------|
| category | authentication |
| source | hand-authored from RFC 4616 / 5802 / 7677 / 7628 / 2195 |
| license | MIT (this repository) |
| input encoding | base64-wrapped SASL messages over ASCII |
| strictness profile | n/a |
| limits profile | default `Resource_Limits` (challenge count / size) |
| security classification | **secret-adjacent** — no live credential is stored |
