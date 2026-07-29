# TLS / STARTTLS fixtures

Reference vectors for the STARTTLS orchestration (`Smtplib.Tls.Starttls`) and the
scripted TLS backend double. The AUnit suites drive these flows inline through the
scripted server and the scripted backend (no real cryptography); the notes here
document the exchanges and the metadata vectors a real backend must reproduce.

## STARTTLS success (invariant TLS-003)

```
C: STARTTLS
S: 220 Go ahead
   <backend handshake succeeds; connection is now encrypted>
C: EHLO client.example
S: 250-mail.example.com Hello
   250-AUTH PLAIN LOGIN        <- appears only post-TLS
   250 8BITMIME
```

The pre-TLS EHLO advertised `STARTTLS` and `SIZE` but not `AUTH`. After the
upgrade the pre-TLS capabilities are discarded, the generation is bumped, the
post-TLS snapshot is flagged post-TLS, `AUTH` is present, and `STARTTLS` is gone.

## STARTTLS failure (invariant TLS-002)

- `220`-refused (e.g. `454 TLS unavailable`): the connection is closed, the
  session is marked not reusable, and no plaintext command follows.
- Handshake failure / verification failure from the backend: the connection is
  closed and never used again; a verification failure surfaces as a
  `Verification_Failed` error in the `Tls` domain.

## Handshake metadata vector

```
version      : TLS 1.3
cipher       : TLS_AES_128_GCM_SHA256
verification : succeeded
channel bind : tls-exporter, 8 octets (01 02 03 04 05 06 07 08)
```
