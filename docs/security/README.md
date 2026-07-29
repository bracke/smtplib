# Security

- [Threat model](threat-model.md) — protected assets, trust boundaries, the
  enumerated attacks, and honest residual risks.
- [Secret handling](secret-handling.md) — how credentials and tokens are held,
  wiped, and kept out of diagnostics.
- [Temporary files](temporary-files.md) — spool-file creation, cleanup, and the
  atomic owner-only (0600) permission enforcement on POSIX.

## Secure defaults (section 4)

The secure convenience constructors and `Configuration.Finalize` start from
these defaults and reject contradictions (invariant CFG-001):

- TLS peer **and** hostname verification on; minimum TLS 1.2; system trust.
- STARTTLS **required** for port-587 submission; **no plaintext fallback**.
- **No plaintext-password authentication** (needs an explicit permission).
- EHLO required; HELO fallback disabled.
- Metadata-minimal diagnostics; secrets never emitted.
- Bounded session reuse; **pooling and spooling disabled**.
- Partial-recipient submission on.

## No broad "unsafe mode"

There is no global switch that turns safety off. Each deliberately insecure step
is a **specific, named, opt-in choice** (`Smtplib.Unsafe.Unsafe_Choice`):

| Choice | Enables |
|--------|---------|
| `Tls_Without_Verification` | TLS without peer/hostname verification. |
| `Plaintext_Authentication_Permitted` | password AUTH over a non-TLS transport. |
| `Trusted_Raw_Message` | submitting an unvalidated serialized message. |
| `Duplicate_Risk_Retry_Acknowledged` | retry after an *unknown* acceptance. |
| `Opaque_Prevalidated_Header_Field` | a caller-asserted opaque header field. |
| `Proxy_Basic_Over_Cleartext` | HTTP Basic to a cleartext proxy. |

Every choice in effect is harvested into the immutable configuration, surfaced
as a warning, and carried through to the `Submission_Result`, so a successful
operation **never erases** the evidence that unsafe policy was in effect
(invariant CFG-002).

## Reporting a vulnerability

See [`SECURITY.md`](../../SECURITY.md) at the repository root.
