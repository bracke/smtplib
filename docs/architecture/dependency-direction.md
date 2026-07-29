# Dependency direction

The layering is a design rule, and it is enforced mechanically by
`tools/check_smtplib` (a source-boundary audit), not merely documented.

## The rules

1. **The SMTP engine and the message builder do not depend on each other.**
   The transport layer never `with`s `Smtplib.Messages` or `Smtplib.Mime`; the
   message layer never `with`s `Smtplib.Sessions`, `Smtplib.Transactions`, or
   any network unit. They meet only at the `Smtplib.Message_Sources.Content_Source`
   interface (transport reads octets) and at the `Smtplib.Serialization` plan
   (which reads a finalized message but performs no I/O).

2. **MIME/serialization does not depend on sessions.** Serialization produces
   the bare RFC 5322 message with canonical CRLF and applies **no** SMTP dot
   transparency and **no** `CRLF.CRLF` terminator. Those framing steps belong
   exclusively to the transport, applied only by the DATA and BDAT adapter sinks
   (`Serialization.Sinks`). A MIME entity is never aware of, and never performs,
   protocol framing (invariant SER-003).

3. **The core never reaches up into the application stack.** `src/` is a
   low-level library: it must never `with` anything from the surrounding stack
   (Web / Identity / Jobs / …). The boundary audit fails the build if it does.

4. **Host and backend transport concerns are isolated.** General core sources
   must not leak sockets, a concrete TLS library, or the filesystem. The only
   units permitted host file I/O for message content are `Smtplib.Spooling`,
   `Smtplib.Message_Sources.Files`, and `Smtplib.Serialization.Sinks.Files`; the
   boundary audit exempts exactly these. No concrete TLS or socket type appears
   anywhere in the core — those arrive only through injected backends.

5. **The foundation is Pure / Preelaborate** and holds no library-level mutable
   state (invariant CORE-002). Every value is constructed and then read.

## Direction (arrows point "depends on")

```
Submission ─► Configuration ─► {Sessions, Transactions, Serialization, Spooling,
                                Tls, Proxies, Authentication, Network, Pools*}
     │                                    │
     ▼                                    ▼
   Async* ───────────────────────► Message_Sources ◄── Messages ◄── Mime ◄── Headers
                                          │                │
                                          ▼                ▼
                                 Network.Clocks       Addresses / Envelopes
                                          │
                                          ▼
        Foundation: Smtplib · Errors · Results · Limits · Text · Diagnostics ·
                    Extensions · Unsafe · Reporting
```

`*` `Pools` and `Async` are the only units that use native Ada tasking.

## The Phase-19 edge: `Network.Clocks → Reporting`

Diagnostics/progress emission is threaded through the operation context. The
`Operation_Context` in `Smtplib.Network.Clocks` now carries an
`access Reporting.Reporter` (added by `Clocks.With_Reporter`), so
`Smtplib.Network.Clocks` `with`s `Smtplib.Reporting`. This is the single new
dependency edge introduced in Phase 19. `Reporting` itself sits in the
foundation and depends only on `Diagnostics`, `Extensions`, and `Results`, so
the edge does not create a cycle: the reporter rides along the context that
every blocking step already receives, letting the session engine, transaction
driver, and retry driver all emit into one contained channel without any layer
gaining a new upward dependency.
