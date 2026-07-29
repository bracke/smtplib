# Diagnostics guide

`smtplib` can emit two independent, privacy-safe, exception-contained streams to
caller-injected sinks: **diagnostics** (typed events describing what happened)
and **progress** (counts and phases). The wiring landed in Phase 19 and is
centred on `Smtplib.Reporting`.

## Two separate channels

| Channel | Interface | Carries | Authoritative? |
|---------|-----------|---------|----------------|
| Diagnostics | `Extensions.Diagnostic_Sink` | typed `Diagnostics.Event` (kind, phase, bounded fields) | No |
| Progress | `Extensions.Progress_Sink` | `Progress_Update` (phase + counts) | No |

Neither has any protocol effect. A `Progress_Update` carries **only** a phase and
counts — bytes serialized, bytes transmitted, known total, recipients processed,
attempt number — so it is privacy-safe under every mode by construction. Progress
is not diagnostics: it is a lightweight "how far along am I" feed, not a log.

## Attach sinks

Sinks are attached to the runtime bundle and carried by the configuration:

```ada
Rt := Cfg.Make_Runtime (..., Diagnostics => My_Diag'Access,
                             Progress    => My_Prog'Access);
Cfg.Set_Diagnostics (Bld, Cfg.Metadata_Minimal);   -- privacy mode
```

A submission builds one `Reporter` over those sinks and threads a reference to
it down the call chain through the operation context (`Clocks.With_Reporter`), so
the session engine, transaction driver, and retry driver all emit into the **one
contained channel**. Emission sites carry only non-sensitive metadata: phases,
reply codes, message keys, counts, and outcome names.

## Redaction runs before any sink (DIAG-002)

Every diagnostic event passes through `Diagnostics.Redact` for the configured
privacy mode **before** the sink is ever called. A sink therefore never sees an
un-redacted field and never performs redaction itself.

| `Privacy_Mode` | What reaches the sink |
|----------------|-----------------------|
| `Metadata_Minimal` | **Default** — only non-sensitive metadata (counts, phases, codes). No secret, body, full address, subject, filename, or path. |
| `Redacted_Addresses` | Metadata, but addresses, paths, and secrets redacted. |
| `Full_Except_Secrets` | Everything except secrets. |

**Secrets are never emitted under any mode.** Each diagnostic field declares a
sensitivity (`Public_Field`, `Address_Field`, `Subject_Field`, `Filename_Field`,
`Path_Field`, `Body_Field`, `Secret_Field`) and `Redact` scrubs by mode.

## A failing sink is contained (DIAG-001)

If a diagnostic or progress sink **raises**, the exception is caught inside the
`Reporting` firewall: the failing sink is **disabled for the rest of the
operation**, a `Diagnostic_Callback_Disabled` warning is recorded on the result,
and processing continues *identically to a run with no sink*. Emitting an event
or a progress update can never alter SMTP command sequencing or the submission
outcome. Your sink can be as fragile as you like — it can never break a send.

## Diagnostic events

`Event_Kind` covers the lifecycle: `Session_Opened`, `Connection_Attempted`,
`Greeting_Received`, `Capabilities_Negotiated`, `Tls_Established`,
`Authentication_Attempted`, `Sender_Announced`, `Recipient_Announced`,
`Content_Transferred`, `Reply_Received`, `Transaction_Completed`,
`Session_Closed`, `Failure_Observed`. Events are typed, locale-neutral, and
bounded (`Max_Fields` fields, each a bounded name/value with a sensitivity).

## Progress phases

`Progress_Phase`: `Progress_Resolving`, `Progress_Connecting`,
`Progress_Securing`, `Progress_Negotiating`, `Progress_Authenticating`,
`Progress_Sending_Envelope`, `Progress_Serializing`, `Progress_Transmitting`,
`Progress_Finalizing`, `Progress_Completed`. Use it to drive a UI progress bar
(`Bytes_Transmitted` / `Known_Total`) without ever seeing message content.
