# Package map

Every public package, grouped by layer. Internal packages (`Smtplib.Internal.*`)
are implementation detail and not part of the public API.

## Foundation (Pure / Preelaborate, no I/O)

| Package | Role |
|---------|------|
| `Smtplib` | Root: version, octet types, scalar domains (`Octet_Count`, `Message_Size`, `Port_Number`, `Delivery_Confidence`, `Session_Reusability`, `Size_Estimate`, …). |
| `Smtplib.Errors` | Structured `Error` values: kind, domain, phase, message key, bounded causal chain. |
| `Smtplib.Results` | `Result`, `Warning`, `Warning_List` — bounded warning accumulation. |
| `Smtplib.Limits` | `Resource_Limits`: every externally driven quantity has a compile-time bound. |
| `Smtplib.Text` | Bounded UTF-8/ASCII string helpers. |
| `Smtplib.Diagnostics` | Diagnostic `Event` value type, `Privacy_Mode`, and the pure `Redact` filter. |
| `Smtplib.Extensions` | The statically-linked extension interfaces: `Random_Source`, `Octet_Sink`, `Diagnostic_Sink`, `Progress_Sink` / `Progress_Update`. |
| `Smtplib.Unsafe` | The named, opt-in unsafe-choice tokens and `Unsafe_Choice_Set`. |
| `Smtplib.Reporting` | **(Phase 19)** The `Reporter` emission channel: redaction-before-sink and exception containment. |

## Addressing and messages

| Package | Role |
|---------|------|
| `Smtplib.Addresses` | Mailboxes, local parts, domains, forward/reverse paths, the null reverse path. |
| `Smtplib.Envelopes` | The SMTP envelope: reverse path + ordered forward paths with stable ids, DSN options. |
| `Smtplib.Headers` (`.Unsafe`) | Typed RFC 5322 header set; values can never contain CR/LF. |
| `Smtplib.Mime` | Immutable, bounded, acyclic MIME trees; media types, dispositions, encodings. |
| `Smtplib.Messages` | The `Message_Builder` and the immutable `Finalized_Message`; envelope derivation. |
| `Smtplib.Message_Sources` (`.Memory`, `.Files`, `.Callbacks`, `.Streams`, `.Serialized`, `.Spooling`) | The content-source seam and its built-in implementations. |
| `Smtplib.Serialization` (`.Sinks`, `.Sinks.Files`) | Deterministic planning + streaming to bare RFC 5322 octets; DATA/BDAT adapter sinks. |
| `Smtplib.Spooling` | Bounded spooling and message sealing (`Sealed_Message`). The **only** unit that performs message-content host file I/O. |

## SMTP transport

| Package | Role |
|---------|------|
| `Smtplib.Network` (`.Clocks`, `.Connections`, `.Connectors`, `.Resolution`) | Endpoints, monotonic time/deadlines, the connection/connector/resolver seams. |
| `Smtplib.Protocol_Replies` | The streaming reply parser and reply classification. |
| `Smtplib.Capabilities` | The EHLO capability snapshot and AUTH-mechanism set. |
| `Smtplib.Protocol` (`.Commands`, `.Data`, `.Bdat`, `.State_Machine`) | Typed command framing, DATA dot-stuffing, BDAT chunking, the pure protocol validator. |
| `Smtplib.Tls` (`.Starttls`, `.Unsafe`) | Backend-neutral TLS settings/metadata, the `Tls_Backend` seam, STARTTLS orchestration. |
| `Smtplib.Proxies` | HTTP CONNECT and SOCKS5 tunnel negotiators. |
| `Smtplib.Authentication` (`.Mechanisms`) | SASL: PLAIN, LOGIN, SCRAM-SHA-256(-PLUS), XOAUTH2, OAUTHBEARER, CRAM-MD5; selection policy; the credential-provider seam. |
| `Smtplib.Sessions` | The session-open state machine and per-session operations. |
| `Smtplib.Transactions` | One MAIL/RCPT/DATA-or-BDAT transaction; per-recipient results and delivery confidence. |
| `Smtplib.Pools` | The concurrent connection pool (`Session_Pool`, `Session_Lease`). |
| `Smtplib.Async` | The asynchronous executor wrapping the synchronous engine. |

## Top level

| Package | Role |
|---------|------|
| `Smtplib.Configuration` | The one immutable `Client_Configuration`, its validated builder, secure convenience constructors, retry policy, and runtime bundle. |
| `Smtplib.Submission` | The top-level send API, the `Submission_Result`, and the safety-critical retry driver. |
