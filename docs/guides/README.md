# Guides

Task-oriented how-to guides.

## Getting started

- [Quickstart](quickstart.md) — build a message, configure securely, submit,
  inspect the structured result.

## Transport security & auth

- [TLS](tls.md) — STARTTLS vs implicit TLS, verification, the injected backend.
- [Authentication](authentication.md) — SASL mechanisms, selection policy, and
  OAuth (XOAUTH2 / OAUTHBEARER).

## Protocol features

- [SMTPUTF8](smtputf8.md) — internationalized addresses and headers.
- [DSN](dsn.md) — delivery status notifications.

## Building content

- [MIME and attachments](mime-and-attachments.md) — multipart bodies, inline
  resources, attachments, encodings.
- [Raw messages](raw-message.md) — submitting an already-serialized message.

## Reliability & scale

- [Retry and duplicate risk](retry-and-duplicate-risk.md) — the
  safety-critical retry rules.
- [Streaming and spooling](streaming-and-spooling.md) — content sources and
  message sealing (writes content to disk).
- [Pooling and async](pooling-and-async.md) — connection reuse and asynchronous
  submission.
- [Proxy](proxy.md) — HTTP CONNECT and SOCKS5 tunnels.

## Observability

- [Diagnostics](diagnostics.md) — diagnostic and progress sinks, redaction, and
  exception containment.
