# Concepts

The vocabulary and mental model behind the API.

- [Error semantics](error-semantics.md) — errors are structured values, never
  exceptions; kind, domain, phase, causal chain.
- [Warning semantics](warning-semantics.md) — non-fatal notices accumulated on a
  result; what each kind means.
- [Delivery confidence](delivery-confidence.md) — **acceptance is not
  delivery**; `2xx` means accepted, `Unknown` stays `Unknown`.
- [Envelope versus message](envelope-versus-message.md) — the SMTP routing
  identity is a separate value from the message content.

## The two-layer model in one paragraph

You **build** an immutable `Finalized_Message` (headers + a MIME tree), or you
bring your own already-serialized bytes. You **configure** a submission (an
immutable `Client_Configuration` from a secure constructor plus an injected
runtime). You **submit**: the transport derives or takes an `Envelope`, plans
and serializes the message into a repeatable octet source, opens a session, runs
one transaction, and (for the one-shot forms) drives a safety-critical retry
policy. You **inspect** a structured `Submission_Result` — never a bare Boolean —
carrying the outcome, the delivery confidence, per-recipient results, the
attempt history, warnings, and any unsafe choices that were in effect.
