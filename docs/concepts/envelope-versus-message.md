# Envelope versus message

Two different things carry addresses, and conflating them is a classic source of
bugs. `smtplib` keeps them as distinct types.

## The message (RFC 5322)

The **message** is the content: its `From:`, `To:`, `Cc:`, `Subject:`, and body.
These are *header* fields — what a human reads in a mail client. They are built
with `Smtplib.Messages` / `Smtplib.Headers` and frozen into an immutable
`Finalized_Message`.

## The envelope (RFC 5321)

The **envelope** is the SMTP routing identity used on the wire:

- a **reverse path** (`MAIL FROM`) — where bounces go; may be the null reverse
  path `<>`;
- an ordered list of **forward paths** (`RCPT TO`) — the actual delivery
  targets, each with a stable id and optional DSN options.

The envelope is `Smtplib.Envelopes.Envelope`. It is what the server sees; the
recipient headers are just text inside the content.

## They are not the same

The `To:`/`Cc:` headers and the envelope recipients **can legitimately differ**:

- **Bcc** recipients appear in the envelope but not (by default) in any header.
- A **mailing list** or forwarder delivers to envelope recipients that differ
  entirely from the visible headers.
- The **bounce address** (envelope reverse path) is often different from the
  `From:` header (e.g. VERP, a list bounce processor).

## Deriving one from the other

`Messages.Derive_Envelope` builds an envelope from a finalized message's header
recipients — a *convenience*, and an explicit, separate operation that **never
mutates the message** (invariant SUBMIT-002). Deriving twice yields the same
reverse path and the same forward paths in the same order (duplicates preserved,
nothing deduplicated), with the same stable ids.

Two submission shapes reflect the choice:

- `Submission.Submit_Message (Config, Message, …)` — derives the envelope for
  you.
- `Submission.Submit_Message (Config, Message, Recipients, …)` — you supply an
  explicit envelope (needed for Bcc, list delivery, or a distinct bounce
  address).

The envelope is preserved on the `Submission_Result` (`Envelope`) so you always
know which routing identity was actually used.
