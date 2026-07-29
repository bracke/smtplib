# Delivery-confidence guide

> **SMTP server acceptance is not proof of mailbox delivery.**

When an SMTP server returns a positive final reply (a `2xx` after the content
terminator), it has taken *responsibility for onward handling* — nothing more.
The message may still bounce, be filtered, or be discarded after that point.
`smtplib` therefore tracks **delivery confidence separately from the outcome**
and never collapses it into a Boolean (invariants TXN-003, TXN-004).

## The confidence ladder

`Smtplib.Delivery_Confidence` (on the submission result) and
`Transactions.Delivery_Outcome` (on the transaction):

| Confidence | When | Retry-safe? |
|------------|------|-------------|
| `Confirmed_Accepted` / `Outcome_Accepted` | a complete positive final reply | No — already handed off (would duplicate). |
| `Likely_Accepted` | acceptance probable but not fully confirmed | No. |
| `Unknown` / `Outcome_Unknown` | connection lost **after** the terminator was fully written but **before** the final reply | **No — never auto-retried.** May have been delivered. |
| `Not_Accepted` / `Outcome_Not_Accepted_Transient` | failure **before** the terminator was fully written, or a `4xx` | **Yes** — server never committed. |
| `Not_Accepted` / `Outcome_Not_Accepted_Permanent` | a `5xx` after content | No — definite rejection. |

## The terminator boundary is the pivot

Delivery confidence is keyed on one fact: **was the DATA `CRLF.CRLF` terminator
(or the final BDAT `LAST` payload) fully written before the failure?**

- **Before** the terminator → the server cannot have committed → `Not_Accepted`,
  safe to retry.
- **After** the terminator but before a positive reply → the server *might* have
  committed → `Unknown`.

The `Transactions.Content_Boundary` value records exactly how far transfer got
(`Boundary_Terminator_Complete` is the dividing line).

## Unknown stays Unknown

An `Unknown` acceptance is **never** promoted to `Accepted` and **never**
demoted to `Not_Accepted`. It forces the session to reconnect rather than be
reused, and it is **never** automatically retried, because a retry would risk a
duplicate delivery. The only way to retry an `Unknown` is the explicit,
traceable duplicate-risk acknowledgement — see the
[retry-and-duplicate-risk guide](../guides/retry-and-duplicate-risk.md).

## Partial acceptance

If some recipients are accepted and others rejected, the outcome is `Sub_Partial`
with `Partial_Recipient_Rejection` warned. Content was delivered to the accepted
recipients; the transaction is **not** retried wholesale, because that would
duplicate to those already accepted (invariant SUBMIT-003). Inspect the
per-recipient results to decide what to do with the rejected ones.
