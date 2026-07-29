# Retry and duplicate-risk guide

> Retry is **safety-critical**. The whole point of the design is to never send a
> message twice by accident.

The retry driver lives in `Smtplib.Submission`. Its eligibility decision is a
pure function, `Classify_Retry`, so it can be reviewed and tested in isolation
(invariants SUBMIT-001..004).

## The one rule

**Automatically retry only after a definite transient non-acceptance, and never
after an unknown acceptance.**

An attempt is auto-retried only when **all** of these hold:

1. the outcome was a definite transient non-acceptance — a `4xx`, or a
   connection/preparation failure **before** the content terminator was fully
   written;
2. the message source is **repeatable or sealed**;
3. the message identity is **stable** (frozen Date/Message-ID/boundaries);
4. **no recipient was already accepted** this attempt (no duplicate risk);
5. the attempt limit permits another try;
6. cancellation was not requested and retry is enabled.

## Never auto-retried

`Classify_Retry` returns a `Stop_*` decision — and the driver stops — for:

| Situation | Decision | Why |
|-----------|----------|-----|
| Server took responsibility | `Stop_Delivered` | would duplicate. |
| Permanent `5xx` | `Stop_Permanent` | definite rejection. |
| **Unknown acceptance** | `Stop_Unknown` | message may have been delivered. |
| A recipient was already accepted | `Stop_Partial` | would duplicate to them. |
| Single-use source, no spool | `Stop_Nonrepeatable` | cannot re-read the body. |
| Unstable message identity | `Stop_Unstable_Identity` | a retry would differ. |
| Attempt limit reached | `Stop_Attempt_Limit` | — |
| Cancelled / disabled | `Stop_Cancelled` / `Stop_Not_Enabled` | — |
| Bad local input | `Stop_Local_Error` | retry cannot help. |

## The Unknown case and the only override

An `Unknown` acceptance (connection lost after the terminator, before the final
reply) is the dangerous one: the server *might* have accepted the message. By
default it is **never** retried. See the
[delivery-confidence guide](../concepts/delivery-confidence.md).

The single, explicit, traceable override is a **duplicate-risk acknowledgement**,
and it applies *only* to the unknown-acceptance case:

```ada
Policy.Duplicate_Risk := Unsafe.Acknowledge_Duplicate_Risk_Retry;
Cfg.Set_Retry (Bld, Policy);
```

This records the `Duplicate_Risk_Retry_Acknowledged` unsafe choice, surfaced as a
warning on every result. It is opt-in, never the default, and you take on the
duplicate-delivery risk knowingly.

## Backoff

`Retry_Policy` carries a bounded backoff schedule (`Base_Delay`, `Multiplier`,
`Max_Delay`; attempt 1 has no delay). `Delay_Before_Attempt` returns the
recommended delay for a given attempt. **The caller (or an async wrapper) drives
the actual timing** — the synchronous driver does not sleep or persist. This is
not a durable long-term scheduler (an explicit non-goal); a job that must
survive a process restart belongs in the durable jobs layer above.

## The attempt history

Every result carries a bounded, complete attempt history (`Attempt_Count`, and
per-attempt `Attempt_Phase_Reached`, `Attempt_Outcome`, `Attempt_Confidence`,
`Attempt_Decision`). It is never collapsed to a Boolean, so you can always see
what happened and why the driver stopped.
