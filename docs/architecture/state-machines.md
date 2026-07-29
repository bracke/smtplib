# State machines

Three explicit state graphs govern a submission. Each transition is decided by
a pure evaluator that performs no I/O, so illegal moves are rejected before any
byte reaches the wire.

## 1. SMTP protocol state machine

`Smtplib.Protocol.State_Machine.Session_State` (invariant SMTP-001). One pure
central validator (`Evaluate`) admits only the transitions of this graph:

```
Session_Closed ─► Session_Opening ─► Session_Negotiating ─► Session_Ready
                                                              │   ▲
                                          MAIL/RCPT/DATA/BDAT │   │ RSET
                                                              ▼   │
                                                   Session_Transaction_Active
                                                              │
                                          (needs reset) ─────►│─► Session_Reset_Required
                                                              ▼
                                    Session_Closing ─► Session_Closed
        any protocol violation / desync ─────────────► Session_Failed
```

Rejected **before any wire write**: MAIL before the greeting completes, RCPT
before an accepted MAIL, DATA/BDAT with no accepted recipient, AUTH during a
transaction or after a prior success, STARTTLS after authentication or when TLS
is already active, a second command while a reply is outstanding (no V1
pipelining at this layer), and any use of a failed/desynchronized session. Typed
command framing (`Protocol.Commands`) is the only path to the wire and rejects
any operand carrying CR, LF, or NUL — so no raw SMTP command can be injected.

## 2. Session-open phase machine

`Smtplib.Sessions.Open_Phase` runs the injected layers in a fixed order
(invariant SMTP-OPEN-001):

```
Phase_Local_Validation ─► Phase_Resolution ─► Phase_Racing ─► Phase_Proxy
  ─► Phase_Implicit_Tls ─► Phase_Greeting ─► Phase_Ehlo ─► Phase_Starttls
  ─► Phase_Post_Tls_Ehlo ─► Phase_Authentication ─► Phase_Ready
```

Load-bearing ordering guarantees:

- A **successful STARTTLS** discards *all* pre-TLS capabilities, issues a fresh
  capability generation, and re-sends EHLO on the encrypted connection before
  anything else (invariants TLS-003, CAP-INV-002).
- **Automatic authentication** happens only after the final post-TLS EHLO, in
  `Phase_Authentication` (invariants SMTP-OPEN-001, AUTH-001).
- A **failed STARTTLS** never falls back to plaintext: the connection is closed
  and marked not reusable (invariant TLS-002).

Each phase is bounded by its own timeout (`Phase_Timeouts`) derived from the
injected monotonic clock.

## 3. Delivery-confidence machine

`Smtplib.Transactions.Content_Boundary` tracks how far content transfer got; it
is the pivot for `Delivery_Outcome` (invariant TXN-004):

```
Boundary_Not_Started ─► Boundary_Data_Accepted ─► Boundary_Source_Opened
  ─► Boundary_In_Progress ─► Boundary_Terminator_Begun
  ─► Boundary_Terminator_Complete ─► Boundary_Final_Reply_Complete
```

| Failure point | `Delivery_Outcome` | Meaning |
|---------------|--------------------|---------|
| before the terminator is fully written | `Outcome_Not_Accepted_Transient` | server never committed — **safe to retry** |
| after terminator, before a positive final reply | `Outcome_Unknown` | may have been accepted — **never auto-retried** |
| complete positive final reply | `Outcome_Accepted` | server took responsibility (not proof of delivery) |
| complete negative final reply | `Outcome_Not_Accepted_Permanent` / transient by class | definite rejection |

`Outcome_Unknown` is **never** upgraded to `Accepted` nor downgraded to
`Not_Accepted`, and it forces the session to reconnect rather than be reused.
See the [delivery-confidence guide](../concepts/delivery-confidence.md).

## Session reusability

After every operation a session is classified `Reusable`,
`Reusable_After_Reset`, `Must_Reconnect`, or `Closed` (invariant SMTP-REUSE-001).
Any doubt about protocol synchronization downgrades to `Must_Reconnect` or
`Closed`; only a known-synchronized `Ready` session is `Reusable`.
