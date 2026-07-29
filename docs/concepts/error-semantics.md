# Error semantics

**Ordinary operational failures are values, not exceptions** (invariant
CORE-001). A parse failure, a rejected recipient, a TLS verification failure, an
over-limit input — none of these raise. They are reported as a structured
`Smtplib.Errors.Error` carried inside a result type. Exceptions are reserved for
genuine programming errors (a broken precondition), never for expected outcomes.

## Anatomy of an `Error`

An `Error` is an immutable value with:

| Field | Purpose |
|-------|---------|
| **Kind** (`Error_Kind`) | A stable, locale-neutral classification. |
| **Domain** (`Error_Domain`) | The subsystem it came from. |
| **Phase** (`Operation_Phase`) | The operation stage during which it occurred. |
| **Message key** | A dotted, locale-neutral key (e.g. `smtplib.smtp.reply-too-large`). Not a user-facing sentence. |
| **Causal chain** | A *bounded* chain of underlying causes (invariant CORE-003). |

### `Error_Kind`

`Invalid_Input`, `Not_Supported`, `Limit_Exceeded`, `Malformed_Input`,
`Timeout`, `Cancelled`, `Rejected`, `Unavailable`, `Verification_Failed`,
`Permission_Denied`, `Conflict`, `Internal_Error`.

### `Error_Domain`

`Configuration_Domain`, `Address_Domain`, `Envelope_Domain`, `Message_Domain`,
`Serialization_Domain`, `Resolution_Domain`, `Network_Domain`, `Proxy_Domain`,
`Tls_Domain`, `Smtp_Protocol_Domain`, `Authentication_Domain`,
`Content_Source_Domain`, `Spooling_Domain`, `Cancellation_Domain`,
`Callback_Domain`, `Internal_Domain`.

### `Operation_Phase`

`Configuration_Phase`, `Preparation_Phase`, `Resolution_Phase`,
`Connection_Phase`, `Proxy_Phase`, `Tls_Phase`, `Greeting_Phase`,
`Capability_Negotiation_Phase`, `Authentication_Phase`, `Sender_Phase`,
`Recipient_Phase`, `Data_Command_Phase`, `Content_Transfer_Phase`,
`Final_Acceptance_Phase`, `Reset_Phase`, and so on.

## The result-type pattern

Every fallible operation returns a small outcome/result record with the same
shape: an `Is_Success` predicate, a `Value` (or typed accessors) valid only on
success, and an `Error` valid only on failure. Value accessors carry
preconditions requiring success, so they can never silently return a default
after a failure. Examples: `Configuration_Result`, `Plan_Outcome`,
`Serialize_Outcome`, `Build_Outcome`, `Prepare_Outcome`, `Transaction_Result`,
`Open_Result`, `Seal_Outcome`, `Submission_Result`.

## Rejections vs. errors in submission

A per-recipient SMTP rejection (a `4xx`/`5xx` to a `RCPT`) is **not** a hard
error — it is a recorded `Recipient_Result` disposition. `Submission.Error` is
valid only for a hard failure (bad local input, no connection, a protocol
fault), not for a plain per-recipient rejection. Always inspect the
per-recipient results and the [delivery confidence](delivery-confidence.md), not
just `Is_Success`.
