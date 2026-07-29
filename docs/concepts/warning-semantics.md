# Warning semantics

A **warning** is a non-fatal notice: the operation still produced a usable
result, but something worth surfacing happened. Warnings accumulate in a
bounded `Results.Warning_List` (at most `Max_Warnings`, invariant CORE-003) and
are carried on the result. A warning never changes an outcome — it records
context around one.

Each warning has a stable `Warning_Kind` and an optional locale-neutral detail
string.

## `Warning_Kind`

| Kind | Meaning |
|------|---------|
| `Compatibility_Mode_Used` | A capability conflict (e.g. duplicate SIZE) was resolved leniently rather than failing. |
| `Helo_Fallback_Used` | EHLO was rejected and the opt-in HELO fallback was taken (extension features disabled). |
| `Unknown_Capability_Ignored` | The server advertised a capability the library does not model; preserved verbatim, not acted on. |
| `Dsn_Options_Omitted` | DSN options were requested but DSN was not advertised, and the policy chose to omit them. |
| `Exact_Size_Unavailable` | An exact serialized size could not be computed (e.g. a quoted-printable body); an upper bound is used. |
| `Tls_Verification_Disabled` | The unsafe TLS-without-verification choice is in effect. |
| `Insecure_Authentication_Enabled` | Plaintext-password authentication was permitted over a non-TLS transport. |
| `Partial_Recipient_Rejection` | Some recipients were accepted and others rejected. |
| `Session_Not_Reusable` | The session cannot be reused and must be reconnected. |
| `Nonstandard_Server_Behavior` | The server did something outside the spec that was tolerated. |
| `Diagnostic_Callback_Disabled` | A diagnostic or progress sink raised and was disabled for the rest of the operation (invariant DIAG-001). |

## Unsafe choices always surface as warnings

Every deliberately unsafe choice in effect (see
[`docs/security/`](../security/)) is harvested into the configuration and
surfaced as a warning, then carried through to the `Submission_Result`. A
successful operation therefore **never erases the evidence** that unsafe policy
was in effect (invariant CFG-002). Inspect `Warnings` and `Unsafe_Choices` on
every result you care about.
