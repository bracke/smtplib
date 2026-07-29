# Ownership and task-safety model

Every public type carries exactly one task-safety classification (section 47):

- **immutable & safely shareable** — a value with no mutable state; any number
  of tasks may read it concurrently.
- **exclusive-owner limited type** — a limited value operated by one task at a
  time; it has identity and is never copied.
- **protected concurrent type** — internally synchronized; safe for concurrent
  use by design.
- **not concurrently callable** — mutable, single-threaded; one task at a time,
  no internal synchronization.

## Classification table

| Type | Classification | Notes |
|------|----------------|-------|
| `Configuration.Client_Configuration` | immutable & shareable | built once by `Finalize`, then read-only. |
| `Messages.Finalized_Message` | immutable & shareable | limited (never copied wholesale); its identity — Date, Message-ID, boundaries — is frozen. Sharing is subject to the content source's own guarantees. |
| `Envelopes.Envelope` | immutable & shareable | stable recipient ids, order and duplicates preserved. |
| `Serialization.Serialization_Plan` | immutable & shareable | deterministic; shareable where the underlying source contracts permit. |
| `Sessions.Session` | exclusive owner | a live connection has exactly one logical owner; one task at a time. |
| `Pools.Session_Lease` | exclusive owner | hands a pooled session to at most one owner. |
| `Pools.Session_Pool` | protected concurrent | all pool tasking confined to a protected control object. |
| `Messages.Message_Builder` | not concurrently callable | mutable builder; drive it from one task until `Finalize`. |
| `Async.Executor` | protected concurrent | protected coordination with owned worker tasks. |
| `Async.Submission_Handle` | protected status | queries are task-safe; one logical owner (the submitter). |
| `Authentication.Credentials` | exclusive owner (limited, noncopyable) | secrets; wiped on clear/finalize; never imaged. |
| `Internal.Secrets.Secret` | exclusive owner (limited, noncopyable) | no `To_String`, no equality, no raw accessor. |
| `Spooling.Sealed_Message` | exclusive owner (limited controlled) | owns its spool file; unlinked deterministically on finalize. |
| `Reporting.Reporter` | exclusive owner (limited, single-owner) | **(Phase 19)** holds mutable disabled-flags and a warning accumulator; the orchestration reaches it by reference through the operation context. Never copied. |

Everything in the foundation layer (`Errors.Error`, `Results.Warning_List`,
`Diagnostics.Event`, `Size_Estimate`, the scalar domains, `Tls.Tls_Settings`,
`Proxies.Proxy_Settings`, `Transactions.Transaction_Result`,
`Submission.Submission_Result`, …) is an immutable value type: **immutable &
safely shareable**.

## Provider ownership: borrowed, shared, transferred

- **Borrowed** — the injected backends (resolver, connector, TLS backend,
  credential provider, random source, sinks) are held by anonymous `access` in
  the runtime bundle. They are live, limited objects owned by the *caller*; the
  library borrows them for the duration of an operation and never takes
  ownership or copies them. A null facility is simply not exercised.
- **Shared** — a credential provider may be shared across a pool only when the
  runtime declares `Provider_Shareable`. A non-shareable provider in a shared
  pool is a configuration contradiction and is rejected at `Finalize`.
- **Transferred** — `Async.Submit_Async` takes a heap-owned
  `Spooling.Sealed_Message` whose **ownership transfers** to the executor. The
  caller's handle is nulled on acceptance to make the transfer explicit; the
  executor disposes and frees the sealed message when the job leaves the queue.
  A worker therefore never holds a pointer into the caller's stack.

## Reporter threading (Phase 19)

A submission builds one `Reporter` over the sinks the configuration carries,
then threads a *reference* to it down the call chain through
`Clocks.Operation_Context` (`With_Reporter`). Because the reporter is a single
limited value reached by reference — not copied per layer — the disabled-sink
state and the accumulated `Diagnostic_Callback_Disabled` warnings are shared
correctly across the session, transaction, and retry drivers, all running under
the one owning task of a synchronous submission. Under `Async`, each worker owns
its own submission (and therefore its own reporter) for a caller-detached job.
