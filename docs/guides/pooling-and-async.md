# Pooling and async guide

Connection pooling (`Smtplib.Pools`) and asynchronous submission
(`Smtplib.Async`) are the only two units in the library that use native Ada
tasking. Both follow the same pattern: a protected control object, bounded owned
worker tasks, cooperative cancellation, and a graceful shutdown barrier — never
an unsafe task abort.

## Pooling

A `Session_Pool` idles opened sessions for reuse. It is a **protected concurrent**
type; a checked-out `Session_Lease` is an **exclusive owner** handed to at most
one owner at a time (invariant POOL-002).

Enable it on the configuration:

```ada
Cfg.Set_Pool (Bld, (Enabled => True, Shared => True));
```

Bounds (`Max_Pool_Sessions_Total`, `Max_Pool_Sessions_Per_Key`) come from the
resource limits.

Safety guarantees:

- **Only verified-reusable sessions are pooled.** A returned session that is
  desynchronized, `Must_Reconnect`, closed, or expired (past its idle or age
  limit, measured against the injected monotonic clock) is closed and its slot
  freed — never re-idled (invariant POOL-001).
- **The pool key captures every security- and protocol-relevant property** —
  host, port, connection security, EHLO identity, TLS server name, TLS
  verification posture and minimum version, STARTTLS policy, proxy identity, and
  the auto-auth flag — so two checkouts share a session only when it is safe to.
  **The key never contains a secret.**
- **Checkout is fair and bounded** — a FIFO wait when at capacity, with a
  deadline and a cancellation check.
- **Shutdown is deterministic** — closes every idle session, refuses new
  checkouts, releases blocked waiters, and waits on a protected barrier for
  outstanding leases to return. No leaked session.

Configuration guards: a pool requires a reuse policy (`Pool_Without_Reuse` is
rejected), and a non-shareable credential provider cannot go in a shared pool
(`Nonshareable_Provider_In_Shared_Pool`).

## Async

`Smtplib.Async` is a bounded **wrapper** over the synchronous submission engine
— it adds no protocol or engine logic (invariant ASYNC-001). One SMTP engine
exists; async only schedules calls into it.

```ada
Async.Start (Exec, Worker_Count => N, Max_Queue => 32);
Async.Submit_Async (Exec, Config, Recipients, Plan, Owned_Msg, Handle, Accepted);
--  On acceptance, Owned_Msg is nulled: the executor owns the sealed message now.
```

Key properties:

- **Message ownership transfers.** `Submit_Async` takes a heap-owned
  `Sealed_Message` (a repeatable, byte-stable source that owns its own bytes)
  whose ownership passes to the executor; your handle is nulled on acceptance.
  A worker never holds a pointer into your stack (invariant ASYNC-001). Seal the
  message first — see [streaming and spooling](streaming-and-spooling.md).
- **Every handle reaches a terminal state** — `Succeeded`, `Failed`, or
  `Cancelled` — under success, failure, cancellation, shutdown, and a worker-side
  exception. A worker exception is contained and becomes a `Failed` handle; it
  never kills the worker or executor (invariant ASYNC-002).
- **Bounded.** The queue and handle registry are fixed-capacity;
  `Submit_Async` reports backpressure (`Accepted => False`, you keep ownership)
  rather than growing (invariant ASYNC-003).
- **No completion callbacks.** Async exposes only nonblocking queries
  (`Status`, `Is_Complete`, `Result`) and a blocking `Wait`. It runs no caller
  code on a worker task, so there is no callback re-entrancy hazard.
- **Shutdown** stops accepting, drives queued jobs terminal, lets in-flight jobs
  finish (or cancels per policy), joins all workers on a protected barrier, and
  leaves no orphaned handle or leaked sealed message.

Each async submission is self-contained (sealed message + explicit envelope +
immutable configuration, all by value), so a worker processes it correctly long
after the submitting frame has exited.
