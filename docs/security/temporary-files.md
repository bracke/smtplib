# Temporary-file guide

The only temporary files `smtplib` creates are **spool files** — a serialized
message captured to disk so it can be re-read for a retry. All spooling host I/O
is isolated to `Smtplib.Spooling` (the boundary audit exempts this one unit).

## When a spool file is created

Never by default. Spooling is disabled unless explicitly configured; a plain
submission spools nothing. A spool file appears only when a **file** or
**memory-then-file** backend is configured and a message is sealed (or spilled
past the in-memory threshold). See
[streaming and spooling](../guides/streaming-and-spooling.md).

## A spool file writes message content to disk

A file-backed spool writes the message content — **body and attachments** — to
the spool file. Choosing a file backend is choosing to persist message content on
the filesystem until the sealed message is disposed.

## Creation and cleanup guarantees (invariant SPOOL-001)

- created **only** in the configured spool directory — never the current working
  directory;
- under an **unpredictable name** derived from the injected `Random_Source` (not
  a counter, pid, or timestamp);
- with **exclusive create-new-or-fail** semantics — a spool never overwrites or
  races onto an existing path;
- with **owner-only access intent**;
- **unlinked deterministically** when the store is disposed or finalized — on
  success and on every failure path (over-limit, serialize failure, mid-write
  error), so no partial or orphaned file is ever left behind;
- bookkeeping records only sizes and an opaque basename — never the subject,
  addresses, credentials, or a full source path.

An optional integrity digest captured at seal time lets `Verify_Integrity`
detect tampering of the spooled bytes.

## Honest limitation: permissions and O_EXCL are best-effort

The **owner-only file mode** and the **atomic exclusive-create** (`O_EXCL`-style)
guarantee are **best-effort pending a host primitive**. The library expresses the
intent, and the deterministic-cleanup and privacy-minimal-bookkeeping guarantees
hold, but on some platforms the precise file permissions and truly-atomic
exclusive creation depend on a host facility that is not yet wired.

Mitigations for the caller:

- Place the spool directory on a **private, owner-only** filesystem location
  (e.g. a per-user or per-service directory with restrictive parent
  permissions), never a world-readable or shared path such as a global `/tmp`.
- Prefer `Memory_Only` spooling when the message fits, to avoid touching disk.
- Dispose sealed messages promptly to unlink their spool files early.

This limitation is also recorded in the [threat model](threat-model.md).
