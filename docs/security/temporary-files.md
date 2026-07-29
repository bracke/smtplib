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
- with **truly-atomic exclusive create-new-or-fail** semantics — a single POSIX
  `open(2)` with `O_EXCL` creates-new-or-fails (a forced-name collision fails
  with `EEXIST`), so a spool never overwrites or races onto an existing path and
  there is no check-then-create (TOCTOU) window;
- with **owner-only 0600 permissions set atomically at creation** — the same
  `open(2)` call sets the mode, so the file never exists on disk with wider
  (umask-derived) permissions for even an instant;
- **unlinked deterministically** when the store is disposed or finalized — on
  success and on every failure path (over-limit, serialize failure, mid-write
  error), so no partial or orphaned file is ever left behind;
- bookkeeping records only sizes and an opaque basename — never the subject,
  addresses, credentials, or a full source path.

An optional integrity digest captured at seal time lets `Verify_Integrity`
detect tampering of the spooled bytes.

## Permissions and O_EXCL are enforced on POSIX

The **owner-only 0600 file mode** and the **truly-atomic exclusive create**
(`O_EXCL`) are **really enforced on POSIX**, not best-effort: a single `open(2)`
syscall in the isolated `Smtplib.Spooling` unit both creates-new-or-fails and
sets the owner-only mode, so there is no TOCTOU window and no moment where the
file exists with wider permissions. This is the environment the bundled
`Backends.Default_Network` (GNAT.Sockets) host backend targets. A **non-POSIX
host** would supply its own secure-create primitive honouring the same contract
(atomic exclusive create + owner-only mode).

Defence-in-depth for the caller (still recommended):

- Place the spool directory on a **private, owner-only** filesystem location
  (e.g. a per-user or per-service directory with restrictive parent
  permissions), never a world-readable or shared path such as a global `/tmp`.
- Prefer `Memory_Only` spooling when the message fits, to avoid touching disk.
- Dispose sealed messages promptly to unlink their spool files early.
