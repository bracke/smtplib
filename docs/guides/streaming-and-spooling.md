# Streaming and spooling guide

`smtplib` streams message content rather than holding whole messages in memory,
and can **spool** (capture) a serialized message so it can be re-read
byte-identically for a retry. Spooling lives in `Smtplib.Spooling`.

## Content sources stream

The transport reads a `Smtplib.Message_Sources.Content_Source`, an octet stream
with declared capabilities: repeatability, size knowledge, seekability, and
content stability. Built-in sources: memory, UTF-8 text, empty, file, Ada
stream, callback, spool, and nested serialized. A source's capability
declaration is fixed for its whole life (invariant SRC-001), and a read always
reports a definite outcome — data, clean end, timeout, cancellation, or failure
— never an endless successful zero-byte read (invariant SRC-002).

`Source_Repeatability` governs retry eligibility:

| Repeatability | Retry without spooling? |
|---------------|-------------------------|
| `Single_Use` | No — must be sealed first. |
| `Reopenable` / `Random_Access` | Yes. |

## Sealing: upgrade a single-use source to a repeatable one

`Spooling.Seal` serializes a finalized message **once** into a bounded store and
freezes a `Sealed_Message` — an immutable, byte-stable, `Random_Access`,
exact-size content source. Re-reads yield the identical octets and **never**
re-serialize, refold a header, regenerate a boundary, or change an encoding
(invariant SER-004). This is what makes a single-use body safely retryable, and
what makes the exact size available for a `SIZE=` announcement. The typed-message
submission paths seal automatically when spooling is configured.

## File spooling writes message content to disk

> **Honest limitation.** With a file backend, sealing writes the message content
> — including the body and every attachment — to a spool file on disk. Choosing
> a file backend is choosing to **persist message content**. The bytes live on
> the filesystem until the sealed message is disposed.

Backends (`Spool_Backend`):

| Backend | Storage |
|---------|---------|
| `Memory_Only` | a bounded in-memory buffer; never touches disk. |
| `File_Only` | a secure temporary file. |
| `Memory_Then_File` | **default** — buffer in memory, spill to a file past a threshold. |
| `Caller_Provided` | reserved; `Not_Supported` in V1. |

Spooling is **disabled unless explicitly configured** (a plain submission does
not spool); the default `No_Spooling` policy is refused by `Seal`. Enable it
with `Memory_Spool`, `File_Spool (Directory)`, or `Memory_Then_File_Spool
(Directory, Threshold)`.

## Spool-file security (and its honest limits)

When a spool file is created (invariant SPOOL-001):

- it is created **only** in the configured spool directory — never the current
  working directory;
- under an **unpredictable name** derived from the injected `Random_Source` — not
  a counter, pid, or timestamp;
- with **truly-atomic exclusive create-new-or-fail** semantics (a single POSIX
  `open(2)` with `O_EXCL`), so a spool never overwrites or races onto an existing
  path and there is no check-then-create (TOCTOU) window;
- with **owner-only `0600` permissions set atomically at creation** — the same
  `open(2)` sets the mode, so the file never exists with wider permissions;
- and it is **unlinked deterministically** when the store is disposed or
  finalized — on success and on every failure path alike, so no partial or
  orphaned spool file is left behind.

Bookkeeping records only sizes and an opaque basename — never the subject,
addresses, credentials, or a full source path.

> **POSIX scope.** The owner-only `0600` mode and the atomic exclusive-create are
> really enforced on POSIX — the environment the bundled host network backend
> targets — by one `open(2)` syscall in the isolated `Smtplib.Spooling` unit. A
> non-POSIX host would supply its own secure-create primitive honouring the same
> contract. As defence in depth, treat the spool directory as sensitive: place it
> on a private, owner-only filesystem location, not a world-readable or shared
> path. See the [temporary-file guide](../security/temporary-files.md) and the
> [threat model](../security/threat-model.md).

## Optional integrity digest

`Seal` accepts an optional `Digest_Sink`; when supplied, the captured octets are
digested and the value stored, so `Verify_Integrity` can later detect tampering
of a file-backed spool. The concrete hash is injected — no hash library lives in
the runtime spool unit.
