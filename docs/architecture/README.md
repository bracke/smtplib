# Architecture

How `smtplib` is put together: the two-layer split, the package map, the
enforced dependency direction, the ownership and task-safety model, and the
protocol state machines.

## The two layers

`smtplib` is one library with two strictly separated concerns that never call
each other's internals:

1. **Message / MIME construction** — typed headers, MIME trees, message
   sealing, and deterministic serialization to bare RFC 5322 octets. It never
   opens a socket, reads a clock directly, or speaks SMTP.
2. **SMTP transport and submission** — endpoints, connections, TLS, capability
   negotiation, the protocol state machine, transactions, sessions, pooling,
   async, and the top-level submission/retry driver. It consumes an immutable,
   streaming *content source* and never builds or mutates a message.

The seam between them is a **content source** (`Smtplib.Message_Sources`): the
transport reads octets; it does not know whether they came from the MIME layer,
a sealed spool, a caller callback, or a raw file. This is what lets an
application bypass the message layer and submit an already-serialized message.

## Injected seams (no ambient state)

The core reads nothing from the ambient environment. Everything external is a
limited interface the caller injects through the runtime bundle
(`Configuration.Make_Runtime`):

| Seam | Interface | Notes |
|------|-----------|-------|
| Clock | `Network.Clocks.Monotonic_Clock` | monotonic only; never wall-clock |
| Randomness | `Extensions.Random_Source` | boundaries, message-ids, nonces, spool names |
| Network | `Network.Connectors.Connector` / `Resolution.Resolver` | no bundled sockets |
| TLS | `Tls.Tls_Backend` | **no concrete backend is bundled** (deferred) |
| Credentials | `Authentication.Credential_Provider` | on-demand, after TLS |
| Diagnostics | `Extensions.Diagnostic_Sink` | redacted before it is called |
| Progress | `Extensions.Progress_Sink` | counts and phases only |

This makes the whole library testable against scripted doubles with no real
network or cryptography, and makes serialization and message identity fully
deterministic.

## In this section

- [Package map](package-map.md) — every public package and its role.
- [Dependency direction](dependency-direction.md) — the enforced layering rules.
- [Ownership and task-safety](ownership-and-task-safety.md) — the per-type
  classification every public type carries (immutable/shareable, exclusive
  owner, protected-concurrent, not-concurrently-callable).
- [State machines](state-machines.md) — the SMTP protocol, session-open, and
  delivery-confidence state graphs.

The machine-readable invariant registry is
[`invariants.smtplib`](invariants.smtplib); its human index is
[`../../invariant-registry/mapping.md`](../../invariant-registry/mapping.md).
