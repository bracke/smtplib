# Architecture

Architectural documentation lives here: the strict separation between the SMTP
transport layer and the message/MIME construction layer, the package map, the
injected seams (clock, randomness, sockets, TLS backend), and the dependency
boundaries enforced by `tools/check_smtplib`.

The machine-readable invariant registry is
[`invariants.smtplib`](invariants.smtplib); its human index is
[`../../invariant-registry/mapping.md`](../../invariant-registry/mapping.md).
