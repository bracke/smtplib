# smtplib

Production-grade Ada 2022 SMTP client and MIME message library.

`smtplib` is a headless, dependency-lean library for constructing RFC 5322 /
MIME messages and submitting them over SMTP/ESMTP. It is designed for
integration into larger Ada applications, with secure defaults, bounded
resource use, hostile-input awareness, and structured results in place of
exceptions.

## Whole-stack context

`smtplib` is one library in a larger Ada stack, not a standalone product. It is
feature-complete for its V1 scope **except the concrete TLS backend, which is a
documented deferred seam**: the stack has no TLS library yet, so V1 ships with no
live TLS backend — the bundled default fails closed and configuration validation
rejects any TLS-required setup that relies on it (see
[the TLS guide](docs/guides/tls.md)). Its public release is deferred until the
rest of the stack it belongs to is in place. Treat the API as stable-in-intent
but pre-1.0 (`Library_Version` is `0.1.0-dev`).

## What it is

The library is split into two strictly separated layers:

1. **SMTP transport and submission** — connects to an explicit endpoint, speaks
   SMTP/ESMTP (STARTTLS, implicit TLS, AUTH, PIPELINING, DSN, CHUNKING/BDAT,
   SMTPUTF8, …), and consumes immutable, streaming message sources.
2. **Message and MIME construction** — builds and serializes typed headers and
   MIME bodies, reports message requirements, and never talks to a live SMTP
   session.

The transport layer can also submit an already-serialized RFC 5322 message,
letting an application bypass the message/MIME layer entirely.

## Secure by default

The secure convenience constructors (`Starttls_Submission`,
`Implicit_Tls_Submission`) start from the section-4 defaults: TLS peer **and**
hostname verification on, minimum TLS 1.2, system trust, STARTTLS required for
submission, no plaintext fallback, no plaintext-password authentication, EHLO
required, HELO fallback off, metadata-minimal diagnostics, pooling and spooling
disabled. Every deliberately insecure step is a specific, named, opt-in choice
that is recorded and surfaced through to the result — there is no broad "unsafe
mode". See [`docs/security/`](docs/security/).

## Acceptance is not delivery

**An SMTP server accepting a message (a `2xx` final reply) is not proof of
mailbox delivery.** It means the server took responsibility for onward handling;
the mail can still bounce afterward. Delivery confidence is tracked separately
from the outcome and is never collapsed into a Boolean; an `Unknown` acceptance
stays `Unknown` and is never silently retried. See the
[delivery-confidence guide](docs/concepts/delivery-confidence.md).

## Documentation

| Area | Start here |
|------|-----------|
| Get running | [Quickstart](docs/guides/quickstart.md) |
| Architecture | [`docs/architecture/`](docs/architecture/) |
| Concepts | [`docs/concepts/`](docs/concepts/) |
| Task guides | [`docs/guides/`](docs/guides/) |
| Security & threat model | [`docs/security/`](docs/security/) |
| Testing | [`docs/testing/`](docs/testing/) |
| Release | [`docs/release/`](docs/release/) |
| Extending the library (AI/contributors) | [`docs/ai/`](docs/ai/) |

The machine-readable invariant registry is
[`docs/architecture/invariants.smtplib`](docs/architecture/invariants.smtplib),
mirrored for humans in
[`invariant-registry/mapping.md`](invariant-registry/mapping.md). The
[**V1 acceptance matrix**](docs/architecture/ACCEPTANCE.md) maps every invariant
and every acceptance item to its evidence and gate status — and states the V1
status honestly: **feature-complete except the deferred concrete TLS backend**.

## Installation

The project builds with [Alire](https://alire.ada.dev/). It depends on
`cryptolib` (SHA-256 / HMAC-SHA-256 / PBKDF2 / MD5 for SASL) and `project_tools`
(tooling only). The concrete network and TLS backends are **injected by the
caller** — no backend is bundled (see [the TLS guide](docs/guides/tls.md)).

```sh
alr build                 # the root library
```

## Quickstart

```sh
cd smtplib_examples && alr build
./bin/ex_basic_text       # build a message, plan, serialize, inspect the result
```

`smtplib_examples/src/ex_basic_text.adb` is the annotated walk-through; see the
[quickstart guide](docs/guides/quickstart.md).

## Release gate

```sh
cd tools/check_smtplib && alr build && ./bin/check_smtplib --release
```

See [`docs/release/`](docs/release/) for what the gate checks.

## License

MIT — see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
