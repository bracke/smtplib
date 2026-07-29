# smtplib

Production-grade Ada 2022 SMTP client and MIME message library.

`smtplib` is a headless, dependency-lean library for constructing RFC 5322 /
MIME messages and submitting them over SMTP/ESMTP. It is designed for
integration into larger Ada applications, with secure defaults, bounded
resource use, and hostile-input awareness.

## Layered architecture

The library is split into two strictly separated layers:

1. **SMTP transport and submission** — connects to an explicit endpoint, speaks
   SMTP/ESMTP (STARTTLS, implicit TLS, AUTH, PIPELINING, DSN, CHUNKING, ...),
   and consumes immutable, streaming message sources.
2. **Message and MIME construction** — builds and serializes typed headers and
   MIME bodies, reports message requirements, and never talks to a live SMTP
   session.

The transport layer can also submit an already-serialized RFC 5322 message,
letting applications bypass the message/MIME layer entirely.

## Status

**V1 in progress.** Phase 0 (repository scaffolding, crates, release-gate tool,
and documentation skeleton) is complete. The foundational domain types and the
two functional layers land in subsequent phases.

## Building

The project builds with [Alire](https://alire.ada.dev/):

```sh
alr build                 # the root library
cd smtplib_tests && alr build && ./bin/tests
cd smtplib_examples && alr build && ./bin/hello_smtplib
```

The release gate runs the full battery:

```sh
cd tools/check_smtplib && alr build && ./bin/check_smtplib --release
```

## License

MIT — see [LICENSE](LICENSE).
