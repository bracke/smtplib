# Conformance / fixture corpus — index

This tree holds the byte-exact fixtures and reference vectors the `smtplib`
AUnit suites drive. It is organized by the categories of spec §55.

**Provenance policy.** Every fixture in this tree is either hand-authored for
this repository from a public protocol grammar (RFC 5321/5322, MIME, SASL, TLS,
proxy RFCs) or is a byte-exact golden output produced by this library's own
deterministic serializer. There is **no imported third-party or copyrighted
content**; the whole corpus is released under the repository's MIT license (see
[`LICENSE`](../../../LICENSE)). Any future imported fixture must arrive with its
own source + license note in its category directory, per spec §55.

**Golden outputs are never silently regenerated.** The byte-exact serializer
golden outputs (`mime/*.eml`) are guarded by a checksum manifest
[`golden.sha256`](golden.sha256); regenerating a golden is an explicit
`accept-golden-update` action of the release tool, never an automatic side
effect. See [`docs/release/README.md`](../../../docs/release/README.md).

## Categories

| Directory | Contents | Provenance note |
|-----------|----------|-----------------|
| [`smtp/`](smtp/) | SMTP reply / EHLO capability fragments (`*.reply`) | [smtp/README.md](smtp/README.md) |
| [`addresses/`](addresses/) | address / envelope vectors | [addresses/README.md](addresses/README.md) |
| [`headers/`](headers/) | header typing / folding vectors | [headers/README.md](headers/README.md) |
| [`mime/`](mime/) | byte-exact MIME serializer **golden outputs** (`*.eml`) | [mime/README.md](mime/README.md) |
| [`authentication/`](authentication/) | SASL exchange vectors | [authentication/README.md](authentication/README.md) |
| [`tls/`](tls/) | STARTTLS / TLS reference vectors | [tls/README.md](tls/README.md) |
| [`proxies/`](proxies/) | HTTP CONNECT / SOCKS5 vectors (`*.http`) | [proxies/README.md](proxies/README.md) |
| [`hostile/`](hostile/) | deterministic fuzz seed corpus | [hostile/README.md](hostile/README.md) |

Categories whose directory holds only a `README.md` (and `.gitkeep`) keep their
vectors **inline in the AUnit suites**; the directory is the documented home for
a future imported corpus and currently contains no data files.

## Fixture metadata schema (spec §55)

Each fixture — whether a data file or an inline vector — records, in its category
README or in the driving test's comment: `id`, `category`, `source`, `license`,
`input encoding`, `expected result`, `strictness profile`, `limits profile`,
`security classification`, and `notes`. The category READMEs carry the per-file
detail; the driving suite is named in each README.
