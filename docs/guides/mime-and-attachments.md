# MIME and attachments guide

MIME construction lives in `Smtplib.Mime`. A MIME tree is an **immutable,
bounded, acyclic** value: leaves reference content sources (never inlined
bytes), and every structural quantity is bounded and checked at build time
(invariant MIME-001).

## Media types

Convenience constructors return a `Media_Type`:

- Discrete: `Text_Plain (Charset)`, `Text_Html (Charset)`,
  `Application_Octet_Stream`, `Message_Rfc822`, `Message_Global`.
- Multipart: `Multipart_Mixed`, `Multipart_Alternative`, `Multipart_Related`,
  `Multipart_Digest`, `Multipart_Parallel`.
- Custom: `Make_Media_Type (Main, Sub, …)` with `With_Parameter` for extra
  parameters (RFC 2231 continuations and language tags are handled).

## Content-transfer encodings

`Content_Transfer_Encoding` maps deterministically to a transport class
(`Encoding_Transport`):

| CTE | Transport class | Requires |
|-----|-----------------|----------|
| `CTE_7bit`, `CTE_Quoted_Printable`, `CTE_Base64` | `Seven_Bit` | nothing |
| `CTE_8bit` | `Eight_Bit` | 8BITMIME |
| `CTE_Binary` | `Binary` | BINARYMIME → CHUNKING + BDAT |

A tree's overall requirement is the maximum over its entities. A binary part can
never be planned without the CHUNKING/BDAT framing it depends on (invariant
TXN-005) — see [streaming and spooling](streaming-and-spooling.md).

## Structure guarantees

- **Acyclic by construction** — a combining constructor copies child sub-trees
  into a fresh node arena; a node can never reach itself.
- **Bounded** — `Max_Mime_Depth`, `Max_Total_Mime_Parts`,
  `Max_Multipart_Children`, `Max_Attachments`, `Max_Parameters_Per_Field`
  (from `Resource_Limits`) are enforced when the entity is built; exceeding one
  fails with a structured error rather than growing.
- **Order-stable** — a multipart preserves the exact child order it was given;
  that is the serialization order, never reordered or deduplicated (invariant
  MIME-002). For `multipart/alternative` the contract is least-rich to
  most-rich, so the **last** child is the most-preferred representation.
- **No random boundaries in the tree** — boundary delimiters are assigned
  deterministically later, at finalization/serialization, from the injected
  boundary provider (invariant MIME-003), not baked into the semantic tree.

## Attachments and inline resources

An attachment is a leaf entity with a `Content_Disposition`:

- `Make_Disposition (Attachment, Filename => …)` — a downloadable attachment;
- `Make_Disposition (Inline, …)` — an inline resource (e.g. an image referenced
  by `cid:` from an HTML part inside a `multipart/related`).

Filenames use RFC 2231 encoding when they contain non-ASCII characters. The leaf
content is a content source (memory, file, callback, …), so a large attachment
never inflates the tree value — see
[streaming and spooling](streaming-and-spooling.md).

A typical rich message:

```
multipart/mixed
├─ multipart/alternative
│  ├─ text/plain              (least rich)
│  └─ multipart/related
│     ├─ text/html            (most rich; references cid:logo)
│     └─ image/png  inline    (Content-ID: logo)
└─ application/pdf  attachment (filename="report.pdf")
```

## Headers never inject line breaks

The typed header layer validates every value at construction: a semantic header
value can never contain a bare CR, LF, NUL, or control character, and only the
serializer folds headers (invariants HDR-001, HDR-002). Header injection through
a display name, subject, or custom field is structurally impossible.
