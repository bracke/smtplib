# Header fixtures

Reference vectors for the header layer (`Smtplib.Headers`,
`Smtplib.Headers.Unsafe`) and the header-folding / encoded-word codecs
(`Smtplib.Internal.Codecs.Folding`, `Smtplib.Internal.Codecs.Encoded_Words`).

**Provenance / license.** All header vectors are hand-authored for this
repository from RFC 5322 (message header syntax, line-length limits, folding),
RFC 2047 (encoded words), and RFC 2231 (extended parameter values). They contain
no third-party or copyrighted content and are released under the repository's MIT
license.

**Where the vectors live.** The header vectors are held **inline** in the AUnit
suites `header_tests.adb`, `folding_tests.adb`, and `encoded_word_tests.adb`
(test IDs `HDR-*`, `MIME-FOLD-*`, `MIME-EW-*`) — CR/LF/NUL rejection at
construction, singleton-multiplicity enforcement, legal folding at the 78/998
octet limits, and UTF-8 encoded-word generation on character boundaries. This
directory holds no data files today; it is the documented home for a future
**imported** header corpus, which must arrive with its own source + license note.

| Field | Value |
|-------|-------|
| category | headers |
| source | hand-authored from RFC 5322 / 2047 / 2231 |
| license | MIT (this repository) |
| input encoding | UTF-8 semantic values; ASCII wire output |
| strictness profile | n/a (construction is always strict) |
| limits profile | default `Resource_Limits` (header count / line length) |
| security classification | injection-relevant (header injection), non-secret |
