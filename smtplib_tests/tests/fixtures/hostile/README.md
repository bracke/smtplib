# Hostile-input / fuzz corpus

Seeds and reference material for the deterministic, seeded mutation fuzzer
(`FUZZ-*` in `fuzz_tests.adb`) and the hostile-server suite (`HOSTILE-*` in
`hostile_tests.adb`).

**Provenance / license.** Every seed is hand-authored for this repository from
the SMTP / MIME / SASL / proxy grammars (RFC 5321, 5322, 2045–2047, 4954, and
the proxy RFCs). They contain no third-party or copyrighted content and are
released under the repository's MIT license. No seed carries a real credential.

**Contents.** The fixed PRNG seed list, the mutation kinds, the per-target seed
corpus, and the per-target invariant ("never raises, never over-reads, always
terminates, returns a structured result") are documented in
[`fuzz_seeds.md`](fuzz_seeds.md). The corpus itself lives in `fuzz_tests.adb`
(the `*_Seeds` vectors); this directory records the campaign so any failure is
reproducible and can be minimized to a regression fixture added here.

| Field | Value |
|-------|-------|
| category | hostile |
| source | hand-authored from RFC 5321 / 5322 / 2045–2047 / 4954 + proxy RFCs |
| license | MIT (this repository) |
| input encoding | raw octets (bounded to `Max_Fuzz_Len = 2048`) |
| expected result | structured accept or bounded error; never an exception |
| strictness profile | both, per target |
| limits profile | default `Resource_Limits` |
| security classification | adversarial input; non-secret |
