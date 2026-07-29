# SMTP reply fuzz-corpus seeds

Byte-exact SMTP reply fragments used as deterministic mutation-fuzz seeds for
the streaming reply parser (`Smtplib.Protocol_Replies`) and the EHLO capability
parser (`Smtplib.Capabilities`). Every `.reply` file holds the raw octets a
server would put on the wire, CRLF line endings included.

**Provenance / license.** All seeds are hand-authored for this repository from
the grammars in RFC 5321 (SMTP), RFC 1870 (SIZE), RFC 4954 (AUTH), and
RFC 3463 (enhanced status). They contain no third-party or copyrighted content
and are released under the repository's MIT license.

| File | Shape | Expected parse |
|------|-------|----------------|
| `single_ok.reply` | one-line 250 | complete, code 250 |
| `ehlo_multiline.reply` | six-line EHLO 250 | complete; SIZE/PIPELINING/AUTH/STARTTLS/HELP capabilities |
| `enhanced_status.reply` | two-line 550 | complete; enhanced status 5.7.1 |
| `pipelined_two.reply` | 220 then 250 in one read | first parsed, second left unconsumed |
| `inconsistent_codes.reply` | 250- then 251 | strict reject / compatible warn |
| `incomplete_no_terminator.reply` | multiline missing final CRLF | incomplete on close |
| `hostile_bare_cr.reply` | bare CR inside a line | malformed (reply-bare-cr) |
| `hostile_bare_lf.reply` | bare LF line ending | malformed (reply-bare-lf) |
| `hostile_invalid_code.reply` | first digit 6 | malformed (reply-invalid-code) |
