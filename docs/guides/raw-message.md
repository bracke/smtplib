# Raw-message guide

Sometimes you already have a fully-serialized RFC 5322 message (from a template
engine, an archive, a signing step, or another system) and want to submit it
without going through the message/MIME builder. The transport layer supports
this directly.

## Submit a raw source with an explicit envelope

```ada
Sub.Submit (Config     => Cfg.Value (CR),
            Recipients => My_Envelope,     -- you supply the routing identity
            Plan       => My_Plan,         -- a serialization plan for the source
            Source     => Raw_Source,      -- a Content_Source of RFC 5322 octets
            Context    => Ctx,
            Result     => Result);
```

Because there is no message value to derive from, you **must** supply the
[envelope](../concepts/envelope-versus-message.md) explicitly — the transport
does not parse your bytes to guess recipients.

## The bytes are trusted input

`smtplib` does not re-parse or re-validate a raw serialized message. That means
**you are responsible** for its correctness: valid header syntax, no header/body
injection, canonical CRLF line endings, and a well-formed structure. To make
this responsibility explicit and traceable, declare it:

```ada
Cfg.Declare_Raw_Message_Trusted (Bld, Unsafe.Declare_Trusted_Raw_Message);
```

This records the `Trusted_Raw_Message` unsafe choice, which surfaces as a
warning on the configuration and every submission result — a permanent trace
that unvalidated content was submitted. See the
[threat model](../security/threat-model.md) (content substitution / injection).

## Line endings

If your raw source already uses CRLF (the normal case for a serialized
message), keep the transaction policy's `Line_Endings => Content_Is_Crlf`. If it
uses bare LF, set `Normalize_Crlf` so the DATA engine converts while
dot-stuffing. BDAT/binary transfer requires exact bytes and does not normalize.

## Retry safety

A raw `Content_Source` is retry-eligible only if it declares itself
**repeatable** (`Reopenable` or `Random_Access`). A single-use raw stream cannot
back an automatic retry unless spooling is permitted so it can be sealed first —
see [retry and duplicate risk](retry-and-duplicate-risk.md) and
[streaming and spooling](streaming-and-spooling.md).
