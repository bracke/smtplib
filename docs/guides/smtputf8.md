# SMTPUTF8 guide

SMTPUTF8 (RFC 6531) lets an SMTP transaction carry internationalized email
addresses and UTF-8 header content natively, without RFC 2047 encoded words.

## The knob

`Configuration.Protocol_Policy.Smtputf8` (`Smtputf8_Mode`):

| Mode | Behaviour |
|------|-----------|
| `Utf8_Auto` | **Default** — announce SMTPUTF8 only when the message actually requires it. |
| `Utf8_Required` | Always request it; fail if the server does not advertise it. |
| `Utf8_Disabled` | Never request it. |

## When a message "requires" SMTPUTF8

The serialization plan reports the requirement (`Serialization.Requires_Smtputf8`
/ `Transactions.Requires_Smtputf8`). A message needs SMTPUTF8 when it carries
non-ASCII content that cannot be represented on a legacy transport — most
importantly a non-ASCII **address local part or domain**, or UTF-8 header text
under the `Native_Utf8` serialization profile.

## Interaction with the serialization profile

`Serialization_Profile` decides how non-ASCII **header text** (display names,
subjects) is emitted:

| Profile | Non-ASCII headers | Needs SMTPUTF8? |
|---------|-------------------|-----------------|
| `Strict_Traditional` | RFC 2047 encoded words; ASCII-only transport | No |
| `Modern_Compatible` (default) | encoded words; transport stays ASCII | No (for headers) |
| `Native_Utf8` | emitted verbatim as UTF-8 (RFC 6532) | **Yes** |
| `Preserve_Preencoded` | caller-provided encoding, emitted verbatim | Depends on content |

So under the default profile, an internationalized *display name* does **not**
force SMTPUTF8 — only an internationalized *address* (or the `Native_Utf8`
profile) does.

## Contradiction guards

`Configuration.Finalize` rejects `Utf8_Required` combined with HELO-only
operation (`Smtputf8_Required_Under_Helo_Only`) — SMTPUTF8 is an ESMTP
extension and cannot be requested without EHLO. If SMTPUTF8 is required but not
advertised at transaction time, preparation fails rather than silently dropping
international content.
