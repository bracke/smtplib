# DSN guide

Delivery Status Notifications (RFC 3461) let you ask the server to report on
delivery, and to carry an envelope id and original-recipient information back in
any bounce. DSN lives in `Smtplib.Envelopes`.

## Per-recipient notify conditions

`Dsn_Notify`: `Notify_Never`, `Notify_Success`, `Notify_Failure`,
`Notify_Delay`. Build a `Notification_Set` from a `Notify_Selection`:

```ada
--  Notify on failure and delay, but not success.
N := Env.Make_Notification ([Notify_Failure => True,
                             Notify_Delay   => True, others => False]);
```

`Notify_Never` is mutually exclusive with the others (it means "never notify").
An unspecified notification lets the server apply its default.

Per-recipient DSN options (`Recipient_Options`) also carry an
`Original_Recipient` (the `ORCPT` parameter, xtext-encoded) for forwarders that
need to preserve the intended recipient across rewriting.

## Envelope-wide options

`Envelope_Options` carries:

- an **`Envelope_Id`** (`ENVID`) — an opaque tracking id echoed in the DSN, xtext
  encoded on the wire;
- a **return-content** choice (`Return_Content_Option`): `Return_Headers` (headers
  only in the bounce) or `Return_Full` (the full message).

## Requiring DSN

Set `Require_Dsn => True` on `Configuration.Set_Transaction_Policy` to demand it.
Then choose the fallback when the server does not advertise DSN
(`Transaction_Policy.On_Missing_Dsn`, a `Dsn_Fallback`):

| Fallback | Behaviour |
|----------|-----------|
| `Fail_On_Missing_Dsn` | **Default** — preparation fails if DSN is unavailable. |
| `Omit_Dsn_With_Warning` | Drop the DSN parameters and warn `Dsn_Options_Omitted`. |

Requiring DSN while choosing the omit fallback is a configuration contradiction
(`Dsn_Required_But_Omitted`) and is rejected at `Finalize`.
