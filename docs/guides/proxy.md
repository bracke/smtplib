# Proxy guide

`smtplib` can tunnel an SMTP connection through an HTTP CONNECT or SOCKS5 proxy.
Proxying lives in `Smtplib.Proxies`; the negotiators are bounded tunnel
negotiators, not general HTTP/SOCKS clients.

## Configure a proxy

```ada
S := Proxies.Make_Proxy_Settings (Kind => Proxies.Http_Connect,   -- or Socks5
                                  Host => "proxy.internal",
                                  Port => 3128, ...);
Cfg.Set_Proxy (Bld, S);
```

`Proxy_Kind`: `No_Proxy`, `Http_Connect`, `Socks5`. When present, the proxy is
negotiated in `Phase_Proxy`, before TLS.

## DNS: local vs. at the proxy

`Dns_Mode` controls where the destination name is resolved:

- `Local_Dns` — resolve locally, tunnel to the resolved address;
- `Proxy_Dns` — hand the destination name to the proxy and let it resolve
  (avoids a local DNS leak, and works when the target is only reachable from the
  proxy's network).

## Credentials are private and never logged

Proxy credentials (`Username_Password`) are held privately in `Proxy_Settings`.
There is **no accessor that returns the username or password text** — only
`Has_Credentials`. Every structured error the CONNECT and SOCKS5 negotiators
produce is credential-free: no message key, context, or argument carries the
username or password (invariant PROXY-001). Credentials reach only the wire (an
HTTP Basic header or the RFC 1929 SOCKS5 sub-negotiation), never a diagnostic —
a redacted proxy failure is always safe to log.

## HTTP Basic over cleartext needs an explicit opt-in

The HTTP CONNECT negotiator **refuses** to send HTTP Basic credentials over an
unencrypted proxy connection unless you explicitly opt in
(`Allow_Basic_Over_Cleartext`). Without the opt-in, a `Username_Password`
configuration over a plaintext proxy transport is refused with a
`Tunnel_Policy_Refused` / `Permission_Denied` error **before any bytes are
written**, so a reusable secret is never sent in the clear by default (invariant
PROXY-002). The opt-in records the `Proxy_Basic_Over_Cleartext` unsafe choice,
surfaced as a warning.

## Bounded parsing

The negotiators parse exactly one bounded reply (a single HTTP status line and
header block for CONNECT, or one bounded SOCKS5 reply) and reject malformed,
rejected, or over-length replies — they are not a foothold for a hostile proxy
to feed unbounded data.
