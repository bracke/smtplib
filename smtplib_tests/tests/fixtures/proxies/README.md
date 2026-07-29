# Proxy negotiation fixtures

Reference vectors for the HTTP CONNECT and SOCKS5 tunnel negotiators
(`Smtplib.Proxies`). The AUnit suites build these sequences inline through the
scripted connection; the files here are the human-readable reference vectors and
the seeds a future real-backend conformance test can replay.

## HTTP CONNECT

- `http_connect_200.http` — a positive (2xx) response that establishes the tunnel.
- `http_connect_403.http` — a non-2xx response that is refused.

A CONNECT request the negotiator emits (credentials shown only to document the
Basic header; never appears in any error):

```
CONNECT mail.example.com:587 HTTP/1.1
Host: mail.example.com:587
Proxy-Authorization: Basic <base64(user:pass)>

```

## SOCKS5 (bytes shown as hex)

No-auth CONNECT to an IPv4 target, established:

```
client greeting   : 05 01 00
server method sel  : 05 00
client CONNECT     : 05 01 00 01 CB 00 71 05 00 19        (203.0.113.5:25)
server reply (ok)  : 05 00 00 01 7F 00 00 01 00 19
```

Username/password sub-negotiation (RFC 1929), then CONNECT:

```
client greeting   : 05 02 00 02
server method sel  : 05 02
client auth        : 01 <ulen> <user> <plen> <pass>
server auth status : 01 00                                 (00 = success)
```

A domain target is sent with ATYP=03 (`05 01 00 03 <len> <domain> <port>`) only
under `Proxy_Dns`; under `Local_Dns` a domain target is a configuration error and
the caller must resolve it to an IP first. A non-zero reply code, a version byte
other than 05, or an over-length reply is refused.
