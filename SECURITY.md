# Security policy

## Secure defaults

`smtplib` is built to be safe by default. Normal constructors and convenience
APIs enable TLS peer verification and TLS hostname verification, prefer strong
authentication mechanisms, and treat all server- and network-supplied data as
untrusted. Downgrades and legacy compatibility behaviours are opt-in and
explicit, never silent.

## Reporting a vulnerability

Please report suspected security issues privately to **bent@bracke.dk**. Include
enough detail to reproduce the problem. Do not open a public issue for an
undisclosed vulnerability. You will receive an acknowledgement, and a fix or
mitigation will be coordinated before any public disclosure.
