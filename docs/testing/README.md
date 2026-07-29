# Testing

Testing documentation lives here: how the AUnit suites are organized, the
fixture corpus under `smtplib_tests/tests/fixtures/` (smtp, addresses, headers,
mime, authentication, tls, proxies, hostile), generated artifacts under
`tests/generated/`, the fuzzing strategy for parsers, and how the release gate
`tools/check_smtplib --release` ties it together. Populated as suites land.
