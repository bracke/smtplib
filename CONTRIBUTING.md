# Contributing to smtplib

## Ada-only tooling

Every piece of project tooling — tests, release gates, verification, packaging,
and documentation builders — is implemented in Ada and invoked through Alire and
`project_tools`. Do not add shell scripts, Python, Make, Perl, Ruby, Node,
PowerShell, or batch scripts. New tooling belongs in a child crate under
`tools/` (or a test crate), built and run via `alr`.

## Conventions

- Language: Ada 2022. Build system: Alire only. Tests: AUnit.
- Coding style: Ada Style Guide; maximum source line length 120 characters.
- Public API documentation: GNATdoc comments, with `@param` / `@return` where
  applicable.
- Ordinary failures are values (explicit result types), never exceptions.
- The build must be warning-free.

## Before submitting

Run the release gate and make sure it is green:

```sh
cd tools/check_smtplib && alr build && ./bin/check_smtplib --release
```
