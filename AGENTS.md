# Agent instructions — smtplib

Production-grade Ada 2022 SMTP client and MIME message library.

This crate pins its GNAT toolchain via Alire (`gnat_native = "=15.2.1"`). Build and test with `alr`, not
system GNAT / GPRBuild / GNATprove / GNATdoc tools on `PATH` — `alr exec -- gnatls --version` must report the pinned GNAT.

```sh
alr build
cd tools/check_smtplib && alr build && ./bin/check_smtplib --release   # release gate
```
