# Third-party notices / Сторонние компоненты

This file accompanies `LICENSE` (MIT, including the MIT attribution for
`vezlin1/antigravity-bypass-russia`). It lists the other components and data
sources used by **antigravity-easy-patch** v1.5.7.

## Code / build dependencies

| Component | Version used | License | Where used |
|---|---|---|---|
| Python | 3.13 | PSF License Agreement | runtime (bundled by PyInstaller) |
| PyInstaller | 6.22.3 | GPLv2 **with bootloader exception** (allows distributing applications built with it, including proprietary ones) | build-time, bootloader in the exe |
| aioquic | 1.9.2 | BSD-3-Clause (copyright Jeremy Laine) | optional real DNS-over-QUIC (DoQ) support |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause (dual, as published by the project) | transitive dependency of aioquic, TLS |
| certifi | 2026.1.4 | MPL-2.0 | transitive certificate bundle (where applicable) |
| tkinter / Tcl-Tk | bundled with CPython | Tcl/Tk license | GUI |

The full license texts of the installed Python packages are in their
`dist-info/licenses` directories on the build machine; the corresponding
copyright/license metadata is preserved by PyInstaller in the `PYZ-00.pyz`
archive. No source code from these projects is copied into this repository.

## Reference data / DNS infrastructure

- Binary signature notes are original to this project.
- Parts of the geo-bypass endpoint lists, domain lists and NRPT notes are
  derived from **vezlin1/antigravity-bypass-russia** (MIT, Copyright (c) 2025
  vezlin1). Its full attribution is already included in `LICENSE`.
- Additional public resolver/host information came from open public sources
  (`dns.quic.best`, `geohide.ru`, `dns-ai.ru`, `proxy.lowik.watch`) and is used
  as reference data only. The patcher re-verifies every endpoint with a live
  TLS probe before using it. Those projects/services keep their own terms;
  no source code of theirs is vendored here.

## Built-in public SOCKS5 proxies

`agpatch/data.py` contains three **public, shared** proxy URLs with credentials
(`LowiK (US, LA)`, `LowiKLive (SG)`, `LowiK (NL)`). They are intentionally
embedded so the tool works out of the box; they are not private secrets. If you
publish a fork or consider those credentials private, rotate the passwords and
remove/replace the entries first. Custom proxies are always stored locally in
`%LOCALAPPDATA%\AntigravityEasyPatch\proxies.json` and are never committed.

## Trademarks

Google, Antigravity, Gemini and other names are trademarks of their respective
owners. This is an independent, unofficial tool and is not affiliated with or
endorsed by Google.

## Why the GitHub release may still be flagged

The Windows executables are unsigned (no Authenticode certificate is available).
SmartScreen/Defender can therefore show warnings or false positives even though
the sources are MIT-licensed and the binaries are byte-identical to the ones
built from this repository. See `docs/ANTIVIRUS_FP.md` for hashes and the ready
text to send to a false-positive portal. SHA-256 values are published in README
and in the release checksum file.
