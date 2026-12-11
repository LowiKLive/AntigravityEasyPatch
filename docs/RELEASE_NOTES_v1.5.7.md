# antigravity-easy-patch v1.5.7

Portable Windows patcher that removes the **client-side** Google Antigravity
regional gate ("Sorry, this account is ineligible to use Antigravity" /
"Location not supported"). One exe, no installer, no Google account embedded.
Full Russian/English UI, built-in SOCKS5 fallbacks, DNS bypass, auto-patch via
the "Antigravity (RF)" shortcut, Defender opt-in support, live light/dark theme.

**Repository:** https://github.com/LowiKLive/AntigravityEasyPatch
**Author:** LowiK — https://lowik.watch · https://t.me/LowiK_Live

## Download / Установка

1. Download `AntigravityEasyPatch-v1.5.7.exe` (GUI) or `agpatch-v1.5.7.exe`
   (console) from the assets below.
2. Run it. SmartScreen may warn about an unsigned app —
   "More info → Run anyway".
3. Click **Пропатчить / Patch**. The tool closes Antigravity if needed, makes a
   verified backup and patches `language_server.exe`.
4. Create the desktop/Start Menu shortcut to auto-patch every Antigravity
   update, then launch Antigravity and sign in with your own Google account.
5. In Russia without a VPN you can additionally use **Настроить DNS-обход**;
   with a normal VPN use **Режим VPN (отключить обходы)**.

Windows 10/11, x64. Antigravity 2.35.0–2.38.0 are supported (two binary gate
signature variants, v1 and v2).

## SHA-256

```
7e328fa3bb4a2e14072bbb79d5dd352b9e4e5f71d91ef2b74afdcf29d4985bf8  AntigravityEasyPatch-v1.5.7.exe  (16 668 755 bytes)
90a1c6ea2a9218bbcea2f750e834242843b8536aeb2496debbcce5e78f6313f7  agpatch-v1.5.7.exe               (16 672 906 bytes)
9dddf5c46db55b15350d34641049293b7abeecaf778cad60c2b50858a92dd3b7  launch-antigravity-rf.vbs        (5 776 bytes)
```

Verify with PowerShell: `Get-FileHash .\AntigravityEasyPatch-v1.5.7.exe -Algorithm SHA256`

## What changed (recent)

- **1.5.7:** Light/dark theme switch next to Language (System / Dark / Light),
  applied live and saved in `settings.json`; full ru/en strings for it.
- **1.5.6:** fixed `system_answers()` family in DNS tools; deduped imports.
- **1.5.5:** restored GUI proxy-import buttons; fixed `tools/test_dns.py`;
  hub import is SOCKS5-only; hosts/Defender/GUI/OneDrive minor fixes.
- **1.5.4:** import public SOCKS5 from proxy.lowik.watch (temporary entries +
  delete button); merged audit fixes (VBS fallback, hosts retry, DNS deadline,
  UAC stderr, idle timer, dead-code cleanup).
- **1.5.3:** support for Antigravity 2.38.0's moved gate signature (v2) while
  keeping all older versions (v1).
- DNS bypass list now: pereval.top, zapret.moe, fuckingspeedtest,
  commonnet.work, w.quic.best, Geodema, Semqka, Wlrus, Malw.link, DNS AI,
  MagicDNS; Geohide and Comss.one removed.
- Return codes: `0` success, `1` error, `2` warning/partial.

## Known limitations

- The binaries are **not Authenticode-signed** (no code-signing certificate).
  SmartScreen/Defender false positives are possible — see `docs/ANTIVIRUS_FP.md`.
- The patch removes the **client-side** region gate only. Your Google account
  still needs a valid Antigravity entitlement on Google's servers; a server
  response of `403 SUBSCRIPTION_REQUIRED` cannot be fixed by this tool.
- Built-in proxies are public shared demo endpoints; credentials are embedded
  by design and documented in `docs/THIRD_PARTY_NOTICES.md`.
- No Google account data is bundled or collected.

## License

MIT — see `LICENSE` (also contains the required MIT attribution for
`vezlin1/antigravity-bypass-russia`). Third-party notices:
`docs/THIRD_PARTY_NOTICES.md`.
