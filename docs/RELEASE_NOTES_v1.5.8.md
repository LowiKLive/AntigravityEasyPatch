# antigravity-easy-patch v1.5.8

Portable Windows patcher that removes the **client-side** Google Antigravity
regional gate. One exe, no installer, no Google account embedded.
Full Russian/English UI, built-in SOCKS5 fallbacks, DNS bypass, auto-patch via
the "Antigravity (RF)" shortcut, Defender opt-in support, live light/dark theme.

**Repository:** https://github.com/LowiKLive/AntigravityEasyPatch
**Author:** LowiK — https://lowik.watch — https://t.me/LowiK_Live

## What's new / Что нового

- **RU:** Добавлен контур у кнопок в обеих темах — светлой и тёмной — чтобы
  границы элементов были лучше видны и интерфейсом было удобнее пользоваться.
- **RU:** Добавлена фича совместимости с Antigravity 2.40+: если Google убрал
  клиентский гейт и сигнатура не находится, патчер автоматически подменяет
  `language_server.exe` на сохранённую версию 2.38.0 и патчит её. Ярлык
  «Antigravity (RF)» восстанавливает рабочее ядро после каждого обновления.
- **EN:** Added a subtle outline around buttons in both light and dark themes.
- **EN:** Added a compatibility feature for Antigravity 2.40+: when the client
  gate is gone and no signature is found, the patcher automatically swaps
  `language_server.exe` for a saved 2.38.0 core and patches it. The
  «Antigravity (RF)» shortcut restores the working core after every update.

## ⚠️ Do not update Antigravity / Не обновляйте Antigravity

- **RU:** Лучше **не обновляться до 2.40.0 и новее без необходимости**: Google
  убрал из бинарника клиентский гейт, поэтому `apply` на «свежем» ядре
  возвращает `unsupported` (код 1), а статус показывает `unknown`. Начиная с
  1.5.8 патчер сам подменяет такое ядро на сохранённое 2.38.0 и патчит его —
  **но только при запуске через ярлык «Antigravity (RF)» / `check-run`**.
  Если запускать `Antigravity.exe` двойным кликом, подмена не произойдёт.
- **EN:** Prefer **not to update to 2.40.0 or newer unless necessary**: Google
  removed the client-side gate, so `apply` on the new core returns
  `unsupported` (exit 1) and the status reads `unknown`. Since 1.5.8 the
  patcher swaps such a core for a saved 2.38.0 one and patches it — **only when
  launched through the «Antigravity (RF)» shortcut / `check-run`**. A direct
  double-click on `Antigravity.exe` skips the swap.

## Download / Скачивание

1. Download `AntigravityEasyPatch-v1.5.8.exe` (GUI) or `agpatch-v1.5.8.exe`
   (console) from the assets below.
2. Run it. SmartScreen may warn about an unsigned app —
   "More info → Run anyway". The binaries are **not Authenticode-signed**
   (no code-signing certificate); see `docs/ANTIVIRUS_FP.md`.
3. Click **Пропатчить / Patch**. The tool closes Antigravity if needed, makes a
   verified backup and patches `language_server.exe`.
4. Create the desktop/Start Menu shortcut to auto-patch every Antigravity
   update, then launch Antigravity and sign in with your own Google account.
5. In Russia without a VPN you can additionally use the DNS bypass; with a
   normal VPN use VPN-only mode (DNS rollback + proxy bridge stop).

Windows 10/11, x64. Antigravity 2.35.0–2.38.0 are supported (v1 and v2 binary
gate signature variants); 2.40+ works through the compatibility core.

## Включение совместимости с 2.40+ / Enabling 2.40+ compatibility

Ядро 2.38.0 **не встроено** в exe (файл ~220 MB). Его нужно один раз
импортировать из уже существующего бэкапа:

1. Найдите бэкап `language_server.exe.orig` в
   `%LOCALAPPDATA%\AntigravityEasyPatch\backups\<hash>\` — в `meta.json`
   должна быть версия `2.38.0`. Такой бэкап создаётся патчером, если вы
   патчили 2.38.0.
2. Нажмите в GUI **«Импорт ядра 2.38…»** и выберите этот файл, либо
   выполните `agpatch compat-import "путь\language_server.exe.orig"`.
3. Проверьте: `agpatch compat-status` — статус должен быть `ГОТОВО`.
4. Запускайте Antigravity через ярлык «Antigravity (RF)» (`check-run`).
   Если при обновлении появится неподдерживаемое ядро, патчер подменит его
   на 2.38.0 и запатчит автоматически.

Файл проверяется по SHA-256 и по сигнатуре гейта; при повреждении импорт
нужно повторить. Резервная копия текущего ядра создаётся перед каждой
подменой, откат доступен командой `agpatch rollback`.

EN: The 2.38.0 core is **not bundled** (~220 MB). Import it once from an
existing patcher backup (a `language_server.exe.orig` whose `meta.json` says
`2.38.0`) using the GUI button or `agpatch compat-import`. Then check with
`agpatch compat-status` and always launch through the «Antigravity (RF)»
shortcut. Each import is verified by SHA-256 and gate signature; the current
core is backed up before every swap.

## SHA-256

```
d4030c6e4fa78a8c0b56db74a9e886d11711c3cad7db439c94d33ba50947ceba  AntigravityEasyPatch-v1.5.8.exe  (16 690 371 bytes)
0eddfa384edd5010748453156f4aee15b02083a73ece0a891a8b63c9fdc6ef26  agpatch-v1.5.8.exe               (16 695 056 bytes)
9dddf5c46db55b15350d34641049293b7abeecaf778cad60c2b50858a92dd3b7  launch-antigravity-rf.vbs        (5 776 bytes)
```

Also available as `SHA256SUMS-v1.5.8.txt`. Verify with PowerShell:
`Get-FileHash .\AntigravityEasyPatch-v1.5.8.exe -Algorithm SHA256`

## Known limitations / Ограничения

- The binaries are **not Authenticode-signed**. SmartScreen/Defender false
  positives are possible — see `docs/ANTIVIRUS_FP.md`.
- The patch removes the **client-side** region gate only. Your Google account
  still needs a valid Antigravity entitlement on Google's servers; a server
  response of `SUBSCRIPTION_REQUIRED` / `not eligible in your location`
  cannot be fixed by this tool.
- Built-in proxies are public shared demo endpoints; credentials are embedded
  by design and documented in `docs/THIRD_PARTY_NOTICES.md`.
- No Google account data is bundled or collected.

## License

MIT — see `LICENSE` (also contains the required MIT attribution for
`vezlin1/antigravity-bypass-russia`). Third-party notices:
`docs/THIRD_PARTY_NOTICES.md`.
