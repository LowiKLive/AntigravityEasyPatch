# Чек-лист релиза

1. Обновить `agpatch/__init__.py` (`__version__`) и оба
   `version_info_*.txt` (FileVersion/ProductVersion).
2. `py -3.13 -m compileall -q agpatch antigravity_easy_patch.py`.
3. Собрать оба exe:
   `py -3.13 -m PyInstaller --noconfirm --clean AntigravityEasyPatch.spec`
   и `py -3.13 -m PyInstaller --noconfirm --clean agpatch.spec`.
4. Скопировать в релизную папку под именами с версией.
5. **Обязательно** экспортировать актуальный VBS:
   `agpatch-vX.Y.Z.exe shortcut --export-vbs <release-dir>`.
   Проверить: UTF-16 LE BOM, `CRCRLF=0`, цель — новый exe, аргумент
   `check-run`. В ярлыке не должно быть `//B` (он подавляет MsgBox при
   карантине); используется `wscript.exe //Nologo <vbs>`.
6. Проверить version-resource:
   `(Get-Item .\AntigravityEasyPatch-vX.Y.Z.exe).VersionInfo`.
7. Запустить `--version`, `status`, `apply --force`, `check-run` (с живыми и
   мёртвыми пинами), `proxy-test`, `dns-test`, `diagnostics`, GUI.
   Отдельно проверить Defender:
   - `defender-status` (папка/файлы, Tamper Protection);
   - `defender-exclude --dry-run`;
   - на временной папке с фиктивным `AntigravityEasyPatch-vX.Y.Z.exe`:
     `defender-exclude --folder <temp>` → `defender-status --folder <temp>` →
     `defender-exclude --folder <temp> --remove`;
   - авто-исключение: `AGPATCH_NO_DEFENDER_AUTO` не задан, запустить GUI из
     релизной папки, подтвердить UAC, проверить `defender.json`/`defender.log`;
   - `check-run --no-defender` не должен трогать исключения.
8. Проверить Defender на копии в Temp:
   `MpCmdRun.exe -Scan -ScanType 3 -File <copy> -DisableRemediation`.
   При детекте — отправить FP по `docs/ANTIVIRUS_FP.md`, не публиковать
   релиз до ответа.
9. Записать размеры и SHA-256 в README/release notes.
10. `git add -A && git commit`; дерево должно быть чистым.


## Релиз 1.5 (выполнен)

- GUI exe: AntigravityEasyPatch-v1.5.exe, 16 635 779 B, SHA-256 D80FC745DADCF04AC74C0E2B8E6E18C6A6BA57615B099C19FD49E9E7BA65BF80
- CLI exe: gpatch-v1.5.exe, 16 639 585 B, SHA-256 AEA65C7886FB79C54E4E22BA7FFF1ED2A9D98DA0158605897298DD044F5C35FD
- VBS: launch-antigravity-rf.vbs, 4932 B.
- Полный ru/en перевод: 402 записи в gpatch/phrases.py, 367 tr() вызовов.

## Релиз 1.5.1

- GUI exe: `AntigravityEasyPatch-v1.5.1.exe`, 16 658 412 B, SHA-256 `A578D43A0AEE997BA2313CFAD81C50589EAE1763EACAD770A6768D119B8A9D66`
- CLI exe: `agpatch-v1.5.1.exe`, 16 660 568 B, SHA-256 `49336B8E395DECB4D96B74670B89708C5CFEE394C7B907528413E64EE45D9566`
- VBS: `launch-antigravity-rf.vbs`, 4932 B.
- Проверено с выключенным VPN (RU + zapret): dns-test --quick 16.6 с, полный 276 с, dns-apply/rollback, check-run, vpn-only.

## Релиз 1.5.2

- GUI exe: `AntigravityEasyPatch-v1.5.2.exe`, 16 658 518 B, SHA-256 `3ADF0A9D58943C622AABEDDF96F8167D01D92245BA2E0CC9331414DE6BFC4BBA`
- CLI exe: `agpatch-v1.5.2.exe`, 16 662 838 B, SHA-256 `1FFAECD8FAA5248FD520F699C33C96CC84B437A67843C48F5E4071C83CFF9BC4`
- VBS: `launch-antigravity-rf.vbs`, 4932 B.
- Проверено с выключенным VPN (RU): dns-test --quick 25.5 с, dns-apply --dry-run, рабочие обходы pereval.top / zapret.moe / commonnet.work / fuckingspeedtest / MagicDNS.

## Релиз 1.5.3

- GUI exe: `AntigravityEasyPatch-v1.5.3.exe`, 16 659 970 B, SHA-256 `A90B106575B78F5873A798344BC58638BC28E92B0966A07C26935B4BACE453BB`
- CLI exe: `agpatch-v1.5.3.exe`, 16 664 054 B, SHA-256 `7B75CAD8ED0B471AA3D7BB17F5FAA7CD753D5EF4DA5929EF7B3D2ED56D021C07`
- VBS: `launch-antigravity-rf.vbs`, 4932 B.
- Проверено: patch v1 (2.35.0–2.37.0) и v2 (2.38.0); живая установка 2.38.0 пропатчена, check-run rc 0.

## Релиз 1.5.4

- GUI exe: `AntigravityEasyPatch-v1.5.4.exe`, 16 664 230 B, SHA-256 `5E7B2CF8EC27ACEADD869BB6405E3F92A55499F59F55D20D47122CADD31670A7`
- CLI exe: `agpatch-v1.5.4.exe`, 16 667 800 B, SHA-256 `0D03819F4AF5471B473B10C8BE5A69069A96C1EB5716E1B05B89B33E7B2C95B7`
- VBS: `launch-antigravity-rf.vbs`, 5776 B.
- Проверено с выключенным VPN: dns-test --quick 20.7 с, proxy-import/remove-temp работают, `python -m agpatch.cli --version` → 1.5.4.

## Релиз 1.5.5

- GUI exe: `AntigravityEasyPatch-v1.5.5.exe`, 16 664 746 B, SHA-256 `26DB5444E290FC6C14F48BB983915FDB39A2B3629E7D91BAEF8682FA4DF053EC`
- CLI exe: `agpatch-v1.5.5.exe`, 16 669 073 B, SHA-256 `283F68740B22AED2D9634654A0C8A354E4B533143F173C1C3303D31984B520F4`
- VBS: `launch-antigravity-rf.vbs`, 5776 B.
- Проверено с выключенным VPN: tools/test_dns.py работает, proxy-import/remove-temp в exe работают, GUI запускается.

## Релиз 1.5.6

- GUI exe: `AntigravityEasyPatch-v1.5.6.exe`, 16 663 811 B, SHA-256 `1B57B908A95A7F9EA155D8365C93905F6CB2AA168C72F17FFCAE79CEFE11D81A`
- CLI exe: `agpatch-v1.5.6.exe`, 16 669 658 B, SHA-256 `4BDD925E42F5F8DB79B36277533A475B5C265F7ABACC5FBE4C61DBB770D9AC97`
- VBS: `launch-antigravity-rf.vbs`, 5776 B.
- Проверено: tools/test_dns.py показывает корректные нативные IP, --version → 1.5.6.

## Релиз 1.5.7

- GUI exe: `AntigravityEasyPatch-v1.5.7.exe`, 16 668 755 B, SHA-256 `7E328FA3BB4A2E14072BBB79D5DD352B9E4E5F71D91EF2B74AFDCF29D4985BF8`
- CLI exe: `agpatch-v1.5.7.exe`, 16 672 906 B, SHA-256 `90A1C6EA2A9218BBCEA2F750E834242843B8536AEB2496DEBBCCE5E78F6313F7`
- VBS: `launch-antigravity-rf.vbs`, 5776 B.
- Проверено: темы применены программно (меню, лог, диалоги), язык/тема вместе переключаются, --version → 1.5.7.

## Релиз 1.5.8

- GUI exe: `AntigravityEasyPatch-v1.5.8.exe`, 16 690 371 B, SHA-256 `D4030C6E4FA78A8C0B56DB74A9E886D11711C3CAD7DB439C94D33BA50947CEBA`
- CLI exe: `agpatch-v1.5.8.exe`, 16 695 056 B, SHA-256 `0EDDFA384EDD5010748453156F4AEE15B02083A73ECE0A891A8B63C9FDC6EF26`
- VBS: `launch-antigravity-rf.vbs`, 5776 B (без изменений).
- Проверено: --version → 1.5.8; compat-status/import на бэкапе 2.38.0; автоподмена на тестовой копии 2.40 → compat-patched; сборка без подписи, хеши сверены с ассетами.
- В релизных заметках: контур кнопок + фича совместимости 2.40+ (подмена ядра на 2.38).
