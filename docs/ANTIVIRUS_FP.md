# Ложное срабатывание антивируса: материалы для проверки и отправки

## Что произошло

26.11.2026 Windows Defender изолировал оконную onefile-сборку
`AntigravityEasyPatch-v1.5.exe` (и её копию в `dist\`) с вердиктом
`Trojan:Win32/Bearfoos.B!ml`, ThreatID `2147731849`, severity 5.
Консольная сборка `agpatch-v1.5.exe` не детектировалась. Все сборки были
`NotSigned`, маркеров UPX в бинарях не было.

Это характерный ложноположительный результат ML-эвристики: неподписанный
PyInstaller `--onefile` без консоли распаковывается в `%TEMP%\_MEI…` и
запускает оттуда код, а программа по поведению патчит `language_server.exe`,
правит `hosts` и поднимает локальный SOCKS5. Конкретной сигнатуры (`!ml`)
нет, соседняя консольная сборка той же кодовой базы чистая.

## Что изменено в 1.5

- `upx=False` в `AntigravityEasyPatch.spec` и `agpatch.spec`;
- встроен Windows version-resource: CompanyName `LowiK`, ProductName
  `Antigravity Easy Patch`, FileVersion `1.5.0`;
- SHA-256 публикуются в README и release notes;
- VBS-лаунчер при карантине ожидаемого exe пишет в `shortcut.log` и один раз
  показывает предупреждение;
- добавлено автоматическое исключение папки патчера в Microsoft Defender:
  `check-run`, GUI и `run` определяют папку запущенного exe и добавляют её в
  `ExclusionPath` через `Add-MpPreference` (UAC при необходимости). В широких
  папках (`Desktop`, `Downloads`, профиль, `%TEMP%`, корень диска) исключаются
  только файлы патчера, а не вся папка. Результат кэшируется в
  `defender.json`, действия пишутся в `defender.log`; отключается через
  `AGPATCH_NO_DEFENDER_AUTO=1` или `check-run --no-defender`;
- подготовлен этот текст для Microsoft WDSI.

Ручные команды: `defender-status`, `defender-exclude`,
`defender-exclude --remove`, `defender-exclude --dry-run`. Если Tamper
Protection или сторонний антивирус блокирует изменение, добавьте папку
вручную через Windows Security → Virus & threat protection → Manage settings
→ Exclusions.

Authenticode-подпись не добавлена: нужен личный code-signing сертификат.

## SHA-256 v1.5

Заполняется после сборки (см. README):

```
AntigravityEasyPatch-v1.5.exe  672F2BB0287B756B1341EEC3BC6F68C9119378277548238C6B9581853D6A7B9A
agpatch-v1.5.exe               455E74DEDE272E7D6390E492E974FDE2F70AD823CEA291C3994B1A8FA98BDC46
```

Проверка в PowerShell:

```powershell
Get-FileHash .\AntigravityEasyPatch-v1.5.exe -Algorithm SHA256
Get-FileHash .\agpatch-v1.5.exe -Algorithm SHA256
```

## Текст для Microsoft WDSI

Подача: <https://www.microsoft.com/en-us/wdsi/filesubmission> →
«I believe this file is incorrectly detected (false positive)».

```text
Submission type: Incorrectly detected file (false positive)
Product: Microsoft Defender Antivirus
Detection name: Trojan:Win32/Bearfoos.B!ml
Files:
  AntigravityEasyPatch-v1.5.exe (SHA-256: 672F2BB0287B756B1341EEC3BC6F68C9119378277548238C6B9581853D6A7B9A)
  agpatch-v1.5.exe (SHA-256: 455E74DEDE272E7D6390E492E974FDE2F70AD823CEA291C3994B1A8FA98BDC46)

Description:
Antigravity Easy Patch is an open-source utility that removes a regional
eligibility check from Google Antigravity's language_server.exe, optionally
pins Google AI domains in the Windows hosts file, and starts a local SOCKS5
bridge for the app. It does not download or execute third-party payloads,
does not persist in autostart, and does not touch browser credentials.

The windowed build is an unsigned PyInstaller onefile executable, which is
why the ML heuristic (Bearfoos.B!ml) flags it: the bootloader extracts its
own bundled Python runtime to %TEMP%\_MEI* and runs from there. The console
build from the same source is not detected. Version 1.5 disables UPX and
embeds a version resource (CompanyName LowiK, ProductName Antigravity Easy
Patch, FileVersion 1.5.0).

Please re-check the attached files and remove the false-positive detection.
Source code: <repository URL>
```

## Если файл уже изолирован

1. Windows Security → Virus & threat protection → Protection history.
2. Найдите запись `Trojan:Win32/Bearfoos.B!ml` → Actions → **Restore**,
   затем **Allow on device**.
3. Выполните `agpatch-v1.5.exe defender-exclude` (или нажмите
   «Defender: исключить папку» в GUI), чтобы добавить папку релиза в
   исключения; при отмене UAC добавьте её вручную. Для проверки:
   `defender-status`.
4. Для проверки без карантина (копия в Temp):

```powershell
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File "$env:TEMP\agpatch-fp-check.exe" -DisableRemediation
```

`-DisableRemediation` не даёт Defender удалить файл, но показывает вердикт.


## Хеши релиза 1.5

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.exe` | 16 635 779 | `D80FC745DADCF04AC74C0E2B8E6E18C6A6BA57615B099C19FD49E9E7BA65BF80` |
| `agpatch-v1.5.exe` | 16 639 585 | `AEA65C7886FB79C54E4E22BA7FFF1ED2A9D98DA0158605897298DD044F5C35FD` |

VBS: `launch-antigravity-rf.vbs`, 4932 байт, UTF-16 LE, без CRLF-артефактов.


## Хеши релиза 1.5.1

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.1.exe` | 16 658 412 | `A578D43A0AEE997BA2313CFAD81C50589EAE1763EACAD770A6768D119B8A9D66` |
| `agpatch-v1.5.1.exe` | 16 660 568 | `49336B8E395DECB4D96B74670B89708C5CFEE394C7B907528413E64EE45D9566` |

Изменения 1.5.1: сквозной таймаут DNS-теста, повтор записи hosts при transient
`PermissionError`.


## Хеши релиза 1.5.2

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.2.exe` | 16 658 518 | `3ADF0A9D58943C622AABEDDF96F8167D01D92245BA2E0CC9331414DE6BFC4BBA` |
| `agpatch-v1.5.2.exe` | 16 662 838 | `1FFAECD8FAA5248FD520F699C33C96CC84B437A67843C48F5E4071C83CFF9BC4` |

Изменения: новый список DNS-обходов (fuckingspeedtest №3, commonnet.work №4,
удалены geohide/Comss, добавлен MagicDNS), общий дедлайн dns-test, исправления
Defender-маркера и предупреждения vpn-only.


## Хеши релиза 1.5.3

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.3.exe` | 16 659 970 | `A90B106575B78F5873A798344BC58638BC28E92B0966A07C26935B4BACE453BB` |
| `agpatch-v1.5.3.exe` | 16 664 054 | `7B75CAD8ED0B471AA3D7BB17F5FAA7CD753D5EF4DA5929EF7B3D2ED56D021C07` |

Изменение: второй вариант бинарной сигнатуры для Antigravity 2.38.0 при
сохранении совместимости со всеми предыдущими версиями.


## Хеши релиза 1.5.4

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.4.exe` | 16 664 230 | `5E7B2CF8EC27ACEADD869BB6405E3F92A55499F59F55D20D47122CADD31670A7` |
| `agpatch-v1.5.4.exe` | 16 667 800 | `0D03819F4AF5471B473B10C8BE5A69069A96C1EB5716E1B05B89B33E7B2C95B7` |

VBS: `launch-antigravity-rf.vbs`, 5776 B — fallback теперь сканирует папку VBS и папку экспорта.

Изменения: импорт SOCKS5 с proxy.lowik.watch (временные записи + кнопка удаления),
исправления по объединённому аудиту (CLI __main__, hosts retry, VBS fallback,
GUI-таймеры, dns-дедлайн, Defender stderr, proxybridge idle/pid, мёртвый код).


## Хеши релиза 1.5.5

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.5.exe` | 16 664 746 | `26DB5444E290FC6C14F48BB983915FDB39A2B3629E7D91BAEF8682FA4DF053EC` |
| `agpatch-v1.5.5.exe` | 16 669 073 | `283F68740B22AED2D9634654A0C8A354E4B533143F173C1C3303D31984B520F4` |

Изменения: восстановлены GUI-кнопки импорта (в 1.5.4 были только в README/i18n),
починен tools/test_dns.py, импорт хаба ограничен SOCKS5, исправлены мелкие баги
(write_hosts под -O, stale error-файл Defender, OneDrive Desktop, after()-колбэки).


## Хеши релиза 1.5.6

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.6.exe` | 16 663 811 | `1B57B908A95A7F9EA155D8365C93905F6CB2AA168C72F17FFCAE79CEFE11D81A` |
| `agpatch-v1.5.6.exe` | 16 669 658 | `4BDD925E42F5F8DB79B36277533A475B5C265F7ABACC5FBE4C61DBB770D9AC97` |

Изменение: только инструменты/косметика (system_answers в tools, дубли импортов, отступ в gui.py).


## Хеши релиза 1.5.7

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.7.exe` | 16 668 755 | `7E328FA3BB4A2E14072BBB79D5DD352B9E4E5F71D91EF2B74AFDCF29D4985BF8` |
| `agpatch-v1.5.7.exe` | 16 672 906 | `90A1C6EA2A9218BBCEA2F750E834242843B8536AEB2496DEBBCCE5E78F6313F7` |

Изменение: GUI-меню темы (системная/тёмная/светлая) с живым применением и сохранением в settings.json.

## Хеши релиза 1.5.8

| Файл | Размер | SHA-256 |
|---|---:|---|
| `AntigravityEasyPatch-v1.5.8.exe` | 16 690 371 | `D4030C6E4FA78A8C0B56DB74A9E886D11711C3CAD7DB439C94D33BA50947CEBA` |
| `agpatch-v1.5.8.exe` | 16 695 056 | `0EDDFA384EDD5010748453156F4AEE15B02083A73ECE0A891A8B63C9FDC6EF26` |

Изменение: контур у кнопок в обеих темах + фича совместимости с Antigravity 2.40+ (подмена ядра на 2.38.0). exe остаются неподписанными (сертификата нет).
