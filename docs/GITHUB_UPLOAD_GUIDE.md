# Загрузка проекта на GitHub через браузер (пошагово)

Репозиторий: `LowiKLive/AntigravityEasyPatch` (Public).
Локальные папки:
- исходники: `C:\Users\LowiK\Documents\antigravity-easy-patch`
- готовые файлы релиза: `C:\Users\LowiK\Documents\antigravity-easy-patch-releases`

## 1. Создание репозитория (форма GitHub)

| Поле | Значение |
|---|---|
| Owner / name | `LowiKLive / AntigravityEasyPatch` |
| Description | `Портативный патчер региональной блокировки Google Antigravity для Windows: один exe, патч ядра, DNS-обход, встроенные SOCKS5, автопатч через ярлык, полный ru/en, светлая/тёмная тема. MIT.` |
| Visibility | Public |
| Add README | **Off** |
| Add .gitignore | **No .gitignore** |
| Add license | **No license** (в репозитории уже лежит свой `LICENSE` с MIT + атрибуцией vezlin1 — выбор MIT создаст конфликт) |

## 2. Загрузка исходников: `Add file → Upload files`

Перетащи **в корень** репозитория ТОЛЬКО следующие элементы.

### Папки (но без `__pycache__` внутри!)

**`agpatch\`** — 18 файлов:
`__init__.py`, `cli.py`, `compat.py`, `core.py`, `data.py`, `defender.py`, `dnsstore.py`,
`dnstest.py`, `gui.py`, `i18n.py`, `netcfg.py`, `phrases.py`, `proxies.py`,
`proxybridge.py`, `region.py`, `settings.py`, `shortcut.py`, `winps.py`.

**`docs\`** — 8 файлов:
`ANTIVIRUS_FP.md`, `DNS_REFERENCE.md`, `RELEASE_CHECKLIST.md`,
`RELEASE_NOTES_v1.5.7.md`, `RELEASE_NOTES_v1.5.8.md`, `THIRD_PARTY_NOTICES.md`,
`GITHUB_UPLOAD_GUIDE.md`, `SIGNING.md`.

**`tools\`** — 13 файлов:
`check_socks.py`, `check_zapret.py`, `compare_zapret.py`, `dns-matrix.json`,
`dns-report.json`, `egress_zapret.py`, `matrix_dns.py`, `probe_proxies.py`,
`probe_zapret_node.py`, `region_compare.py`, `test_bridge_detached.py`,
`test_dns.py`, `zapret_domains.py`.

> В папках `agpatch` и `tools` есть скрытые служебные папки `__pycache__` — их НЕ загружай. Проще зайти в каждую папку и выделить только перечисленные файлы, а не перетаскивать всю папку целиком. Если перетащил целиком — удали `__pycache__` через веб-интерфейс после загрузки.

### Файлы из корня локальной папки

`.gitignore`, `LICENSE`, `README.md`, `requirements.txt`,
`antigravity_easy_patch.py`, `AntigravityEasyPatch.spec`, `agpatch.spec`,
`version_info_cli.txt`, `version_info_gui.txt`.

`.gitignore` — скрытый файл; в Проводнике включи «Вид → Показывать → Скрытые элементы». Если не перетащился — создай его вручную через `Add file → Create new file` с содержимым:

```
build/
dist/
__pycache__/
*.pyc
*.spec.bak
*.exe
```

### ЧЕГО НЕ загружать

`build\`, `dist\`, `__pycache__\` (включая вложенные), все `*.exe`, папку `.git\`, любые VBS, временные файлы.

Commit message: `Release v1.5.8: button outlines in both themes`.

## 3. Проверка после загрузки

В веб-интерфейсе репозитория должны быть видны:
- `LICENSE`, `.gitignore`, `README.md`, `requirements.txt`
- `agpatch/__init__.py`, `docs/THIRD_PARTY_NOTICES.md`, `tools/test_dns.py`

Если этого нет — загрузи недостающее отдельно.

## 4. GitHub Release

`Releases → Draft a new release`:
- Tag: `v1.5.8`
- Title: `antigravity-easy-patch v1.5.8`
- Body: взять из `docs/RELEASE_NOTES_v1.5.8.md`

Assets (4 файла из `antigravity-easy-patch-releases`):
1. `AntigravityEasyPatch-v1.5.8.exe`
2. `agpatch-v1.5.8.exe`
3. `launch-antigravity-rf.vbs`
4. `SHA256SUMS-v1.5.8.txt`

## 5. Итог

Проверь хеши перед публикацией:

```powershell
Get-FileHash AntigravityEasyPatch-v1.5.8.exe -Algorithm SHA256
Get-FileHash agpatch-v1.5.8.exe -Algorithm SHA256
```

Ожидается:
- GUI `d4030c6e4fa78a8c0b56db74a9e886d11711c3cad7db439c94d33ba50947ceba`
- CLI `0eddfa384edd5010748453156f4aee15b02083a73ece0a891a8b63c9fdc6ef26`
