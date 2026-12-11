# Подпись exe (Authenticode) — текущее состояние и инструкция

## Проверка на этой машине (Dec 2026)

- Сертификатов Code Signing в `Cert:\CurrentUser\My` и `Cert:\LocalMachine\My` — **нет**.
- `signtool.exe` в PATH — **нет** (Windows SDK не установлен/не в PATH).

**Вывод:** публично доверенную подпись сейчас сделать нечем. Для снятия предупреждений SmartScreen/Defender нужен **OV/EV code-signing сертификат от публичного CA**, а не самоподписанный.

## Почему самоподписанный сертификат не поможет

`New-SelfSignedCertificate` + `signtool sign` technical possible, но:
- Windows не доверяет такому сертификату, пока пользователь вручную не добавит его в `Trusted Root` — это будет хуже, чем исходное предупреждение;
- SmartScreen репутацию не получает — предупреждение «неподписанное приложение» останется;
- передавать приватный ключ вместе с репозиторием/релизом нельзя.

Поэтому самоподпись **не рекомендуется**.

## Что реально можно сделать

1. **Купить OV/EV сертификат** (DigiCert, Sectigo, GlobalSign и др.) или получить через организацию. EV быстрее builds репутацию в SmartScreen.
2. **SignPath** — бесплатная подпись для open-source проектов (требуется одобрение репозитория; как раз подходит MIT-проекту на GitHub).
3. После получения сертификата установить Windows SDK / `signtool.exe`.

## Команды подписи (когда сертификат появится)

Из сертификата в хранилище:
```powershell
signtool sign /n "LowiK" /tr http://timestamp.digicert.com /td sha256 /fd sha256 `
  AntigravityEasyPatch-v1.5.7.exe
signtool sign /n "LowiK" /tr http://timestamp.digicert.com /td sha256 /fd sha256 `
  agpatch-v1.5.7.exe
signtool verify /pa /v AntigravityEasyPatch-v1.5.7.exe
```

Из PFX-файла:
```powershell
signtool sign /f "C:\certs\lowik.pfx" /p "ПАРОЛЬ" `
  /tr http://timestamp.digicert.com /td sha256 /fd sha256 `
  AntigravityEasyPatch-v1.5.7.exe
```

`/tr` — обязательная временная метка (иначе подпись «умрёт» вместе с сертификатом).

## Важно после подписи

Подпись **меняет SHA-256 файла**. Нужно:
1. пересчитать хеши;
2. обновить таблицу в `README.md` и `docs/RELEASE_NOTES_v1.5.7.md`;
3. заново создать `SHA256SUMS-v1.5.7.txt`;
4. заменить exe в GitHub Release (удалить старые ассеты и залить подписанные);
5. повторить публикацию/апелляцию в антивирусные порталы.

## Если антивирусы всё равно ругаются

- Это типично для PyInstaller onefile (распаковка во временную папку + патч чужого процесса + запись hosts).
- `upx=False`, версионный ресурс и публичные хеши уже добавлены — см. `docs/ANTIVIRUS_FP.md`.
- VirusTotal: новая подпись + репутация CA обычно снижают количество детектов, ногарантировать 0/N нельзя.
- Приложи к апелляции: ссылку на репозиторий, исходники, SHA-256, объяснение, что это открытый инструмент с MIT-лицензией.
