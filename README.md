# antigravity-easy-patch

Лёгкий портативный патчер, который снимает региональную блокировку **Google Antigravity** («Sorry, this account is ineligible to use Antigravity» / «Location not supported») на компьютерах в России и других неподдерживаемых регионах.

**Один exe, без установки.** Открыли → пара кнопок → работает.

---

## 🚀 Быстрый старт (Windows 10/11)

1. Скачайте **последнюю версию** `AntigravityEasyPatch-vX.Y.Z.exe` из [Releases](https://github.com/LowiKLive/AntigravityEasyPatch/releases).
2. Запустите (двойной клик). SmartScreen может предупредить о неподписанной программе — «Подробнее → Выполнить в любом случае».
3. При первом запуске патчер может попросить UAC, чтобы добавить свою папку в исключения Microsoft Defender — это защита от ложного карантина (подробнее ниже).
4. Нажмите **«Пропатчить»** (при необходимости закройте Antigravity — патчер сделает это сам).
5. Запустите Antigravity и войдите в свой Google-аккаунт.

### Кнопки в программе

| Кнопка | Что делает |
|---|---|
| **Пропатчить** | Проверяет версию Antigravity, снимает проверку региона в ядре и создаёт бэкап для отката |
| **Ярлык на рабочий стол / в меню «Пуск»** | Ярлык **«Antigravity (RF)»**: при каждом запуске сам проверяет обновление, перепатчивает новую версию и запускает Antigravity |
| **Настроить DNS-обход** | Проверяет живой DoH-резолвер и закрепляет подменённые домены в hosts (без VPN) |
| **Откатить патч / Откатить DNS** | Полный откат к исходному состоянию из бэкапов |
| **Проверить DNS** | Быстрый тест DNS-провайдеров «Обход геоблока» (основной транспорт); полный тест всех типов (DoH/DoT/UDP4/UDP6/DoQ) — в диалоге «DNS-серверы» |
| **Диагностика** | Регион выхода, прокси, домены Google и DNS-обход |
| **Defender: исключить папку / статус** | Добавляет папку патчера в исключения Microsoft Defender (UAC) и показывает текущий статус |
| **Автор** | Сайты, соцсети, донаты и почта LowiK |
| **Меню «Тема / Theme»** | «Как в системе» (по умолчанию), «Тёмная», «Светлая» — применяется сразу, сохраняется в `settings.json` |
| **Импорт SOCKS5 / Удалить временные** | Импорт публичных SOCKS5 с [proxy.lowik.watch](https://proxy.lowik.watch) и удаление только временных записей |
| **Импорт ядра 2.38… / Совместимость 2.38** | Импорт совместимого ядра `language_server.exe` (2.35–2.38) и статус: нужно ли подменять ядро в установленной Antigravity |

---

## ⚠️ Важно: вход в Google-аккаунт

DNS-обход подменяет IP geo-заблокированных доменов Google (Gemini, AI Studio, Cloud Code) через SNI-прокси. При активных hosts-пинах (кнопка «Настроить DNS-обход») вход и работа API обычно проходят **без VPN/прокси** — проверено на Antigravity 2.35.1. Прокси/VPN (встроенный SOCKS5) остаётся запасным вариантом для гарантии или если Google всё же увидит RU. DNS-обход нужен для работы Gemini/AI Studio/Cloud Code после входа.

## ⚠️ Важно: после обновления Antigravity

Обновление Antigravity **перезаписывает пропатченные файлы**, и блокировка возвращается. Начиная с **1.4.0** это лечится автоматически:

- ярлык **«Antigravity (RF)»** при каждом запуске сравнивает версию и отпечаток `language_server.exe` с сохранённым состоянием (`patch_state.json`) и **сам перепатчивает новую версию**;
- кнопка **«Пропатчить»** делает то же самое вручную;
- если после обновления сигнатура изменилась, патчер покажет предупреждение и попросит свежую версию с `lowik.watch` / Telegram @LowiK_Live.

### Antigravity 2.40+ (совместимое ядро 2.38)

В **2.40.0** Google убрал из `language_server.exe` клиентский гейт, поэтому патчить там нечего (`apply` → `unsupported`, код 1, статус `unknown`). Начиная с **1.5.8** патчер умеет работать и на такой версии:

1. Один раз импортируйте совместимое ядро: кнопка **«Импорт ядра 2.38…»** или `agpatch.exe compat-import "<путь>\language_server.exe.orig"`. Подойдёт бэкап из `%LOCALAPPDATA%\AntigravityEasyPatch\backups\<hash>\` (в `meta.json` версия 2.35–2.38) или оригинальный `language_server.exe` от Antigravity 2.38.
2. Проверьте: `agpatch.exe compat-status` → `ГОТОВО`.
3. Запускайте Antigravity **только через ярлык «Antigravity (RF)»**. Если обновление поставит неподдерживаемое ядро, ярлык сам подменит его на сохранённое 2.38, запатчит и запустит.

Перед каждой подменой создаётся резервная копия текущего ядра, откат — `agpatch.exe rollback`. Ядро (~220 МБ) в exe не встроено: оно хранится в `%LOCALAPPDATA%\AntigravityEasyPatch\compat\` и проверяется по SHA-256 и сигнатуре. При двойном клике по `Antigravity.exe` подмена не выполняется.

## 🚧 Antigravity 2.34+: серверная проверка локации и лицензии

Начиная с версии **2.34** Google добавил проверку **на сервере**: файлового патча достаточно,
чтобы пройти локальный гейт, но сервер отвечает

```
SUBSCRIPTION_REQUIRED (#3501)
"Detected location: RU"
```

потому что видит IP запроса. В этом случае нужен **выход не из РФ** для запросов к Google AI:

- **VPN** с зарубежным выходом (включить на время работы Antigravity), **или**
- **прокси**: кнопка **«Запустить через прокси…»** — Antigravity стартует с
  `HTTP(S)_PROXY`/`--proxy-server` только для своего процесса (система не затрагивается), **или**
- DNS-обход (кнопка «Настроить DNS-обход»), если у подменяющих фронтендов есть живые серверы.

Проверить, что видит Google: кнопка **«Проверить регион»** (или `agpatch.exe region`).
Если страна `RU` — серверная лицензия не выдаётся, это не лечится патчем файлов.

**Почему DNS-обход помогает со входом, но не гарантирует его.** DNS/DoH меняет только то, куда резолвится домен. При активных hosts-пинах домены Cloud Code и Gemini идут через SNI-прокси, поэтому серверная проверка локации обычно проходит (проверено на 2.35.1). OAuth-домены (`accounts.google.com`, `www.googleapis.com` и т.п.) намеренно не подменяются, иначе вход сломается. Если Google всё равно видит RU или hosts-узел не отвечает — используйте прокси/VPN: он меняет сам egress-IP.

---

## 🔬 Как это работает

В ядре Antigravity (`resources\bin\language_server.exe`, Go/x64) есть проверка eligibility-флага:

```asm
48 85 DB            test rbx, rbx
75 XX               jne  ...
80 78 08 00         cmp  byte [rax+8], 0    ; флаг «регион разрешён»
74 XX               je   skip
48 8B 54 24 70      mov  rdx, [rsp+0x70]
```

Патчер ищет эту сигнатуру (с учётом изменений между версиями) и заменяет **6 байт**:

```asm
80 78 08 00 74 XX   →   C6 40 08 01 90 90
                    ; mov byte [rax+8], 1 ; nop nop
```

Флаг становится `true`, условный прыжок убирается — проверка региона проходит всегда. Изменение байтовое, файл сохраняется с тем же размером, оригинал копируется в `%LOCALAPPDATA%\AntigravityEasyPatch\backups\`.

Поддерживаются новые версии Antigravity 2.29+ (достаточно патча `language_server.exe`; старые версии 2.6.x патчили ещё и `main.js` — рекомендуется обновить приложение до актуальной). В 2.40+ клиентского гейта больше нет; там патчер работает через совместимое ядро 2.38 (см. раздел выше).

## 🌐 DNS-обход (без VPN)

Файлового патча недостаточно, если провайдер «прореживает» домены Google AI. Раздел **DNS-обход**:

1. опрос DoH-резолверов «Обход геоблока» и **реальная TLS-проверка сертификата** каждого подменённого IP (fail-closed: мёртвый список = отказ, а не поломка сети);
2. закрепление только подтверждённых доменов в `hosts` (Cloud Code, Gemini, AI Studio, NotebookLM и др. — до 25 записей);
3. старые NRPT-правила удаляются, чтобы не перекрывать hosts-пины; режим `dns-apply --frontend` оставлен для совместимости со старым SNI-сканером.

Для Antigravity обязателен `cloudcode-pa.googleapis.com` (и `daily-cloudcode-pa.googleapis.com`): резолвер, который подменяет Gemini-веб, но оставляет Cloud Code нативным, для патчера **не подходит** — поэтому Semqka/Geohide могут выглядеть «3 из 4», но отклоняются. Список резолверов проверен **26.11.2026**; `dns.zapret.moe` переезжает, его узел `185.4.64.180` сейчас принимает TCP, но не отдаёт TLS — такие пины больше не закрепляются, а `check-run`/`status`/GUI проверяют первый пин перед запуском. Если узел мёртв, ярлык предупреждает и запускает Antigravity через прокси; без рабочего прокси запуск отменяется, чтобы не ловить `loadCodeAssist: EOF`. Лечение — кнопка «Откатить DNS» (нужен администратор), пока провайдер не восстановится.

Сейчас полностью рабочий вариант — **`pereval.top`** (`153.80.200.170`, DoH `https://free.pereval.top/dns-query`, DoT `free.pereval.top`): проверено 26.11.2026, все обязательные домены подменяются на адрес SNI-прокси (без VPN обычно `162.35.51.217`; с другим выходом, например через VPN, может быть другой узел — проверяется по TLS), TLS валиден. Он стоит первым в списке и выбирается автоматически, если живой.

Откат возвращает `hosts` и удаляет все созданные NRPT-правила. Список эндпоинтов — в [`docs/DNS_REFERENCE.md`](docs/DNS_REFERENCE.md).

### Встроенный SOCKS5 (fallback)
Если ни один DNS-резолвер не прошёл TLS-проверку, можно запустить Antigravity через встроенный SOCKS5-прокси (выход US, LA). Добавляйте свои SOCKS5/HTTP-прокси командами `proxy-add`/`proxy-remove` или через GUI (кнопка «Прокси / запуск через прокси…»). Запуск:

- `agpatch.exe run --fallback` — использовать первый рабочий прокси,
- `agpatch.exe check-run` — авто-детект RU-выхода и автовыбор прокси,
- `agpatch.exe proxy-list`, `agpatch.exe proxy-test`, `agpatch.exe dns-test`.

`--no-proxy` отключает прокси в `check-run`.

---

## ⌨️ CLI (для скриптов и автоматизации)

В примерах CLI-файл называется `agpatch.exe`; в релизах он лежит как `agpatch-vX.Y.Z.exe` — можно переименовать или подставить своё имя.

```text
agpatch.exe status                    версия, патч, автопатч, DNS и мост
agpatch.exe apply                     проверить обновление и применить патч
agpatch.exe apply --force             повторно проверить патч и резервную копию
agpatch.exe rollback                  откатить патч
agpatch.exe compat-import PATH        импортировать совместимое ядро 2.38 (для Antigravity 2.40+)
agpatch.exe compat-status             готово ли совместимое ядро и нужна ли подмена
agpatch.exe compat-install           подменить ядро на совместимое и запатчить
agpatch.exe check-run                 автопатч + запуск Antigravity (режим ярлыка)
agpatch.exe check-run --no-proxy      автопатч + запуск без прокси
agpatch.exe check-run --no-defender   не добавлять папку в исключения Defender
agpatch.exe run --proxy URL           запустить Antigravity через прокси (выход не в РФ)
agpatch.exe run --fallback            запустить через первый рабочий прокси
agpatch.exe region                    показать страну выхода (что видит Google)
agpatch.exe proxy-list                список встроенных и своих прокси
agpatch.exe proxy-add URL [--name]    добавить свой SOCKS5/HTTP-прокси
agpatch.exe proxy-remove NAME         удалить свой прокси
agpatch.exe proxy-test [--bridge]     проверить прокси (напрямую или через мост)
agpatch.exe proxy-stop                остановить фоновый мост (код 2, если мост не был запущен)
agpatch.exe vpn-only                  отключить DNS-обход и прокси-мост (режим только VPN)
agpatch.exe dns-test [--quick]        тест DNS-провайдеров «Обход геоблока»
agpatch.exe dns-list                  список встроенных и своих DNS-серверов
agpatch.exe dns-add NAME --type ...   добавить свой DNS (udp4/udp6/dot/doq/doh)
agpatch.exe dns-remove NAME           удалить свой DNS-сервер
agpatch.exe dns-apply [--dry-run]     настроить DNS-обход (нужны права администратора)
agpatch.exe dns-rollback              откатить DNS-обход
agpatch.exe defender-status           показать, исключена ли папка патчера из Defender
agpatch.exe defender-exclude          добавить папку патчера в исключения (UAC)
agpatch.exe defender-exclude --remove удалить исключение
agpatch.exe diagnostics               регион, прокси, домены, DNS-обход и Defender
agpatch.exe shortcut [--location] [--export-vbs DIR]  создать ярлык и копию VBS
```

Коды возврата: `0` — успех, `1` — ошибка, `2` — предупреждение/частичный успех (например, выход из РФ или часть прокси недоступна).

## 🛡 Антивирус и ложные срабатывания

Оконная onefile-сборка PyInstaller без цифровой подписи иногда попадает под ML-эвристику Windows Defender (`Trojan:Win32/Bearfoos.B!ml`). Это ложное срабатывание: программа не скачивает и не запускает чужой код, но по поведению патчит бинарь, правит `hosts` и поднимает локальный SOCKS5-мост. Консольная сборка `agpatch.exe` при этом обычно не детектируется.

Что уже сделано против ложных срабатываний:

- UPX отключён (`upx=False`), в оба exe встроены version-resource (CompanyName, ProductName, FileVersion) и manifest;
- SHA-256 обеих сборок публикуются в ассетах релиза (`SHA256SUMS-vX.Y.Z.txt`) и в release notes — сверяйте перед запуском;
- если антивирус удалил оконный exe, VBS-ярлык пишет строку в `%LOCALAPPDATA%\AntigravityEasyPatch\shortcut.log` и один раз показывает предупреждение, а не откатывается молча на старую версию.

### Автоматическое исключение папки

При запуске из ярлыка или GUI патчер определяет папку, в которой лежит **запущенный exe**, и добавляет её в исключения Microsoft Defender. Первый раз Windows покажет UAC — подтвердите. Результат кэшируется в `%LOCALAPPDATA%\AntigravityEasyPatch\defender.json`, действия пишутся в `defender.log`.

- Если exe лежит в отдельной папке релиза, исключается **вся папка** — новые версии `AntigravityEasyPatch-vX.Y.Z.exe` тоже не будут сканироваться.
- Если exe лежит в широкой папке (`Desktop`, `Downloads`, профиль, `%TEMP%`, корень диска), исключаются **только файлы патчера** (`AntigravityEasyPatch*.exe`, `agpatch*.exe`, VBS), а не вся папка. Это сделано специально, чтобы не отключать проверку всех загрузок.
- `--force-folder` у `defender-exclude` позволяет исключить широкую папку целиком, но это заметно снижает защиту — используйте только осознанно.
- Автопроверку можно отключить: `set AGPATCH_NO_DEFENDER_AUTO=1` (или `check-run --no-defender`).
- Ручные команды:

  ```text
  agpatch.exe defender-status
  agpatch.exe defender-exclude
  agpatch.exe defender-exclude --folder "D:\Tools\AntigravityEasyPatch"
  agpatch.exe defender-exclude --remove
  ```

- Tamper Protection или сторонний антивирус могут запретить изменение. Тогда добавьте папку вручную: Windows Security → Virus & threat protection → Manage settings → Exclusions → Add folder. `defender-status` покажет, включён ли Defender, Tamper Protection и исключена ли папка.

Исключение папки — это ослабление защиты для этих файлов. Не добавляйте в неё посторонние файлы; при сомнениях используйте `defender-exclude --remove`.

Если Defender изолировал файл:

1. Windows Security → **Virus & threat protection** → **Protection history** → у файла **Actions** → **Restore** и **Allow**.
2. Выполните `agpatch.exe defender-exclude` через CLI (или нажмите кнопку в GUI). Если UAC отменён — добавьте папку в **Exclusions** вручную.
3. Отправьте файл как false positive в Microsoft: <https://www.microsoft.com/en-us/wdsi/filesubmission>. Готовый текст заявления — в [`docs/ANTIVIRUS_FP.md`](docs/ANTIVIRUS_FP.md).

Цифровая подпись Authenticode пока не добавлена: для неё нужен code-signing сертификат. Планируется подпись через SignPath (бесплатно для open-source) — см. [`docs/SIGNING.md`](docs/SIGNING.md). Это единственный способ полностью убрать такие ложные срабатывания и предупреждения SmartScreen.

Актуальные SHA-256 не дублируются здесь вручную: для каждой версии они лежат в ассетах
GitHub Releases (`SHA256SUMS-vX.Y.Z.txt`) и в описании релиза. Сверка скачанного файла:

```powershell
Get-FileHash .\AntigravityEasyPatch-vX.Y.Z.exe -Algorithm SHA256
Get-FileHash .\agpatch-vX.Y.Z.exe -Algorithm SHA256
```

Если хеш не совпадает с релизом — файл повреждён или подменён, не запускайте его.

## 💛 Автор и поддержка

- **Исходный код и релизы:** [github.com/LowiKLive/AntigravityEasyPatch](https://github.com/LowiKLive/AntigravityEasyPatch)
- **Сайт:** [lowik.watch](https://lowik.watch) · [tools.lowik.watch](https://tools.lowik.watch) · [proxy.lowik.watch](https://proxy.lowik.watch)
- **Telegram:** канал [@LowiK_Live](https://t.me/LowiK_Live) · чат [@LowiKLiveChat](https://t.me/LowiKLiveChat) · форум [@LowiKForum](https://t.me/LowiKForum)
- **YouTube:** [@LowiKLive](https://www.youtube.com/@LowiKLive)
- **Dalink — оптимально, только донаты:** [dalink.to/lowiklive](https://dalink.to/lowiklive)
- **ЮMoney-кошелёк — оптимально:** напишите «Хочу задонатить» в форум (ветка «Помощь») или чат ТГ-канала — реквизиты пришлют в ЛС.
- **Звёзды ТГ и Telegram Premium — оптимально:** подарить звёзды на основной аккаунт или ТГ Премиум (желательно) — способ подскажут в ЛС.
- **Крипта (CryptoBot) — многоразовый счёт:** [t.me/send?start=IV67xqvalTwx](https://t.me/send?start=IV67xqvalTwx) (USDT, TON, SOL, TRX, BTC, ETH, DOGE, LTC, BNB, USDC; ссылка не меняется).
- **Самое неоптимальное:** звёзды под постами [@LowiK_Live](https://t.me/LowiK_Live) (большая комиссия).
- **Почта для сотрудничества:** sotrudnichestvo.lowikskrr@gmail.com

Dalink — только для донатов, это не способ покупки платных подписок. Перед покупкой подписки сначала напишите «Хочу купить» в форум/чат — с вами свяжутся в ЛС.

## 🛠 Сборка из исходников

Нужен Python 3.11+:

```powershell
py -m pip install -r requirements.txt
py -m PyInstaller AntigravityEasyPatch.spec
py -m PyInstaller agpatch.spec
```

`requirements.txt` включает `aioquic` — без него DoQ в собранном exe работать не будет.

---

## ❓ FAQ

**Это безопасно для аккаунта?** Инструмент не трогает токены, не подменяет TLS-сертификаты и не отправляет данные куда-либо. Однако обход региональных ограничений может нарушать ToS Google — используйте на свой риск (см. [Disclaimer](#-disclaimer)).

**Замедлится ли интернет?** Нет. hosts/NRPT касаются только доменов Google AI; всё остальное идёт напрямую.

**Антивирус ругается?** Это ложное срабатывание ML-эвристики на неподписанный PyInstaller-onefile (типично для байт-патчеров). Сверьте SHA-256 с релизом и действуйте по разделу «Антивирус и ложные срабатывания» выше; код полностью открыт — можно собрать exe самому из исходников.

**Почему Antigravity сама вошла в мой Google-аккаунт?** Вход хранится **самим приложением** (OAuth с `access_type=offline` в `%APPDATA%\Antigravity`), приложение восстанавливает его при запуске. Патчер аккаунты не внедряет и не читает токены — у каждого пользователя будет свой вход (или его отсутствие).

А Readme мне каждый раз лень изменять, по этому все версии я подписал как vX.Y.Z (в командах заменяйте их на цифры своей версии).

---

## ⚖️ Disclaimer

Проект создан в исследовательских целях для обеспечения совместимости инструментов разработки в регионах, где они недоступны. Обход региональных ограничений может нарушать Условия использования Google — вы используете программу на свой страх и риск. Все товарные знаки принадлежат их правообладателям (Google LLC и др.).

## 🙏 Благодарности и лицензия

Инфраструктурные списки (SNI-фронтенды, подменяющие DNS, домены NRPT) взяты из открытого проекта [**vezlin1/antigravity-bypass-russia**](https://github.com/vezlin1/antigravity-bypass-russia) (MIT) и сервиса geohide.ru. Лицензия — [MIT](LICENSE); при форке сохраняйте уведомление об авторских правах.
