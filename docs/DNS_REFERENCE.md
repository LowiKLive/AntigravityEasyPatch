# DNS / geo-bypass reference

Справочник эндпоинтов, используемых для обхода геоблокировки Google AI из РФ.
Патчер всегда заново проверяет каждый эндпоинт TLS-рукопожатием с валидным
сертификатом Google перед использованием — списки устаревают.

**Последняя полная перепроверка: 26.11.2026.** Статусы ниже — снимок на эту
дату; перед закреплением всегда запускайте `agpatch dns-test`.

## Домены Cloud Code (ядро Antigravity, eligibility + вызовы моделей)

- `cloudcode-pa.googleapis.com` — **обязателен для Antigravity**
- `daily-cloudcode-pa.googleapis.com` — **обязателен для Antigravity**
- `generativelanguage.googleapis.com`
- `aicode.googleapis.com` — eligibility-проверки CLI 1.4.11+

Резолвер, который подменяет Gemini-веб, но оставляет `cloudcode-pa` нативным,
для Antigravity **не подходит**, даже если «3 из 4» доменов выглядят рабочими
(так ведут себя Semqka и Geohide). Патчер отклоняет такие резолверы
(fail-closed) — это ожидаемое поведение, а не ошибка.

## SNI-фронтенды (проверяются с SNI каждого домена выше)

Исторический список; часть адресов может быть недоступна в любой момент.

```
193.233.112.68
193.233.112.88
5.175.161.40
5.175.161.3
45.13.237.213
159.194.200.33
193.233.112.67
```

## Подменяющие UDP DNS (geohide.ru)

```
37.230.192.51
45.155.204.190
```

Возвращают для заблокированных доменов IP прокси-фронтендов вместо нативных
Google-адресов. Используются в NRPT-правилах.

## DoH-резолвер

```
https://dns.dns-ai.ru/dns-query
bootstrap: 45.151.102.219, 194.87.196.13
```

## Домены Gemini / AI Studio / NotebookLM (для NRPT)

```
generativelanguage.googleapis.com
gemini.google.com
gemini.google
gemini.gstatic.com
bard.google.com
generativeai.google
aistudio.google.com
ai.studio
ai.google.dev
makersuite.google.com
alkalicore-pa.clients6.google.com
alkalimakersuite-pa.clients6.google.com
webchannel-alkalimakersuite-pa.clients6.google.com
alkalimakersuite-pa.googleapis.com
alkalimakersuiteapplets.pa.googleapis.com
notebooklm-pa.googleapis.com
notebooklm.googleapis.com
notebooklm.google
notebooklm.google.com
jules.google
jules.google.com
aisandbox-pa.googleapis.com
deepmind.com
deepmind.google
aiplatform.googleapis.com
s-aiplatform.googleapis.com
```

Не перенаправляйте целиком `*.google.com` / `www.googleapis.com` — там живут
OAuth, вход в аккаунт и прочие сервисы; их трогать нельзя.

## Как проверить фронтенд вручную

```powershell
curl.exe -I --connect-timeout 4 --max-time 8 `
  --resolve cloudcode-pa.googleapis.com:443:193.233.112.88 `
  https://cloudcode-pa.googleapis.com/
```

Без `-k`: если сертификат не валиден для Google — фронтенд подменяет TLS и
использовать его нельзя.

## DoH-резолверы (geo-bypass)
- `https://free.pereval.top/dns-query` (pereval.top, обычный DNS `153.80.200.170`, DoT `free.pereval.top`) — **проверено 26.11.2026**: отвечают UDP/53, DoT/853 и DoH; все обязательные домены, включая `cloudcode-pa` и `daily-cloudcode-pa`, подменяются на адрес SNI-прокси (без VPN обычно `162.35.51.217`), TLS валиден, Gemini web отдаёт 200. Текущий основной кандидат.
- `https://dns.zapret.moe/dns-query` (zapret.moe) — DoH-only; на 26.11.2026 сам резолвер периодически отвечает, но узел `185.4.64.180` принимает TCP и **не отдаёт TLS**, поэтому пины с него ломают `loadCodeAssist` (EOF). Не закрепляйте, пока узел не восстановится: `check-run` проверяет первый пин и уходит на прокси.
- `https://doh.fuckingspeedtest.com/dns-query` (fuckingspeedtest, bootstrap `147.45.157.50`, `161.104.89.59`) — **добавлен 02.12.2026 третьим в списке**: с выключенным VPN DoH подменяет все обязательные домены на `147.45.157.50`, узел проходит живой TLS-тест.
- `https://dns.magicdns.ru/dns-query` (MagicDNS, bootstrap `217.144.190.216`, `109.120.187.249`) — **добавлен 02.12.2026 после теста**: DoH и DoT подменяют все обязательные домены на `217.144.190.216` / `109.120.187.249`, TLS валиден. Резервный URL: `https://api.magicinfo.art/dns-query`. Адреса из скриншота (`217.144.196.216`, `189.120.187.249`) не отвечают — используются адреса, которые публикует DNS.
- `https://dns.commonnet.work/dns-query` (commonnet.work) — **перемещён с 11 на 4 позицию 02.12.2026**; подменяет gemini/aistudio на `217.60.179.6`, TLS на узле теперь проходит, но `cloudcode-pa.googleapis.com` остаётся нативным — `find_bypass_pins` отклоняет его (fail closed: нужны все обязательные домены). dns-test --quick при этом показывает обход как рабочий (`any()`), это ожидаемое расхождение.
- `https://dns.dns-ai.ru/dns-query` (bootstrap: 45.151.102.219, 194.87.196.13) — устаревший, нативные Google IP.
- `geohide.ru` и `dns.comss.one` **удалены из списка 02.12.2026** по просьбе пользователя.

## DoQ-резолверы (RFC 9250, порт 853)
- `quic://w.quic.best` — bootstrap `192.166.219.30`; отвечает по DoQ, но подменяет не все домены (для `cloudcode-pa.googleapis.com` отдаёт нативные Google IP), поэтому как единственный обход не проходит.
- DoQ проверяется настоящим QUIC-рукопожатием через `aioquic` (входит в собранный exe). Сертификат проверяется по имени хоста, даже если подключение идёт на bootstrap-IP.
- Свои DNS (UDP4/UDP6/DoT/DoQ/DoH) добавляются командами `agpatch dns-add` / `dns-remove` и хранятся в `%LOCALAPPDATA%\AntigravityEasyPatch\dns.json`.

## Проверенные кандидаты, не добавленные в список (26.11.2026)

Матрица «подменяет ли обязательные домены + проходит ли TLS на подменённом узле»:

| Кандидат | Результат | Почему не добавлен |
|---|---|---|
| `dns.dagami.ru` | DoH подменяет все 6 доменов на `179.254.186.80` | TLS на узле не проходит |
| `tamaev-gifts.xyz` | UDP/DoT → `2.26.80.94`, DoH → `188.130.251.99` | TLS на узлах не проходит |
| `free.shecan.ir` | UDP отдаёт нативные Google IP; DoT/DoH — просроченный сертификат | нет обхода |
| `api.magicdns.ru` (старый хост) | таймауты/`getaddrinfo failed` | заменён на `dns.magicdns.ru`, который работает (добавлен в список 02.12.2026) |
| `d.webshiftvpn.ru` | UDP/DoT подменяют 5 из 6 | `aicode.googleapis.com` нативный → fail-closed |
| `us-ny.foxyfy.net`, `us-la.foxyfy.net` | все транспорты отдают нативные Google IP | нет обхода |
| `83.217.211.149` (plain zapret) | таймауты | недоступен |
| `dns.commonnet.work` | подменяет на `217.60.179.6` | TLS на узле не проходит |
| `dns.zapret.moe` | DoH отвечает, узел `185.4.64.180` | TLS не проходит (переезд) |

`free.pereval.top` — первый кандидат, прошедший все 6 обязательных доменов
с валидным TLS на всех трёх транспортах; добавлен первым в `BYPASS_RESOLVERS`.
02.12.2026 по результатам живого теста добавлены `fuckingspeedtest` и MagicDNS.
Адрес SNI-прокси зависит от выхода (без VPN обычно `162.35.51.217`), fail-closed
проверяет TLS на фактическом узле.

## Живость hosts-пинов

`hosts`-блок может пережить свой SNI-узел: TCP/443 отвечает, TLS — нет. Поэтому
`check-run`, `status` и GUI проверяют первый пин (`netcfg.pin_health`) перед
запуском. Мёртвый пин = предупреждение + аварийный запуск через прокси; без
прокси запуск отменяется. Лечение — «Откатить DNS» (нужен администратор).

## Источники


- [vezlin1/antigravity-bypass-russia](https://github.com/vezlin1/antigravity-bypass-russia) (MIT) — списки `NRPT_AGENT`, `NRPT_STUDIO`, `GEOHIDE_PROXY_V4`
- geohide.ru, dns-ai.ru — публичные подменяющие резолверы
