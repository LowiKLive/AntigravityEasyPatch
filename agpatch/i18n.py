"""Minimal i18n for antigravity-easy-patch.

Two layers are used:

* ``t(key)`` for GUI strings that must switch language live (buttons, labels,
  status line).  Keys live in :data:`CATALOGS`.
* ``tr(text)`` for the many CLI/log/error strings written directly in the
  source.  :mod:`agpatch.phrases` maps the Russian source text to English;
  when no translation exists the Russian text is returned unchanged.

Language selection (in priority order): ``--lang``, ``AGPATCH_LANG``,
``settings.json`` (``language``), Windows UI language (ru if 0x0419).
"""
from __future__ import annotations

import os

from .phrases import PHRASES

CATALOGS = {
    "ru": {
        "app.title": "antigravity-easy-patch",
        "gui.status.checking": "Проверяю установку…",
        "gui.btn.patch": "Пропатчить",
        "gui.btn.shortcut_desktop": "Ярлык на рабочий стол",
        "gui.btn.shortcut_start": "Ярлык в меню «Пуск»",
        "gui.btn.rollback": "Откатить патч",
        "gui.btn.diag": "Диагностика",
        "gui.btn.region": "Проверить регион",
        "gui.btn.proxy": "Прокси / запуск через прокси…",
        "gui.btn.proxy_stop": "Остановить прокси-мост",
        "gui.btn.proxy_import": "Импорт SOCKS5",
        "gui.btn.proxy_remove_temp": "Удалить временные",
        "gui.btn.dns_test": "Проверить DNS",
        "gui.btn.dns": "Настроить DNS-обход",
        "gui.btn.dns_rollback": "Откатить DNS",
        "gui.btn.author": "Автор",
        "gui.btn.dns_servers": "DNS-серверы",
        "gui.btn.vpn_only": "Режим VPN (отключить обходы)",
        "gui.btn.defender": "Defender: исключить папку",
        "gui.btn.defender_status": "Defender: статус",
        "gui.cb.defender_auto": "Авто-исключение Defender (opt-in)",
        "gui.btn.compat_setup": "Скачать и включить ядро 2.38",
        "gui.btn.features": "Включить все фичи",
        "gui.btn.compat_import": "Импорт ядра 2.38…",
        "gui.btn.compat_status": "Совместимость 2.38",
        "gui.file.exe": "Исполняемые файлы",
        "gui.file.all": "Все файлы",
        "gui.status.no_install": "Antigravity не найдена на этом ПК",
        "gui.head.desc1": (
            "Снимает региональную блокировку Google Antigravity в РФ. "
            "Ярлык «Antigravity (RF)» при каждом запуске проверяет обновление "
            "и автоматически патчит новую версию."
        ),
        "gui.head.desc2": (
            "DNS-обход подменяет домены API; при активных hosts-пинах вход обычно проходит без VPN. "
            "Если выход RU и без hosts — используйте свой SOCKS5-прокси или VPN."
        ),
        "gui.menu.language": "Language / Язык",
        "gui.menu.theme": "Тема / Theme",
        "gui.theme.system": "Как в системе",
        "gui.theme.dark": "Тёмная",
        "gui.theme.light": "Светлая",
        "gui.theme.changed": "Тема интерфейса: ",
        "gui.status.version": "Версия: ",
        "gui.status.installs": " | установок: ",
        "gui.status.patch": " | патч: ",
        "gui.status.dns": " | DNS-обход: ",
        "gui.status.dns_on": "включён",
        "gui.status.dns_off": "выключен",
        "gui.status.bridge": " | прокси-мост: ",
        "gui.status.bridge_on": "запущен",
        "gui.status.bridge_off": "остановлен",
        "gui.status.pin_dead": " (узел не отвечает)",
        "gui.status.busy": "Уже выполняется другая команда — дождитесь её завершения.",
        "gui.status.running": "Выполняется: ",
        "gui.status.command": "команда",
        "gui.status.return_code": "(код возврата: ",
        "gui.status.success": "успех",
        "gui.status.error": "ошибка",
        "gui.status.warning": "предупреждение/частичный успех",
        "gui.status.too_long": "Команда выполняется слишком долго — кнопки разблокированы.",
        "gui.status.internal_error": "Внутренняя ошибка GUI: ",
        "gui.status.lang_changed": "Язык интерфейса изменён: русский.",
        "gui.defender.auto_on": "Авто-исключение Defender: включено.",
        "gui.defender.auto_off": "Авто-исключение Defender: выключено.",
    },
    "en": {
        "app.title": "antigravity-easy-patch",
        "gui.status.checking": "Checking installation…",
        "gui.btn.patch": "Patch",
        "gui.btn.shortcut_desktop": "Desktop shortcut",
        "gui.btn.shortcut_start": "Start Menu shortcut",
        "gui.btn.rollback": "Rollback patch",
        "gui.btn.diag": "Diagnostics",
        "gui.btn.region": "Check region",
        "gui.btn.proxy": "Proxy / launch via proxy…",
        "gui.btn.proxy_stop": "Stop proxy bridge",
        "gui.btn.proxy_import": "Import SOCKS5",
        "gui.btn.proxy_remove_temp": "Delete temporary",
        "gui.btn.dns_test": "Test DNS",
        "gui.btn.dns": "Configure DNS bypass",
        "gui.btn.dns_rollback": "Rollback DNS",
        "gui.btn.author": "Author",
        "gui.btn.dns_servers": "DNS servers",
        "gui.btn.vpn_only": "VPN only (disable bypasses)",
        "gui.btn.defender": "Defender: exclude folder",
        "gui.btn.defender_status": "Defender: status",
        "gui.cb.defender_auto": "Auto-exclude Defender (opt-in)",
        "gui.btn.compat_setup": "Download and enable 2.38 core",
        "gui.btn.features": "Enable all features",
        "gui.btn.compat_import": "Import 2.38 core…",
        "gui.btn.compat_status": "2.38 compatibility",
        "gui.file.exe": "Executable files",
        "gui.file.all": "All files",
        "gui.status.no_install": "Antigravity not found on this PC",
        "gui.head.desc1": (
            "Removes the Google Antigravity regional block in Russia. "
            "The «Antigravity (RF)» shortcut checks for updates on every launch "
            "and automatically patches the new version."
        ),
        "gui.head.desc2": (
            "The DNS bypass substitutes API domains; with active hosts pins sign-in usually works without a VPN. "
            "If the exit is RU and there are no hosts pins, use your own SOCKS5 proxy or a VPN."
        ),
        "gui.menu.language": "Language / Язык",
        "gui.menu.theme": "Theme / Тема",
        "gui.theme.system": "System",
        "gui.theme.dark": "Dark",
        "gui.theme.light": "Light",
        "gui.theme.changed": "Interface theme: ",
        "gui.status.version": "Version: ",
        "gui.status.installs": " | installs: ",
        "gui.status.patch": " | patch: ",
        "gui.status.dns": " | DNS bypass: ",
        "gui.status.dns_on": "on",
        "gui.status.dns_off": "off",
        "gui.status.bridge": " | proxy bridge: ",
        "gui.status.bridge_on": "running",
        "gui.status.bridge_off": "stopped",
        "gui.status.pin_dead": " (node not responding)",
        "gui.status.busy": "Another command is already running — wait for it to finish.",
        "gui.status.running": "Running: ",
        "gui.status.command": "command",
        "gui.status.return_code": "(return code: ",
        "gui.status.success": "success",
        "gui.status.error": "error",
        "gui.status.warning": "warning/partial success",
        "gui.status.too_long": "The command is taking too long — buttons unlocked.",
        "gui.status.internal_error": "Internal GUI error: ",
        "gui.status.lang_changed": "Interface language changed: English.",
        "gui.defender.auto_on": "Defender auto-exclusion: enabled.",
        "gui.defender.auto_off": "Defender auto-exclusion: disabled.",
    },
}


def current_language() -> str:
    # 1. CLI flag handled by caller via set_language(); stored in env
    env = (os.environ.get("AGPATCH_LANG") or "").strip().lower()
    if env in ("ru", "en"):
        return env
    # 2. settings.json (lazy import avoids a core -> i18n -> settings -> core cycle)
    try:
        from . import settings
        lang = str(settings.get("language", "auto")).strip().lower()
    except Exception:  # noqa: BLE001
        lang = "auto"
    if lang in ("ru", "en"):
        return lang
    # 3. auto by Windows UI language
    if os.name == "nt":
        try:
            import ctypes
            lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            if (lang_id & 0x03FF) == 0x019:  # Russian
                return "ru"
        except Exception:  # noqa: BLE001
            pass
    return "en"


def set_language(lang: str, persist: bool = False) -> None:
    global _LANGUAGE
    lang = (lang or "").strip().lower()
    if lang in ("ru", "en", "auto"):
        os.environ["AGPATCH_LANG"] = lang if lang != "auto" else ""
        _LANGUAGE = None if lang == "auto" else lang
        if persist and lang in ("ru", "en"):
            try:
                from . import settings
                settings.save({"language": lang})
            except Exception:  # noqa: BLE001
                pass


_LANGUAGE = None


def get_language() -> str:
    return _LANGUAGE or current_language()


def set_current(lang: str) -> None:
    global _LANGUAGE
    _LANGUAGE = lang if lang in ("ru", "en") else current_language()


def t(key: str, **kw) -> str:
    lang = get_language()
    catalog = CATALOGS.get(lang) or CATALOGS["ru"]
    value = catalog.get(key)
    if value is None:
        value = CATALOGS["ru"].get(key, key)
    if kw:
        try:
            value = value.format(**kw)
        except (KeyError, ValueError):
            pass
    return value


def tr(text: str) -> str:
    """Translate a Russian source string to English (best effort)."""
    if not isinstance(text, str) or not text:
        return text
    if get_language() != "en":
        return text
    return PHRASES.get(text, text)
