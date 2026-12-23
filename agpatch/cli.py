# antigravity-easy-patch: command-line interface and orchestration.
"""CLI: patch, DNS bypass, proxy management and launching Antigravity."""

import argparse
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time

from . import __version__, compat, core, defender, dnsstore, features, i18n, netcfg, proxies, proxybridge, region, shortcut
from .winps import _ps, _ps_quote
from .i18n import tr

PROTOCOL_LABELS = {
    "udp4": "UDP/IPv4",
    "udp6": "UDP/IPv6",
    "dot": "DoT",
    "doq": "DoQ",
    "doh": "DoH",
}


def _pick_install(path_arg: str = ""):
    installs = core.find_installs(path_arg)
    if not installs:
        return None
    return installs[0]


def _safe_proxy_text(value: str) -> str:
    """Hide any userinfo (user, user:pass, encoded @) before logging."""
    text = value or ""
    if "@" not in text:
        return text
    head, host = text.rsplit("@", 1)
    scheme = head.split("://", 1)[0] + "://" if "://" in head else ""
    return scheme + "***@" + host


def cmd_status(args) -> int:
    installs = core.find_installs(args.path)
    if not installs:
        print(tr('Antigravity не найдена.'))
        return 1
    # Validate the ~220 MB compatibility core once, not per install.
    ci = compat.info()
    try:
        ds = netcfg.dns_status()
    except Exception as exc:  # noqa: BLE001 - status must not abort
        ds = {"hosts_active": False, "pinned": [], "nrpt_rules": [], "error": str(exc)}
    for inst in installs:
        st = core.check_state(inst.core_path)
        version = core.read_app_version(inst)
        record = core.patch_record(inst.core_path)
        print(f"{tr('Установка: ')}{inst.core_path}")
        print(f"{tr('  версия Antigravity: ')}{version or '?'}")
        print(f"{tr('  размер: ')}{st.size:,}{tr(' байт')}")
        print(f"{tr('  состояние: ')}{st.state}")
        if record:
            print(f"{tr('  последний автопатч: ')}{record.get('patched_at') or '—'} "
                  f"{tr('(проверено ')}{record.get('checked_at', '—')}{tr(', действие ')}{record.get('action', '—')})")
        if st.error:
            print(f"{tr('  ошибка: ')}{st.error}")
        for d in st.details:
            print(f"  * {d}")
        if inst.app_exe:
            print(f"  GUI exe: {inst.app_exe}")
        if inst.legacy_main_js:
            print(f"  legacy main.js: {inst.legacy_main_js}")
        hosts_line = (f"{tr('  DNS-обход: hosts=')}{tr('активен') if ds['hosts_active'] else tr('выключен')}, "
                      f"NRPT={len(ds['nrpt_rules'])}{tr(' правил')}")
        if ds["pinned"]:
            health = netcfg.pin_health(ds["pinned"], timeout=3.0)
            if health["checked"]:
                node = (f"OK ({health['ms']}{tr(' мс)')}" if health["ok"]
                        else tr('НЕ ОТВЕЧАЕТ (TLS)'))
                hosts_line += (f"{tr('; пинов: ')}{health['count']}, "
                               f"{tr('узел ')}{health['ip']} ({health['host']}): {node}")
        if ds.get("error"):
            print(f"  DNS status: {ds['error']}")
        print(hosts_line)
        print(f"{tr('  Прокси-мост: ')}{tr('запущен') if proxybridge.status().get('running') else tr('остановлен')}")
        compat_line = (f"{tr('  Совместимость ')}{ci['version'] or compat.COMPAT_VERSION}: "
                       f"{tr('готова') if ci['ok'] else tr('не настроена')}")
        if ci["error"]:
            compat_line += f"{tr(' — ')}{ci['error']}"
        print(compat_line)
        print()
    return 0


def cmd_apply(args) -> int:
    installs = core.find_installs(args.path)
    if not installs:
        print(tr('Antigravity не найдена. Закройте приложение и попробуйте снова.'))
        return 1
    failed = False
    force = bool(getattr(args, "force", False))
    for inst in installs:
        res = core.ensure_patched(inst, close_app=True, force=force)
        if res["closed"]:
            print(tr('закрыты процессы:'), ", ".join(res["closed"]))
        print(f"{tr('Установка: ')}{inst.core_path}")
        print(f"{tr('  версия: ')}{res['version'] or '?'}"
              + (f"{tr(' (было ')}{res['previous_version']})" if res["previous_version"] and res["previous_version"] != res["version"] else ""))
        print(f"{tr('  изменение файла: ')}{tr('да') if res['changed'] else tr('нет')}")
        print(f"{tr('  действие: ')}{res['action']}{tr(' | состояние: ')}{res['state']}")
        if res["error"]:
            print(f"{tr('  ОШИБКА: ')}{res['error']}")
            failed = True
        for detail in res["details"]:
            print(f"  * {detail}")
        if res["state"] != "patched":
            failed = True
    return 1 if failed else 0


def cmd_rollback(args) -> int:
    inst = _pick_install(args.path)
    if not inst:
        print(tr('Antigravity не найдена.'))
        return 1
    version = core.read_app_version(inst) or ""
    backup = core.latest_backup_for(inst.core_path, version)
    if not backup:
        print(tr('Резервная копия не найдена — закрытие Antigravity не требуется.'))
        return 1
    try:
        with open(os.path.join(os.path.dirname(backup), "meta.json"),
                  "r", encoding="utf-8-sig") as fh:
            meta = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"{tr('Резервная копия не читается — закрытие Antigravity не требуется: ')}{exc}")
        return 1
    if not isinstance(meta, dict) or not str(meta.get("sha256") or ""):
        print(tr('В резервной копии нет SHA-256 — закрытие Antigravity не требуется.'))
        return 1
    try:
        if core.sha256_file(backup) != str(meta["sha256"]):
            print(tr('Резервная копия повреждена — закрытие Antigravity не требуется.'))
            return 1
    except OSError as exc:
        print(f"{tr('Резервная копия недоступна: ')}{exc}")
        return 1
    try:
        core.ensure_app_closed(inst)
    except RuntimeError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    st = core.rollback_patch(inst.core_path, expected_version=version)
    if st.error:
        print(f"{tr('ОШИБКА: ')}{st.error}")
        return 1
    print(tr('Откат выполнен.'))
    for d in st.details:
        print(f"  * {d}")
    return 0


# ---------------------------------------------------------------------------
# Compatibility core (2.38 for newer Antigravity builds)
# ---------------------------------------------------------------------------
def cmd_compat_status(args) -> int:
    ci = compat.info()
    print(f"{tr('Совместимое ядро: ')}{ci['version'] or '?'}")
    if not ci["ok"]:
        print(f"{tr('  статус: ')}{tr('НЕ НАСТРОЕНО')}")
        if ci["error"]:
            print(f"  {tr('причина: ')}{ci['error']}")
        print(tr('Импорт: agpatch compat-import <путь к language_server.exe 2.38>'))
        return 2
    print(f"{tr('  статус: ')}{tr('ГОТОВО')}")
    print(f"{tr('  файл: ')}{ci['path']}")
    print(f"{tr('  версия: ')}{ci['version']}{tr('; состояние: ')}{ci['state']}")
    print(f"  SHA-256: {ci['sha256']}")
    print(f"{tr('  импортировано: ')}{ci['imported_at']}")
    inst = _pick_install(args.path)
    if inst:
        st = core.check_state(inst.core_path)
        needed = st.state == "unknown"
        print(f"{tr('  установленное ядро: ')}{st.state}"
              f"{tr('; подмена нужна: ')}{tr('да') if needed else tr('нет')}")
        if st.error:
            print(f"  {tr('ошибка: ')}{st.error}")
    return 0


def cmd_compat_import(args) -> int:
    result = compat.import_file(args.path, getattr(args, "version", "") or "")
    if not result["ok"]:
        print(f"{tr('ОШИБКА: ')}{result['error']}")
        return 1
    print(tr('Совместимая версия импортирована.'))
    for detail in result.get("details", []):
        print(f"  * {detail}")
    return 0


def cmd_compat_download(args) -> int:
    result = compat.download(getattr(args, "url", "") or "")
    if not result.get("ok"):
        print(f"{tr('ОШИБКА: ')}{result.get('error')}")
        return 1
    for detail in result.get("details", []):
        print(f"  * {detail}")
    return 0


def cmd_compat_setup(args) -> int:
    """One button: ensure the core is available, then swap and patch it."""
    inst = _pick_install(args.path)
    if not inst:
        print(tr('Antigravity не найдена.'))
        return 1
    st = core.check_state(inst.core_path)
    print(f"{tr('Установленное ядро: ')}{st.state}")
    if st.state == "patched":
        print(tr('Подмена не нужна: ядро уже пропатчено.'))
        return 0
    if st.state not in ("unknown", "unpatched"):
        print(f"{tr('ОШИБКА: ')}{tr('неподдерживаемое состояние ядра: ')}{st.state}")
        return 1
    if st.state == "unpatched":
        if not compat.available():
            print(tr('Для прямого патча ядро compat не требуется.'))
        try:
            core.ensure_app_closed(inst)
        except RuntimeError as exc:
            print(f"{tr('ОШИБКА: ')}{exc}")
            return 1
        ps = core.apply_patch(inst.core_path, app_version=core.read_app_version(inst))
        if ps.error or ps.state != "patched":
            print(f"{tr('ОШИБКА: ')}{ps.error or ps.state}")
            return 1
        print(f"{tr('Действие: ')}patched{tr(' | состояние: ')}{ps.state}")
        for detail in ps.details:
            print(f"  * {detail}")
        core.clear_compat_failure(inst.core_path)
        print(tr('Готово. Запускайте Antigravity через ярлык «Antigravity (RF)».'))
        return 0
    # Only now download: no need to fetch 220 MB if no swap is required.
    if not compat.available():
        result = compat.download(getattr(args, "url", "") or "")
        if not result.get("ok"):
            print(f"{tr('ОШИБКА: ')}{result.get('error')}")
            return 1
    ci = compat.info()
    if not ci["ok"]:
        print(f"{tr('ОШИБКА: ')}{ci['error']}")
        return 1
    try:
        core.ensure_app_closed(inst)
    except RuntimeError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    result = compat.install(inst)
    if result["error"]:
        print(f"{tr('ОШИБКА: ')}{result['error']}")
        return 1
    print(f"{tr('Действие: ')}{result['action']}{tr(' | состояние: ')}{result['state']}")
    for detail in result.get("details", []):
        print(f"  * {detail}")
    core.clear_compat_failure(inst.core_path)
    print(tr('Готово. Запускайте Antigravity через ярлык «Antigravity (RF)».'))
    return 0


def cmd_features(args) -> int:
    enable = getattr(args, "action", "enable") == "enable"
    fn = features.enable_remote_control if enable else features.disable_remote_control
    result = fn(force=bool(getattr(args, "force", False)))
    if not result.get("ok"):
        print(f"{tr('ОШИБКА: ')}{result.get('error')}")
        return 1
    from . import settings
    settings.save({"enable_remote_view": enable})
    print(f"{tr('Remote Control / QR: ')}"
          f"{tr('включён') if enable else tr('выключен')}")
    print(f"  app_storage: {result['path']}")
    print(f"  backup: {result['backup']}")
    print(tr('Перезапустите Antigravity, чтобы изменения применились.'))
    return 0


def cmd_compat_install(args) -> int:
    inst = _pick_install(args.path)
    if not inst:
        print(tr('Antigravity не найдена.'))
        return 1
    try:
        core.ensure_app_closed(inst)
    except RuntimeError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    result = compat.install(inst)
    if result["error"]:
        print(f"{tr('ОШИБКА: ')}{result['error']}")
        return 1
    print(f"{tr('Действие: ')}{result['action']}{tr(' | состояние: ')}{result['state']}")
    for detail in result.get("details", []):
        print(f"  * {detail}")
    return 0 if result["action"] in ("compat-patched", "compat-none") else 1


# ---------------------------------------------------------------------------
# Launch
# ---------------------------------------------------------------------------
def _launch_app(inst, local_proxy_port: int = 0) -> bool:
    """Start Antigravity, optionally through the local SOCKS5 bridge."""
    if not inst.app_exe or not os.path.isfile(inst.app_exe):
        return False
    env = os.environ.copy()
    # A parent shell may export this (e.g. VS Code tasks); Antigravity would
    # then start as a bare Node process and exit immediately.
    env.pop("ELECTRON_RUN_AS_NODE", None)
    from . import settings
    if settings.get("enable_remote_view", False):
        # Remote Control / pairing QR (needs the preview, which is on by default).
        env["AGY_DESKTOP_REMOTE_VIEW"] = "1"
    argv = [inst.app_exe]
    if local_proxy_port:
        # Chromium/Electron does not support userinfo in --proxy-server, and
        # argv is world-readable: the bridge stays a no-auth loopback relay.
        local = f"socks5://127.0.0.1:{local_proxy_port}"
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                    "http_proxy", "https_proxy", "all_proxy"):
            env[key] = local
        env["NO_PROXY"] = env["no_proxy"] = "localhost,127.0.0.1,::1"
        env["CLOUD_CODE_URL"] = "https://daily-cloudcode-pa.googleapis.com"
        argv += [f"--proxy-server={local}", "--disable-quic"]
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    if hasattr(subprocess, "CREATE_NO_WINDOW"):
        flags |= subprocess.CREATE_NO_WINDOW
    subprocess.Popen(argv, cwd=os.path.dirname(inst.app_exe) or None, env=env,
                     creationflags=flags)
    return True


def _first_working_proxy(timeout: float = 8.0):
    """Test stored proxies concurrently and return the first working one in list order.

    Every probe runs in a daemon thread, so a slow/dead proxy (for example SG/NL
    without VPN) never blocks the launch longer than ``timeout``.
    """
    items = proxies.all_proxies()
    if not items:
        return None, None
    results: dict[int, dict] = {}
    lock = threading.Lock()

    def probe(index: int, proxy) -> None:
        result = proxies.test(proxy, timeout=timeout)
        with lock:
            results[index] = result

    for index, proxy in enumerate(items):
        threading.Thread(target=probe, args=(index, proxy), daemon=True).start()

    deadline = time.time() + timeout + 2.0
    for index, proxy in enumerate(items):
        while index not in results and time.time() < deadline:
            time.sleep(0.05)
        result = results.get(index)
        if result is None:
            core.log(f"proxy auto-test {proxy.label}: TIMEOUT")
            continue
        core.log(f"proxy auto-test {proxy.label}: {'OK' if result['ok'] else 'FAIL'} "
                 f"{result['ip']} {result['country']} {result['error']}")
        if result["ok"]:
            return proxy, result
    return None, None


def _launch_through_proxy(inst, proxy, result) -> int:
    print(f"{tr('Прокси «')}{proxy.label}{tr('»: выход ')}{result['ip']} ({result['country']}"
          f"{', ' + result['city'] if result['city'] else ''})")
    try:
        core.ensure_app_closed(inst)
    except RuntimeError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    try:
        port = proxybridge.start_detached(proxy)
    except RuntimeError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    print(f"{tr('Локальный мост: socks5://127.0.0.1:')}{port}{tr(' (авторизация скрыта)')}")
    try:
        launched = _launch_app(inst, port)
    except Exception:
        try:
            proxybridge.stop_previous()
        except Exception:  # noqa: BLE001 - cleanup only
            pass
        raise
    if not launched:
        try:
            proxybridge.stop_previous()
        except Exception:  # noqa: BLE001 - cleanup only
            pass
        print(tr('Antigravity.exe не найден — запуск невозможен.'))
        return 1
    print(tr('Antigravity запущена через прокси.'))
    return 0


def _defender_auto() -> dict:
    """Defender exclusion helper for the hidden shortcut path.

    Auto-exclusion is opt-in (D1): by default we never change Defender settings
    without consent. We only log a short hint when the folder is not excluded,
    so the user can run ``defender-exclude`` (or enable the GUI checkbox) if
    they want to. With ``AGPATCH_DEFENDER_AUTO=1`` or the GUI setting enabled
    the previous automatic behaviour is restored.
    """
    try:
        if defender.auto_enabled():
            result = defender.auto_exclude()
        else:
            marker = os.path.join(core.APP_DIR, "defender-hint.txt")
            if os.path.exists(marker):
                return {"ok": True, "status": "skipped", "folder": defender.exe_folder(),
                        "scope": "", "targets": [], "error": ""}
            cached = defender.hint_cached()
            if cached is not None:
                if cached.get("covered"):
                    return {"ok": True, "status": "already",
                            "folder": cached.get("folder", defender.exe_folder()),
                            "scope": "", "targets": [], "error": ""}
                return {"ok": True, "status": "skipped", "folder": defender.exe_folder(),
                        "scope": "", "targets": [], "error": ""}
            try:
                info = defender.summary()
            except Exception as exc:  # noqa: BLE001 - never block launch
                defender.save_hint(covered=False, error=str(exc))
                return {"ok": True, "status": "skipped", "folder": defender.exe_folder(),
                        "scope": "", "targets": [], "error": ""}
            if info.get("ok") and info.get("covered"):
                defender.save_hint(covered=True)
                # Never leave a stale "hint already shown" marker behind when
                # the folder is covered: if the user later removes the
                # exclusion the hint must still be able to appear.
                try:
                    if os.path.exists(marker):
                        os.remove(marker)
                except OSError:
                    pass
                return {"ok": True, "status": "already",
                        "folder": info.get("folder", defender.exe_folder()),
                        "scope": info.get("scope", ""),
                        "targets": info.get("targets", []), "error": ""}
            if info.get("ok") and not info.get("covered"):
                defender.save_hint(covered=False)
                print(f"{tr('Defender: папка патчера, возможно, не в исключениях. ')}"
                      f"{tr('Проверьте: agpatch defender-status; добавить: agpatch defender-exclude. ')}"
                      f"{tr('Авто-исключение выключено по умолчанию (opt-in).')}")
                try:
                    os.makedirs(core.APP_DIR, exist_ok=True)
                    open(marker, "w", encoding="utf-8").close()
                except OSError:
                    pass
            else:
                defender.save_hint(covered=False, error=info.get("error", ""))
            return {"ok": True, "status": "skipped", "folder": defender.exe_folder(),
                    "scope": "", "targets": [], "error": ""}
    except Exception as exc:  # noqa: BLE001 - AV helper must never break launch
        core.log(f"defender auto: {type(exc).__name__}: {exc}")
        result = {"ok": False, "status": "error", "folder": defender.exe_folder(),
                  "scope": "", "targets": [], "error": str(exc)}
    status = str(result.get("status") or "")
    if status in ("added", "already"):
        print(f"{tr('Defender: папка ')}{result.get('folder')}{tr(' в исключениях ')}"
              f"({result.get('scope')}).")
    elif status not in ("cached", "skipped", "declined"):
        print(f"{tr('Defender: не удалось добавить исключение (')}{status}): "
              f"{result.get('error', '')}")
    return result


def cmd_check_run(args) -> int:
    """Shortcut mode: detect updates, patch if needed, then auto-pick a non-RU exit."""
    installs = core.find_installs(args.path)
    if not installs:
        core.log(tr('check-run: Antigravity не найдена'))
        return 1

    if not getattr(args, "no_defender", False):
        _defender_auto()

    results = []
    for inst in installs:
        res = core.ensure_patched(inst, close_app=True)
        results.append(res)
        print(f"check-run: {inst.core_path} v{res['version'] or '?'} "
              f"{res['state']} ({res['action']})")
        if res["action"] == "close-failed":
            print(f"{tr('check-run: ')}{res['error'] or tr('не удалось закрыть Antigravity')}")
            return 1
        if res["closed"]:
            core.log(tr('check-run: закрыты процессы: ') + ", ".join(res["closed"]))

    primary = results[0]
    inst = installs[0]
    if primary["state"] == "unknown":
        core.warn_once(
            f"unsupported:{primary['version'] or primary['path']}",
            "Antigravity (RF)",
            f"{tr('После обновления Antigravity изменилась защита.\n')}"
            f"{tr('Автопатч не смог найти сигнатуру в language_server.exe.\n\n')}"
            f"{tr('Скачайте свежий патчер: lowik.watch или Telegram @LowiK_Live.')}",
        )
    if primary["state"] not in ("patched", "unknown"):
        core.log(f"{tr('check-run: состояние ')}{primary['state']}{tr(', запуск отменён')}")
        return 1

    explicit = (getattr(args, "proxy", "") or "").strip()
    no_proxy = bool(getattr(args, "no_proxy", False))
    vpn_only = bool(getattr(args, "vpn_only", False))

    # A stale hosts block can outlive its SNI node: TCP works, TLS fails, and
    # Antigravity dies with ``loadCodeAssist: EOF``. Probe the first pin before
    # launching and never start blind into a dead node.
    ds = netcfg.dns_status_fast()
    pins = ds.get("pinned") or []
    pins_broken = False
    health: dict = {}
    if not vpn_only and ds.get("hosts_active") and pins:
        health = netcfg.pin_health(pins, timeout=3.0)
        if health["checked"] and not health["ok"]:
            pins_broken = True
            core.log(f"{tr('check-run: hosts-узел ')}{health['ip']} ({health['host']}) "
                     f"{tr('не проходит TLS; пинов: ')}{health['count']}")
            print(f"{tr('check-run: ВНИМАНИЕ — hosts-узел ')}{health['ip']} "
                  f"({health['host']}{tr(') не проходит TLS. ')}"
                  f"{tr('Antigravity не загрузит модели, пока трафик идёт на этот узел.')}")

    if vpn_only and ds.get("hosts_active") and pins:
        core.log(tr('check-run: vpn-only, но hosts-пины активны'))
        print(f"{tr('check-run: ВНИМАНИЕ — активны hosts-пины. ')}"
              f"{tr('Сначала выполните vpn-only, иначе трафик пойдёт через подменённый узел.')}"
              f"{tr(' Выполните: agpatch vpn-only (или agpatch dns-rollback), затем перезапустите приложение.')}")
        return 1

    if vpn_only and explicit:
        print(tr('check-run: в режиме VPN явный прокси игнорируется.'))
        explicit = ""
    proxy = None
    if explicit:
        proxy = proxies.resolve(explicit, allow_inline=True)
        if proxy is None:
            safe = _safe_proxy_text(explicit)
            core.log(f"{tr('check-run: не удалось разобрать прокси ')}{safe}")
            print(f"{tr('check-run: не удалось разобрать прокси ')}{safe}")
            return 1

    if not vpn_only and pins_broken and proxy is None and no_proxy and not explicit:
        core.warn_once(
            f"pins-dead-noproxy:{health['ip']}:{health['host']}",
            "Antigravity (RF)",
            f"{tr('DNS-обход включён, но подменённый узел не отвечает (TLS).\n')}"
            f"{tr('Antigravity не сможет загрузить модели.\n\n')}"
            f"{tr('Откатите DNS-обход кнопкой «Откатить DNS» (нужен администратор) ')}"
            f"{tr('или запускайте через прокси.')}",
        )
        core.log(tr('check-run: мёртвые hosts-пины, но задан --no-proxy — запуск без прокси'))
    elif not vpn_only and pins_broken and proxy is None:
        proxy, _proxy_result = _first_working_proxy()
        if proxy is None:
            core.warn_once(
                f"pins-dead:{health['ip']}:{health['host']}",
                "Antigravity (RF)",
                f"{tr('DNS-обход включён, но подменённый узел не отвечает (TLS).\n')}"
                f"{tr('Ни один прокси не ответил, поэтому запуск отменён.\n\n')}"
                f"{tr('Откатите DNS-обход кнопкой «Откатить DNS» (нужен администратор), ')}"
                f"{tr('затем запустите Antigravity снова.')}",
            )
            core.log(tr('check-run: мёртвые hosts-пины и нет рабочего прокси — запуск отменён'))
            print(tr('check-run: запуск отменён — мёртвые hosts-пины и нет рабочего прокси.'))
            return 1
        core.log(f"{tr('check-run: мёртвые hosts-пины — аварийный запуск через прокси ')}{proxy.label}")
        print(f"{tr('check-run: аварийный запуск через прокси «')}{proxy.label}» "
              f"{tr('(hosts-узел не отвечает).')}")
        core.warn_once(
            f"pins-dead-proxy:{health['ip']}:{health['host']}",
            "Antigravity (RF)",
            f"{tr('DNS-обход включён, но подменённый узел не отвечает (TLS).\n')}"
            f"{tr('Antigravity запускается через прокси, чтобы работали модели.\n\n')}"
            f"{tr('Чтобы вернуть быстрый запуск, откатите DNS-обход кнопкой ')}"
            f"{tr('«Откатить DNS» (нужен администратор).')}",
        )
    elif not vpn_only and proxy is None and not explicit and not no_proxy:
        info = region.check_region()
        core.log(f"{tr('check-run: выход ')}{info['ip']} ({info['country']})")
        if info["country"] == "?" or region.is_ru(info):
            proxy, _result = _first_working_proxy()

    if proxy is not None and not vpn_only:
        result = proxies.test(proxy)
        if not result["ok"]:
            core.log(f"{tr('check-run: прокси ')}{proxy.label}{tr(' не работает (')}{result['error']})")
            if pins_broken:
                core.warn_once(
                    f"pins-dead-proxy-fail:{health['ip']}:{health['host']}",
                    "Antigravity (RF)",
                    f"{tr('DNS-обход включён, но подменённый узел не отвечает (TLS), ')}"
                    f"{tr('а выбранный прокси не работает.\n\n')}"
                    f"{tr('Откатите DNS-обход кнопкой «Откатить DNS» (нужен администратор) ')}"
                    f"{tr('или выберите другой прокси.')}",
                )
            print(tr('check-run: прокси не работает — запуск отменён (используйте --no-proxy, чтобы запустить напрямую).'))
            return 1
        try:
            core.ensure_app_closed(inst)
        except RuntimeError as exc:
            print(f"{tr('check-run: ')}{exc}")
            return 1
        try:
            port = proxybridge.start_detached(proxy)
        except RuntimeError as exc:
            core.log(f"{tr('check-run: мост не запустился: ')}{exc}")
            print(tr('check-run: мост не запустился — запуск отменён.'))
            return 1
        try:
            launched = _launch_app(inst, port)
        except Exception:
            try:
                proxybridge.stop_previous()
            except Exception:  # noqa: BLE001 - cleanup only
                pass
            raise
        if not launched:
            try:
                proxybridge.stop_previous()
            except Exception:  # noqa: BLE001 - cleanup only
                pass
        return 0 if launched else 1
    try:
        core.ensure_app_closed(inst)
    except RuntimeError as exc:
        print(f"{tr('check-run: ')}{exc}")
        return 1
    return 0 if _launch_app(inst) else 1


def cmd_run(args) -> int:
    inst = _pick_install(args.path)
    if not inst:
        print(tr('Antigravity не найдена.'))
        return 1
    if not getattr(args, "no_defender", False):
        _defender_auto()
    spec = (getattr(args, "proxy", "") or "").strip()
    if not spec and getattr(args, "fallback", False):
        proxy, result = _first_working_proxy()
        if not proxy:
            print(tr('Ни один прокси не отвечает.'))
            return 1
        return _launch_through_proxy(inst, proxy, result)
    if spec:
        proxy = proxies.resolve(spec)
        if proxy is None:
            print(f"{tr('Прокси должен быть вида socks5://user:pass@host:port ')}"
                  f"{tr('или именем из списка (agpatch proxy-list).')}")
            return 2
        result = proxies.test(proxy)
        if not result["ok"]:
            print(f"{tr('Прокси не работает: ')}{result['error']}")
            return 1
        return _launch_through_proxy(inst, proxy, result)
    info = region.check_region()
    print(f"{tr('Текущий выход: ')}{info['ip']} ({info['country']})")
    if region.is_ru(info):
        print(tr('Совет: используйте «Запустить через прокси…» или agpatch run --fallback.'))
    try:
        core.ensure_app_closed(inst)
    except RuntimeError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    return 0 if _launch_app(inst) else 1


def cmd_region(args) -> int:
    info = region.check_region()
    if info["country"] == "?":
        print(tr('Не удалось определить внешний IP/регион (нет доступа к гео-сервисам).'))
        return 1
    print(f"{tr('Внешний IP: ')}{info['ip']}")
    print(f"{tr('Страна выхода: ')}{info['country']}{tr(' (источник: ')}{info['source']})")
    if region.is_ru(info):
        print(f"{tr('ВНИМАНИЕ: Google увидит локацию RU. Серверная проверка лицензии Antigravity (2.34+) ')}"
              f"{tr('ответит SUBSCRIPTION_REQUIRED / Location not eligible. Нужен VPN или прокси с выходом не в РФ.')}")
        return 2
    print(tr('Регион не RU — серверная проверка локации должна пройти.'))
    return 0


# ---------------------------------------------------------------------------
# Proxies
# ---------------------------------------------------------------------------
def cmd_proxy_list(args) -> int:
    items = proxies.all_proxies()
    if not items:
        print(tr('Прокси не настроены. Добавьте свои: agpatch proxy-add или кнопка «Импорт SOCKS5».'))
        return 1
    print(f"{'#':>2}  {tr('название'):28s} {tr('тип'):10s}{tr(' адрес')}")
    for index, proxy in enumerate(items, 1):
        print(f"{index:>2}  {proxy.label:28s} {proxy.kind:10s} {proxy.endpoint()}")
    return 0


def cmd_proxy_add(args) -> int:
    try:
        proxy = proxies.add(args.url, getattr(args, "name", "") or "")
    except ValueError as exc:
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    print(f"{tr('Добавлен прокси: ')}{proxy.label} — {proxy.endpoint()}")
    if not getattr(args, "no_test", False):
        result = proxies.test(proxy)
        if result["ok"]:
            print(f"{tr('Проверка: OK, выход ')}{result['ip']} ({result['country']}, {result['city']}), {result['ms']}{tr(' мс')}")
            return 0
        print(f"{tr('Проверка: НЕ РАБОТАЕТ — ')}{result['error']}")
        return 2
    return 0


def cmd_proxy_remove(args) -> int:
    if not (args.name or "").strip():
        print(tr('Имя прокси не указано.'))
        return 2
    if proxies.remove(args.name):
        print(tr('Прокси удалён.'))
        return 0
    print(tr('Прокси не найден (встроенный прокси удалить нельзя).'))
    return 1


def cmd_proxy_import(args) -> int:
    max_items = int(getattr(args, "max", 20) or 20)
    try:
        added = proxies.import_hub_proxies(max_items=max_items)
    except Exception as exc:  # noqa: BLE001 - network error must be reported, not crash
        print(f"{tr('Не удалось импортировать прокси: ')}{exc}")
        return 1
    if not added:
        print(tr('Новых прокси нет.'))
        return 2
    print(f"{tr('Импортировано прокси: ')}{len(added)}")
    for name in added:
        print(f"  {name}")
    print(tr('Они помечены как временные и удаляются кнопкой «Удалить временные».'))
    return 0


def cmd_proxy_remove_temp(args) -> int:
    removed = proxies.remove_temporary()
    if not removed:
        print(tr('Временных прокси нет.'))
        return 2
    print(f"{tr('Удалено временных прокси: ')}{removed}")
    return 0


def cmd_proxy_test(args) -> int:
    if getattr(args, "name", ""):
        proxy = proxies.resolve(args.name)
        if proxy is None:
            print(tr('Прокси не найден.'))
            return 1
        targets = [proxy]
    else:
        targets = proxies.all_proxies()
    timeout = float(getattr(args, "timeout", 12) or 12)
    failures = 0
    for proxy in targets:
        if getattr(args, "bridge", False):
            result = _test_through_bridge(proxy, timeout)
        else:
            result = proxies.test(proxy, timeout=timeout)
        if result["ok"]:
            print(f"{proxy.label:28s}{tr(' OK   выход ')}{result['ip']} ({result['country']}"
                  f"{', ' + result['city'] if result['city'] else ''}), {result['ms']}{tr(' мс')}")
        else:
            failures += 1
            print(f"{proxy.label:28s} FAIL {result['error']}")
    return 0 if failures == 0 else 2


def _test_through_bridge(proxy, timeout: float) -> dict:
    bridge = proxybridge.Bridge(proxy)
    port = bridge.start()
    local = proxies.Proxy(url=f"socks5://127.0.0.1:{port}", scheme="socks5",
                          host="127.0.0.1", port=port)
    try:
        return proxies.test(local, timeout=timeout)
    finally:
        bridge.stop()


def cmd_proxy_stop(args) -> int:
    was_running = proxybridge.status().get("running", False)
    try:
        stopped = proxybridge.stop_previous()
    except Exception as exc:  # noqa: BLE001 - surfaced as an error, not "not running"
        print(f"{tr('ОШИБКА: ')}{exc}")
        return 1
    if stopped:
        if proxybridge.status().get("running", False):
            print(tr('ОШИБКА: прокси-мост всё ещё работает после остановки.'))
            return 1
        print(tr('Прокси-мост остановлен.') if was_running else tr('Прокси-мост не был запущен.'))
        return 0 if was_running else 2
    print(tr('ОШИБКА: не удалось остановить прокси-мост.'))
    return 1


def cmd_vpn_only(args) -> int:
    """Disable all bypasses: rollback DNS and stop the proxy bridge.

    Leaves only the binary patch, so Antigravity works through a normal VPN
    without any DNS pinning or local proxy. Elevates via UAC when needed.
    """
    if not netcfg.is_admin():
        print(tr('Требуются права администратора — запрашиваю UAC…'))
        if getattr(sys, "frozen", False):
            exe = sys.executable
            arglist = "'vpn-only'"
        else:
            # Running from source: re-launch the real entry point, not sys.argv[0]
            # (which is a .py file and would open in an editor on ShellExecute).
            exe = sys.executable
            entry = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "antigravity_easy_patch.py")
            if os.path.isfile(entry):
                arglist = _ps_quote(entry) + " 'vpn-only'"
            else:
                print(tr('Не найден entry point для повышения прав — отмена.'))
                return 1
        outer = (
            "$p = Start-Process -FilePath " + _ps_quote(exe) +
            " -ArgumentList " + arglist + " -Verb RunAs -WindowStyle Hidden -Wait -PassThru; "
            "exit $p.ExitCode"
        )
        rc, _out, err = _ps(outer, timeout=120.0)
        if rc != 0:
            print(tr('Не удалось получить права администратора: ') + (err or f"rc={rc}"))
            return 1
        print(f"{tr('Режим только VPN: DNS-обход отключён, прокси-мост остановлен. ')}"
              f"{tr('Используется только бинарный патч — БЕЗ VPN приложение не получит API. ')}"
              f"{tr('Включите VPN перед запуском Antigravity.')}")
        return 0
    rc1 = cmd_dns_rollback(args)
    rc2 = cmd_proxy_stop(args)
    if rc1 != 0 or rc2 == 1 or proxybridge.status().get("running", False):
        print(tr('Режим только VPN не завершён полностью — проверьте DNS и прокси-мост.'))
        return 1
    print(f"{tr('Режим только VPN: DNS-обход отключён, прокси-мост остановлен. ')}"
          f"{tr('Используется только бинарный патч — БЕЗ VPN приложение не получит API. ')}"
          f"{tr('Включите VPN перед запуском Antigravity.')}")
    return 0

def cmd_proxy_bridge(args) -> int:
    spec = (getattr(args, "upstream", "") or "").strip()
    if "@" in spec:
        print(tr('Учётные данные upstream нельзя передавать в argv — используйте AGPATCH_BRIDGE_UPSTREAM.'))
        return 2
    if spec:
        proxy = proxies.resolve(spec)
    else:
        # The launcher passes credentials through the environment so the
        # password never appears in Win32_Process.CommandLine.
        raw = os.environ.pop(proxybridge.UPSTREAM_ENV, "")
        proxy = proxybridge.proxy_from_env(raw) if raw else None
    if proxy is None:
        print(tr('Не задан upstream-прокси (--upstream или AGPATCH_BRIDGE_UPSTREAM).'))
        return 2
    return proxybridge.serve(proxy, int(args.port), getattr(args, "watch", "") or "")


# ---------------------------------------------------------------------------
# DNS bypass
# ---------------------------------------------------------------------------
def _dns_report(stream, quick: bool = False) -> int:
    from . import data, dnstest
    timeout = 7.0 if quick else 8.0
    # Hard ceiling for the whole run: a slow resolver must not keep the GUI
    # "Test DNS" button busy for minutes, even in quick mode.
    total = 45.0 if quick else 300.0
    deadline = time.monotonic() + total
    entries = list(dnsstore.all_resolvers())
    working = []
    # Daemon threads + a queue: a hung resolver must not keep the CLI process
    # alive after the hard deadline (ThreadPoolExecutor threads are joined by
    # the interpreter at exit, which made the timeout non-hard).
    results: queue.Queue = queue.Queue()

    def probe(entry: dict) -> None:
        try:
            result = dnstest.test_resolver(
                entry, data.BYPASS_TEST_DOMAINS,
                timeout=timeout, quick=quick, deadline=deadline)
        except Exception as exc:  # noqa: BLE001 - one resolver must not abort the report
            result = {"__error__": str(exc)}
        results.put((entry, result))

    for entry in entries:
        threading.Thread(target=probe, args=(entry,), daemon=True).start()

    timed_out = False
    for _ in entries:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            entry, result = results.get(timeout=remaining)
        except queue.Empty:
            timed_out = True
            break
        if time.monotonic() >= deadline:
            timed_out = True
            break
        if "__error__" in result:
            stream.write(f"\n{entry['name']} ({entry['host']}"
                         f"{tr(')\n  ошибка теста: ')}{result['__error__']}\n")
            stream.flush()
            continue
        protocols = ", ".join(
            f"{PROTOCOL_LABELS.get(name, name)} "
            f"{'OK' if info['ok'] else 'FAIL'}"
            for name, info in result["transports"].items()
        )
        stream.write(f"\n{result['name']} ({result['host']})\n")
        stream.write(f"{tr('  протоколы: ')}{protocols}\n")
        for domain, info in result["domains"].items():
            if not info.get("ok"):
                stream.write(f"  {domain:38s}{tr(' нет ответа: ')}{info.get('error', '')[:60]}\n")
                continue
            tagged = []
            for ip in info["answers"][:4]:
                tagged.append(f"{ip}{'' if dnstest.is_google_ip(ip) else tr(' [прокси]')}")
            stream.write(f"  {domain:38s} {', '.join(tagged)}\n")
        if result["live_pairs"]:
            stream.write(tr('  ЖИВЫЕ прокси: ')
                         + "; ".join(f"{d}@{ip}" for d, ip in result["live_pairs"]) + "\n")
        # dnstest marks a resolver working only when a *geo-blocked* domain
        # from BYPASS_REQUIRED_DOMAINS was substituted with a valid proxy.
        if result["working"]:
            working.append(result["name"])
        else:
            stream.write(f"{tr('  обход: НЕ РАБОТАЕТ — ')}{result['note']}\n")
        stream.flush()
    if timed_out:
        stream.write(tr('общий таймаут — показываю доступные результаты') + "\n")
        stream.flush()
    stream.write(tr('\nИтог: '))
    if working:
        stream.write(tr('рабочие DNS для обхода: ') + ", ".join(working) + "\n")
    else:
        stream.write(f"{tr('сейчас ни один DNS-провайдер из «Обход геоблока» не работает для Gemini. ')}"
                     f"{tr('Используйте свой SOCKS5-прокси.\n')}")
    stream.flush()
    return 0 if working else 2

def cmd_dns_test(args):
    return _dns_report(sys.stdout, quick=getattr(args, "quick", False))


def cmd_dns_apply(args) -> int:
    if not netcfg.is_admin():
        print(tr('Нужны права администратора (запустите от администратора).'))
        return 1
    print(tr('Проверяю DNS-резолверы и TLS-сертификаты…'))
    rep = netcfg.apply_dns(dry_run=args.dry_run, allow_frontend=getattr(args, "frontend", False))
    if rep["error"]:
        print(f"{tr('ОШИБКА: ')}{rep['error']}")
        for h, rows in rep.get("probes", {}).items():
            print(f"  {h}: {'; '.join(rows) if rows else tr('нет живых фронтендов')}")
        return 1
    if rep.get("mode") == "doh":
        print(f"{tr('Режим: DoH-резолвер «')}{rep['resolver']}{tr('» (проверенная подмена, hosts-закрепление)')}")
        print(tr('Закреплённые домены:'))
        for host, ip in rep.get("pins", {}).items():
            print(f"  {host} -> {ip}")
    else:
        print(tr('Режим: сканирование SNI-фронтидов'))
        print(tr('Проверенные фронтенды:'))
        for h, rows in rep.get("probes", {}).items():
            print(f"  {h}: {'; '.join(rows)}")
    if args.dry_run:
        print(tr('(dry-run: изменений не внесено)'))
        print(rep["hosts"])
        return 0
    if rep.get("mode") == "doh":
        print(f"{tr('hosts обновлён; старых NRPT-правил удалено: ')}{rep.get('nrpt_removed', 0)}")
    else:
        print(f"{tr('hosts обновлён; NRPT-правил добавлено: ')}{len(rep['nrpt'])}")
    return 0


def cmd_dns_rollback(args) -> int:
    if not netcfg.is_admin():
        print(tr('Нужны права администратора.'))
        return 1
    rep = netcfg.rollback_dns()
    print(f"{tr('hosts-блок удалён: ')}{rep['hosts_removed']}{tr('; NRPT-правил удалено: ')}{rep['nrpt_removed']}")
    if rep.get("error"):
        print(f"{tr('ОШИБКА: ')}{rep['error']}")
        return 1
    return 0


def cmd_dns_list(args) -> int:
    from . import data
    print(f"{tr('Встроенные DNS-провайдеры «Обход геоблока» ')}"
          f"{tr('(список проверен ')}{data.BYPASS_RESOLVERS_CHECKED}):")
    for e in data.BYPASS_RESOLVERS:
        print(f"{tr('  [встр] ')}{e['name']}")
    user = dnsstore.list_user()
    if user:
        print(tr('Пользовательские DNS-серверы:'))
        for e in user:
            transports = []
            if e.get("doh"):
                transports.append("DoH")
            if e.get("supports_udp"):
                transports.append("UDP")
            if e.get("supports_dot"):
                transports.append("DoT")
            if e.get("doq"):
                transports.append("DoQ")
            print(f"  [user] {e['name']}: {', '.join(transports) or '?'}  host={e.get('host')}")
    else:
        print(tr('Пользовательские DNS-серверы не добавлены.'))
    return 0


def cmd_dns_add(args) -> int:
    try:
        entry = dnsstore.normalize(
            getattr(args, "name", ""),
            getattr(args, "type", ""),
            getattr(args, "value", ""),
            host=getattr(args, "host", "") or "",
            bootstrap=getattr(args, "bootstrap", "") or "",
        )
    except ValueError as exc:
        print(str(exc))
        return 1
    dnsstore.add(entry)
    print(f"{tr('Добавлен DNS-сервер: ')}{entry['name']} ({entry.get('host')})")
    print(tr('Проверьте его командой: agpatch dns-test'))
    return 0


def cmd_dns_remove(args) -> int:
    name = getattr(args, "name", "")
    if dnsstore.remove(name):
        print(f"{tr('Удалён DNS-сервер: ')}{name}")
        return 0
    print(f"{tr('DNS-сервер «')}{name}{tr('» не найден.')}")
    return 1


def _native_dns_answers(host: str, timeout: float = 5.0) -> "list[str]":
    """True native A records via Cloudflare DoH, bypassing hosts/NRPT.

    1.1.1.1 is dialled directly, so neither the system resolver nor a hosts
    pin can influence the answer.
    """
    from . import dnstest
    try:
        result = dnstest.query_doh(
            "https://cloudflare-dns.com/dns-query", host, "A",
            ip="1.1.1.1", timeout=timeout,
        )
    except (OSError, ValueError):
        return []
    return [ip for _rtype, ip in result.get("answers", [])]


def _defender_folder(value: str = "") -> str:
    raw = (value or "").strip()
    if raw and os.path.isfile(raw):
        return os.path.dirname(os.path.abspath(raw))
    return os.path.abspath(raw or defender.exe_folder())


def cmd_defender_status(args) -> int:
    folder = _defender_folder(getattr(args, "folder", ""))
    if not os.path.isdir(folder):
        print(f"{tr('Папка не найдена: ')}{folder}")
        return 1
    info = defender.summary(folder)
    print(f"{tr('Папка патчера: ')}{info['folder']}")
    if not info["ok"]:
        print(f"{tr('Microsoft Defender: недоступен (')}{info['error']})")
        return 2
    print(f"Microsoft Defender: {tr('включён') if info['enabled'] else tr('выключен')}; "
          f"Tamper Protection: {tr('вкл') if info['tamper'] else tr('выкл')}; "
          f"{tr('режим: ')}{info['running_mode'] or '?'}")
    scope_label = tr('папка целиком') if info["scope"] == "folder" else tr('только файлы патчера')
    print(f"{tr('Область исключения: ')}{scope_label}")
    for target in info["targets"]:
        print(f"  {target}")
    if info["covered"]:
        print(tr('Статус: папка/файлы уже в исключениях.'))
        return 0
    print(tr('Статус: НЕ в исключениях. Добавьте: agpatch defender-exclude'))
    return 2


def cmd_defender_exclude(args) -> int:
    folder = _defender_folder(getattr(args, "folder", ""))
    remove = bool(getattr(args, "remove", False))
    files_only = bool(getattr(args, "files_only", False))
    force_folder = bool(getattr(args, "force_folder", False))
    scope, targets = defender._scope_and_targets(folder, files_only=files_only,
                                                 force_folder=force_folder)
    print(f"{tr('Папка: ')}{folder}")
    print(f"{tr('Область: ')}{tr('папка целиком') if scope == 'folder' else tr('только файлы патчера')}")
    for target in targets:
        print(f"  {target}")
    if not targets:
        print(tr('В папке нет файлов патчера — исключать нечего.'))
        return 1
    if force_folder and defender.is_broad_folder(folder):
        print(f"{tr('ВНИМАНИЕ: выбрана широкая папка (профиль/Desktop/Downloads/Temp). ')}"
              f"{tr('Исключение всей папки заметно снижает защиту; используйте осознанно.')}")

    if getattr(args, "dry_run", False):
        print(tr('Проверяю Defender…'))
        info = defender.status()
        if not info.get("ok"):
            print(f"{tr('Microsoft Defender недоступен: ')}{info.get('error')}")
            return 2
        covered = defender._covered(targets, info.get("Exclusions", []))
        print(f"{tr('Сейчас: ')}{tr('в исключениях') if covered else tr('НЕ в исключениях')}.")
        print(tr('Режим --dry-run: изменения не вносились.'))
        return 0

    print(tr('Проверяю Defender…'))
    if not defender.is_admin() and not getattr(args, "no_elevate", False):
        print(tr('Запрашиваю права администратора (UAC)…'))
    result = defender.ensure_exclusion(
        folder,
        elevate=not bool(getattr(args, "no_elevate", False)),
        files_only=files_only,
        force_folder=force_folder,
        remove=remove,
    )
    status_text = str(result.get("status") or "")
    print(f"{tr('Результат: ')}{status_text} ({result.get('scope')})")
    if result.get("ok"):
        if status_text == "already":
            print(tr('Папка уже была в исключениях — ничего не менял.'))
        elif status_text == "already-absent":
            print(tr('Исключения уже не было — ничего не менял.'))
        elif status_text == "removed":
            print(tr('Исключение удалено.'))
        else:
            print(tr('Готово: Microsoft Defender больше не будет сканировать эти пути.'))
        return 0
    print(f"{tr('Не удалось: ')}{result.get('error') or status_text}")
    print(f"{tr('Добавьте вручную: Windows Security → Virus & threat protection → ')}"
          "Manage settings → Exclusions → Add folder.")
    print(f"{tr('Журнал: ')}{defender.LOG_PATH}")
    return 2 if status_text in ("declined", "tamper", "unavailable",
                                "elevation", "unknown") else 1


def cmd_diagnostics(args) -> int:
    import concurrent.futures

    from . import data
    info = region.check_region()
    print(f"{tr('Регион выхода: ')}{info['country']} ({info['ip']})")
    if region.is_ru(info):
        hosts_active = bool(netcfg.dns_status_fast().get("hosts_active"))
        if hosts_active:
            print(f"{tr('  ! Прямой выход RU; домены API идут через подменённый узел (hosts) — вход обычно проходит. ')}"
                  f"{tr('Для гарантии используйте VPN/прокси.')}")
        else:
            print(tr('  ! Google увидит RU: серверная лицензия Antigravity 2.34+ будет недоступна (нужен VPN/прокси)'))
    print(tr('\nПрокси:'))
    items = proxies.all_proxies()
    if items:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(items))) as pool:
            tested = list(pool.map(lambda proxy: proxies.test(proxy, timeout=8.0), items))
    else:
        tested = []
    for proxy, result in zip(items, tested):
        if result["ok"]:
            print(f"  {proxy.label:28s} OK   {result['ip']} ({result['country']}), {result['ms']}{tr(' мс')}")
        else:
            print(f"  {proxy.label:28s} FAIL {result['error']}")
    pins = {host: ip for ip, host in netcfg.dns_status_fast().get("pinned", [])}
    print(tr('\nСистемный резолвер (учитывает hosts/NRPT):'))
    for host in data.AGENT_DOMAINS:
        try:
            ip = socket.gethostbyname(host)
            tag = " [hosts]" if pins.get(host) == ip else ""
            print(f"  {host} -> {ip}{tag}", end="")
            ms = netcfg.probe_frontend(ip, host)
            print(" TLS OK" if ms is not None else " TLS FAIL", end="")
            print(f" ({ms} ms)" if ms is not None else "")
        except OSError as exc:
            print(f"  {host} -> DNS FAIL ({exc})")
    print(tr('\nНативный DNS (Cloudflare DoH через 1.1.1.1, без hosts):'))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        native = list(pool.map(_native_dns_answers, data.AGENT_DOMAINS))
    for host, answers in zip(data.AGENT_DOMAINS, native):
        print(f"  {host} -> {', '.join(answers[:3]) if answers else tr('нет ответа')}")
    print(tr('\nDNS-обход (кратко):'))
    _dns_report(sys.stdout, quick=True)
    print("\nMicrosoft Defender:")
    try:
        dinfo = defender.summary()
        if not dinfo["ok"]:
            print(f"{tr('  недоступен: ')}{dinfo['error']}")
        else:
            print(f"  {tr('включён') if dinfo['enabled'] else tr('выключен')}, "
                  f"Tamper Protection: {tr('вкл') if dinfo['tamper'] else tr('выкл')}, "
                  f"{tr('режим: ')}{dinfo['running_mode'] or '?'}")
            print(f"{tr('  папка патчера: ')}{tr('в исключениях') if dinfo['covered'] else tr('НЕ в исключениях')} "
                  f"({dinfo['folder']})")
    except Exception as exc:  # noqa: BLE001 - diagnostics must survive AV oddities
        print(f"{tr('  проверка не удалась: ')}{type(exc).__name__}: {exc}")
    return 0


def cmd_export_vbs(args) -> int:
    directory = (getattr(args, "dir", "") or "").strip()
    if not directory:
        print(tr('Не указан каталог для VBS (--dir).'))
        return 2
    path = shortcut.export_portable_vbs(directory)
    print(f"{tr('Портативный VBS создан: ')}{path}")
    return 0


def cmd_shortcut(args) -> int:
    inst = _pick_install(args.path)
    if not inst or not inst.app_exe:
        print(tr('Antigravity.exe не найден — ярлык создать нельзя.'))
        return 1
    if not getattr(sys, "frozen", False):
        print(tr('Ярлык можно создать только из собранного exe.'))
        return 1
    # Running as agpatch.exe: target the windowed GUI build instead, otherwise
    # every shortcut launch flashes a console window.
    exe = shortcut.preferred_exe(sys.executable)
    location = getattr(args, "location", "both") or "both"
    export_dir = getattr(args, "export_vbs", "") or ""
    lnk = shortcut.create_shortcut(exe, inst.app_exe, location=location,
                                   export_vbs_dir=export_dir)
    print(f"{tr('Ярлык создан:\\n')}{lnk}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="antigravity-easy-patch", description=tr('Патч региональной блокировки Antigravity'))
    p.add_argument("--path", default="", help=tr('путь к language_server.exe (для тестов/нестандартных путей)'))
    p.add_argument("--version", action="version", version=f"antigravity-easy-patch {__version__}")
    p.add_argument("--lang", choices=["ru", "en", "auto"], default=None,
                   help=tr('язык интерфейса (ru/en/auto)'))
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("status").set_defaults(func=cmd_status)
    s = sub.add_parser("apply"); s.add_argument("-f", "--force", action="store_true"); s.set_defaults(func=cmd_apply)
    sub.add_parser("rollback").set_defaults(func=cmd_rollback)
    sub.add_parser("compat-status").set_defaults(func=cmd_compat_status)
    s = sub.add_parser("features-enable"); s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_features, action="enable")
    s = sub.add_parser("features-disable"); s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_features, action="disable")
    s = sub.add_parser("compat-download"); s.add_argument("--url", default="")
    s.set_defaults(func=cmd_compat_download)
    s = sub.add_parser("compat-setup"); s.add_argument("--url", default="")
    s.set_defaults(func=cmd_compat_setup)
    s = sub.add_parser("compat-import"); s.add_argument("path")
    s.add_argument("--version", default=""); s.set_defaults(func=cmd_compat_import)
    sub.add_parser("compat-install").set_defaults(func=cmd_compat_install)
    s = sub.add_parser("check-run"); s.add_argument("--proxy", default=""); s.add_argument("--no-proxy", action="store_true")
    s.add_argument("--no-defender", action="store_true"); s.add_argument("--vpn-only", action="store_true")
    s.set_defaults(func=cmd_check_run)
    s = sub.add_parser("run"); s.add_argument("--proxy", default=""); s.add_argument("--fallback", action="store_true")
    s.add_argument("--no-defender", action="store_true"); s.set_defaults(func=cmd_run)
    sub.add_parser("region").set_defaults(func=cmd_region)
    sub.add_parser("proxy-list").set_defaults(func=cmd_proxy_list)
    s = sub.add_parser("proxy-add"); s.add_argument("url"); s.add_argument("--name", default="")
    s.add_argument("--no-test", action="store_true"); s.set_defaults(func=cmd_proxy_add)
    s = sub.add_parser("proxy-remove"); s.add_argument("name"); s.set_defaults(func=cmd_proxy_remove)
    s = sub.add_parser("proxy-import"); s.add_argument("--max", type=int, default=20); s.set_defaults(func=cmd_proxy_import)
    sub.add_parser("proxy-remove-temp").set_defaults(func=cmd_proxy_remove_temp)
    s = sub.add_parser("proxy-test"); s.add_argument("--name", default="")
    s.add_argument("--timeout", type=float, default=12.0); s.add_argument("--bridge", action="store_true")
    s.set_defaults(func=cmd_proxy_test)
    sub.add_parser("proxy-stop").set_defaults(func=cmd_proxy_stop)
    sub.add_parser("vpn-only").set_defaults(func=cmd_vpn_only)
    s = sub.add_parser("proxy-bridge")
    s.add_argument("--upstream", default="", help=tr('URL upstream; обычно передаётся через окружение'))
    s.add_argument("--port", type=int, required=True); s.add_argument("--watch", default="")
    s.set_defaults(func=cmd_proxy_bridge)
    s = sub.add_parser("dns-test"); s.add_argument("--quick", action="store_true"); s.set_defaults(func=cmd_dns_test)
    sub.add_parser("dns-list").set_defaults(func=cmd_dns_list)
    s = sub.add_parser("dns-add"); s.add_argument("name")
    s.add_argument("--type", required=True, choices=["udp4", "udp6", "dot", "doq", "doh"])
    s.add_argument("--value", required=True, help=tr('IP-адрес резолвера (udp4/udp6/dot/doq) или DoH-URL (doh)'))
    s.add_argument("--host", default="", help=tr('имя хоста для DoT/DoQ/DoH (по умолчанию = value)'))
    s.add_argument("--bootstrap", default="", help=tr('bootstrap IP через запятую для DoH'))
    s.set_defaults(func=cmd_dns_add)
    s = sub.add_parser("dns-remove"); s.add_argument("name"); s.set_defaults(func=cmd_dns_remove)
    s = sub.add_parser("dns-apply"); s.add_argument("--dry-run", action="store_true")
    s.add_argument("--frontend", action="store_true"); s.set_defaults(func=cmd_dns_apply)
    sub.add_parser("dns-rollback").set_defaults(func=cmd_dns_rollback)
    s = sub.add_parser("defender-status"); s.add_argument("--folder", default="")
    s.set_defaults(func=cmd_defender_status)
    s = sub.add_parser("defender-exclude"); s.add_argument("--folder", default="")
    s.add_argument("--remove", action="store_true", help=tr('удалить исключение'))
    s.add_argument("--no-elevate", action="store_true", help=tr('не запрашивать UAC'))
    s.add_argument("--files-only", action="store_true", help=tr('исключить только файлы патчера'))
    s.add_argument("--force-folder", action="store_true", help=tr('исключить папку целиком даже если она широкая'))
    s.add_argument("--dry-run", action="store_true"); s.set_defaults(func=cmd_defender_exclude)
    sub.add_parser("diagnostics").set_defaults(func=cmd_diagnostics)
    s = sub.add_parser("export-vbs"); s.add_argument("--dir", default="")
    s.set_defaults(func=cmd_export_vbs)
    s = sub.add_parser("shortcut"); s.add_argument("--location", default="both", choices=["desktop","start","both"])
    s.add_argument("--export-vbs", default="", help=tr('каталог для копии launch-antigravity-rf.vbs (для релизной папки)'))
    s.set_defaults(func=cmd_shortcut)
    return p


def main(argv=None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    # Older launcher VBS files passed ``--check-run``; keep them working so a
    # stale shortcut still auto-patches after an upgrade.
    if args_list and args_list[0] == "--check-run":
        args_list[0] = "check-run"
    # Apply --lang before building the parser so help text is translated too.
    for idx, item in enumerate(args_list):
        if item == "--lang" and idx + 1 < len(args_list):
            i18n.set_language(args_list[idx + 1], persist=False)
        elif item.startswith("--lang="):
            i18n.set_language(item.split("=", 1)[1], persist=False)
    parser = build_parser()
    args = parser.parse_args(args_list)
    if getattr(args, "lang", None):
        i18n.set_language(args.lang, persist=False)
    i18n.set_current(i18n.current_language())
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001 - never crash with a bare traceback
        core.log(f"cli {getattr(args, 'cmd', '?')}: {type(exc).__name__}: {exc}")
        print(f"{tr('\\nОшибка: ')}{type(exc).__name__}: {exc}")
        print(tr('Подробности в журнале: ') + core.LOG_PATH)
        return 1


if __name__ == "__main__":
    sys.exit(main())
