"""Microsoft Defender exclusions for the patcher's own folder.

The release is an unsigned PyInstaller one-file exe, so Defender occasionally
quarantines it as a false positive.  This module adds the folder that contains
the running exe to Defender's exclusion list.  For broad folders (Desktop,
Downloads, the user profile, drive roots) only the patcher files are excluded,
never the whole folder.

Adding an exclusion is a security-sensitive operation, so it is always logged,
requires administrator rights (UAC is raised when needed), and can be disabled
with ``AGPATCH_NO_DEFENDER_AUTO=1``.  Tamper Protection or a third-party
antivirus can still block the change; callers receive a structured result and
the GUI/CLI explains how to add the folder manually.
"""

from __future__ import annotations

import base64
import ctypes
import json
import math
import os
import sys
import time

from . import __version__, core
from .winps import _ps, _ps_list, _ps_quote
from .i18n import tr

IS_WINDOWS = os.name == "nt"
STATE_PATH = os.path.join(core.APP_DIR, "defender.json")
LOG_PATH = os.path.join(core.APP_DIR, "defender.log")

SUCCESS_TTL = 7 * 86400        # re-check a successful folder exclusion weekly
FILE_SUCCESS_TTL = 2 * 86400   # re-check file-only exclusions every two days
FAIL_TTL = 86400               # retry a transient failure after a day
DECLINED_TTL = 7 * 86400       # do not nag after the user cancels UAC
CMD_TIMEOUT = 30.0
ELEVATED_TIMEOUT = 60.0


def log(msg: str) -> None:
    try:
        os.makedirs(core.APP_DIR, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass
    core.log("defender: " + msg)


def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001 - best effort only
        return False


def exe_folder() -> str:
    """Folder of the running exe (or the project root when run from source)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _norm(path: str) -> str:
    value = os.path.expandvars(os.path.expanduser(str(path).strip().strip('"')))
    return os.path.normcase(os.path.normpath(os.path.abspath(value)))


def status(timeout: float = CMD_TIMEOUT) -> dict:
    """Read Defender state and current exclusions (read-only, no elevation)."""
    script = r"""
$s = Get-MpComputerStatus
$p = Get-MpPreference
[pscustomobject]@{
  AntivirusEnabled = [bool]$s.AntivirusEnabled
  RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
  TamperProtected = [bool]$s.IsTamperProtected
  RunningMode = [string]$s.AMRunningMode
  Exclusions = @($p.ExclusionPath | ForEach-Object { [string]$_ })
} | ConvertTo-Json -Compress -Depth 4
"""
    rc, out, err = _ps(script, timeout=timeout)
    if rc != 0:
        return {"ok": False, "error": err or out or f"PowerShell rc={rc}"}
    try:
        data = json.loads(out)
    except ValueError:
        return {"ok": False, "error": tr('не удалось разобрать ответ PowerShell: ') + out[:300]}
    if not isinstance(data, dict):
        return {"ok": False, "error": tr('неожиданный ответ PowerShell')}
    exclusions = data.get("Exclusions") or []
    if isinstance(exclusions, str):
        exclusions = [exclusions]
    data["Exclusions"] = [str(item) for item in exclusions if str(item).strip()]
    data["ok"] = True
    return data


def _broad_roots() -> "set[str]":
    home = os.environ.get("USERPROFILE", "")
    names = [
        home,
        os.path.join(home, "Desktop") if home else "",
        os.path.join(home, "Downloads") if home else "",
        os.path.join(home, "Documents") if home else "",
        os.path.join(home, "AppData", "Local", "Temp") if home else "",
        os.environ.get("TEMP", ""),
        os.environ.get("TMP", ""),
        os.environ.get("WINDIR", ""),
        os.environ.get("ProgramFiles", ""),
        os.environ.get("ProgramFiles(x86)", ""),
        os.environ.get("ProgramData", ""),
        os.environ.get("PUBLIC", ""),
    ]
    return {_norm(item) for item in names if item}


def is_broad_folder(folder: str) -> bool:
    norm = os.path.normcase(os.path.abspath(folder)).rstrip("\\/")
    drive = os.path.splitdrive(norm)[0]
    if norm.rstrip("\\/") == drive.rstrip("\\/") or \
            norm == os.path.normcase(drive + os.sep + "Users").rstrip("\\/"):
        return True
    for root in _broad_roots():
        base = os.path.normcase(os.path.abspath(root)).rstrip("\\/")
        if norm == base or norm.startswith(base + os.sep):
            return True
    return False


def _inside_windows(folder: str) -> bool:
    windir = os.environ.get("WINDIR", "")
    if not windir:
        return False
    child = _norm(folder)
    parent = _norm(windir)
    return child == parent or child.startswith(parent.rstrip("\\/") + os.sep)


def _patcher_files(folder: str, name_fallback: bool = True) -> "list[str]":
    found = []
    folder_norm = _norm(folder)
    if getattr(sys, "frozen", False):
        exe = os.path.abspath(sys.executable)
        if _norm(os.path.dirname(exe)) == folder_norm and exe not in found:
            found.append(exe)
    vbs = os.path.join(folder, "launch-antigravity-rf.vbs")
    if os.path.isfile(vbs) and vbs not in found:
        found.append(vbs)
    if name_fallback:
        try:
            for name in os.listdir(folder):
                low = name.lower()
                if low.endswith(".exe") and (
                    low == "antigravityeasypatch.exe"
                    or low.startswith("antigravityeasypatch-")
                    or low == "agpatch.exe"
                    or low.startswith("agpatch-v")
                ):
                    path = os.path.join(folder, name)
                    if path not in found:
                        found.append(path)
        except OSError:
            pass
    return sorted(set(found), key=str.lower)


def _covered(targets: "list[str]", exclusions: "list[str]") -> bool:
    if not targets:
        return False
    normalized = [_norm(item) for item in exclusions]
    for target in targets:
        child = _norm(target)
        if not any(
            child == parent or child.startswith(parent.rstrip("\\/") + os.sep)
            for parent in normalized
        ):
            return False
    return True


def _scope_and_targets(folder: str, files_only: bool = False,
                       force_folder: bool = False,
                       name_fallback: bool = True) -> "tuple[str, list[str]]":
    # Whole-folder exclusion is opt-in (D1/D3): by default only the patcher
    # files are excluded, so a new version or a stray file cannot silently
    # disable scanning for an entire directory.
    if force_folder and not files_only:
        return "folder", [folder]
    files = _patcher_files(folder, name_fallback=name_fallback)
    if files:
        return "files", files
    # Whole-folder exclusion is opt-in only: never fall back to it.
    return "files", []


def _classify(text: str) -> str:
    low = (text or "").lower()
    if "cancel" in low or "отмен" in low:
        return "declined"
    if "tamper" in low or "0x800106ba" in low or "защит" in low:
        return "tamper"
    if "access" in low or "0x80070005" in low or "permission" in low or "доступ" in low:
        return "elevation"
    if "not found" in low or "not recognized" in low or "не найден" in low or "не распознан" in low:
        return "unavailable"
    return "error"


def _add_direct(targets: "list[str]") -> "tuple[int, str]":
    script = f"Add-MpPreference -ExclusionPath @({_ps_list(targets)})\n'ADDED'"
    rc, out, err = _ps(script)
    detail = (err or out or "").strip()
    if rc == 0 and "ADDED" in out:
        return 0, detail
    return rc or 1, detail or f"PowerShell rc={rc}"


def _elevated_change(targets: "list[str]", remove: bool = False) -> "tuple[int, str]":
    """Run Add/Remove-MpPreference in an elevated PowerShell via UAC.

    The command is passed with ``-EncodedCommand`` so no temporary script file
    is dropped (D1). Only a short stderr capture file is used for diagnostics.
    """
    action = "Remove-MpPreference" if remove else "Add-MpPreference"
    # The elevated child has no console (WindowStyle Hidden), so its error must
    # be passed back through a small file instead of [Console]::Error.
    os.makedirs(core.APP_DIR, exist_ok=True)
    errfile = _ps_quote(os.path.join(
        core.APP_DIR, f"defender-elevated-error-{os.getpid()}.txt"))
    command = (
        "$ErrorActionPreference='Stop'; "
        "try { "
        f"{action} -ExclusionPath @({_ps_list(targets)}); "
        "exit 0 "
        "} catch { "
        f"[System.IO.File]::WriteAllText({errfile}, $_.Exception.Message); exit 1 "
        "}"
    )
    encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
    outer = (
        "$arg = '-NoProfile -NonInteractive -ExecutionPolicy Bypass "
        "-EncodedCommand " + encoded + "'; "
        f"if (Test-Path {errfile}) {{ Remove-Item {errfile} -Force }}; "
        "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList $arg "
        "-Verb RunAs -Wait -PassThru -WindowStyle Hidden; "
        f"if (Test-Path {errfile}) {{ "
        f"[Console]::Error.WriteLine([System.IO.File]::ReadAllText({errfile})); "
        f"Remove-Item {errfile} -Force }}; "
        "exit $p.ExitCode"
    )
    rc, out, err = _ps(outer, timeout=ELEVATED_TIMEOUT)
    detail = (err or out or "").strip()
    if rc == 0:
        return 0, ""
    return rc or 1, detail or f"PowerShell rc={rc}"


def _change(targets: "list[str]", remove: bool, elevate: bool) -> "tuple[int, str]":
    if not targets:
        return 1, tr('нет путей для исключения')
    if remove:
        if not is_admin() and elevate:
            return _elevated_change(targets, remove=True)
        script = f"Remove-MpPreference -ExclusionPath @({_ps_list(targets)})\n'REMOVED'"
        rc, out, err = _ps(script)
        detail = (err or out or "").strip()
        return (0 if rc == 0 and "REMOVED" in out else rc or 1), detail
    if not is_admin() and elevate:
        return _elevated_change(targets, remove=False)
    return _add_direct(targets)


def ensure_exclusion(folder: str = "", elevate: bool = True,
                     files_only: bool = False, force_folder: bool = False,
                     remove: bool = False,
                     name_fallback: bool = True) -> dict:
    """Add/remove the patcher's folder exclusion and return a result dict."""
    folder = os.path.abspath(folder or exe_folder())
    base = {"folder": folder, "scope": "", "targets": [], "exclusions": [],
            "error": "", "status": "", "ok": False, "elevated": False}
    if not IS_WINDOWS:
        base.update(status="unavailable", error=tr('только Windows'))
        return base
    if not os.path.isdir(folder):
        base.update(status="invalid", error=tr('папка не найдена'))
        log(f"invalid folder {folder!r}")
        return base
    if _inside_windows(folder):
        base.update(status="invalid", error=tr('папка внутри C:\\Windows исключается запрещено'))
        log(f"refused Windows folder {folder!r}")
        return base
    scope, targets = _scope_and_targets(folder, files_only=files_only,
                                        force_folder=force_folder,
                                        name_fallback=name_fallback)
    base.update(scope=scope, targets=targets)
    if not targets:
        base.update(status="invalid", error=tr('в папке нет файлов патчера'))
        log(f"no patcher files in {folder!r}")
        return base

    current = status()
    if not current.get("ok"):
        base.update(status="unavailable", error=current.get("error", tr('Defender недоступен')))
        log(f"status failed for {folder!r}: {base['error']}")
        return base
    base["exclusions"] = current.get("Exclusions", [])
    base["tamper_protected"] = bool(current.get("TamperProtected"))
    covered = _covered(targets, current.get("Exclusions", []))
    if remove:
        if not covered:
            base.update(status="already-absent", ok=True)
            log(f"already absent: {scope} {targets}")
            return base
    else:
        if covered:
            base.update(status="already", ok=True)
            log(f"already excluded: {scope} {targets}")
            return base

    rc, detail = _change(targets, remove=remove, elevate=elevate)
    base["elevated"] = (not is_admin()) and elevate
    if rc != 0:
        kind = _classify(detail)
        base.update(status=kind, error=detail or f"PowerShell rc={rc}")
        log(f"{'remove' if remove else 'add'} failed for {scope} {targets}: {kind}: {base['error']}")
        return base

    after = status()
    if not after.get("ok"):
        # Never report success without verification.
        base.update(status="verify-failed", ok=False,
                    error=after.get("error", tr('не удалось проверить исключение')))
        log(f"verification failed for {scope} {targets}: {base['error']}")
        return base
    base["exclusions"] = after.get("Exclusions", [])
    now_covered = _covered(targets, after.get("Exclusions", []))
    if remove:
        if now_covered:
            base.update(status="error", error=tr('исключение всё ещё присутствует'))
        else:
            base.update(status="removed", ok=True)
    else:
        if now_covered:
            base.update(status="added", ok=True)
        else:
            base.update(status="error", error=tr('PowerShell завершился успешно, но исключение не появилось'))
    log(f"{base['status']}: {scope} {targets}")
    return base


def _load_state() -> dict:
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if isinstance(payload, dict):
            return payload
    except (OSError, ValueError):
        pass
    return {}


def _save_state(state: dict) -> None:
    try:
        os.makedirs(core.APP_DIR, exist_ok=True)
        tmp = STATE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2, sort_keys=True)
        os.replace(tmp, STATE_PATH)
    except OSError as exc:
        log(f"state save failed: {exc}")


HINT_PATH = os.path.join(core.APP_DIR, "defender-hint.json")
HINT_TTL = 7 * 86400


def hint_cached(folder: str = "") -> dict | None:
    """Return the cached hint check for this folder, or None when stale."""
    folder = os.path.abspath(folder or exe_folder())
    try:
        with open(HINT_PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    if _norm(str(payload.get("folder") or "")) != _norm(folder):
        return None
    try:
        checked_at = float(payload.get("checked_at") or 0)
    except (TypeError, ValueError):
        return None
    import math
    if (not math.isfinite(checked_at) or checked_at <= 0
            or checked_at > time.time() + 60):
        return None
    if time.time() - checked_at > HINT_TTL:
        return None
    return payload


def save_hint(folder: str = "", covered: bool = False, error: str = "") -> None:
    """Remember the one-time hint check without calling PowerShell again."""
    folder = os.path.abspath(folder or exe_folder())
    payload = {
        "folder": folder,
        "covered": bool(covered),
        "error": str(error or ""),
        "checked_at": time.time(),
        "version": __version__,
    }
    try:
        os.makedirs(core.APP_DIR, exist_ok=True)
        tmp = HINT_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
        os.replace(tmp, HINT_PATH)
    except OSError as exc:
        log(f"hint save failed: {exc}")


def auto_enabled() -> bool:
    if not IS_WINDOWS or not getattr(sys, "frozen", False):
        return False
    flag = (os.environ.get("AGPATCH_NO_DEFENDER_AUTO") or "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return False
    if (os.environ.get("AGPATCH_DEFENDER_AUTO") or "").strip().lower() in ("1", "true", "yes", "on"):
        return True
    try:
        from . import settings
        return bool(settings.get("defender_auto", False))
    except Exception:  # noqa: BLE001 - settings must never break launch
        return False


def auto_exclude(folder: str = "") -> dict:
    """Automatic, throttled exclusion check used by the shortcut and GUI."""
    if not auto_enabled():
        return {"ok": True, "status": "skipped", "folder": folder or exe_folder(),
                "scope": "", "targets": [], "exclusions": [], "error": ""}
    folder = os.path.abspath(folder or exe_folder())
    key = _norm(folder)
    state = _load_state()
    record = state.get(key) if isinstance(state.get(key), dict) else {}
    now = time.time()
    try:
        updated = float(record.get("updated") or 0)
    except (TypeError, ValueError):
        updated = 0.0
    if not math.isfinite(updated) or updated <= 0 or updated > now + 60:
        updated = 0.0
    age = now - updated
    status_text = str(record.get("status") or "")
    scope = str(record.get("scope") or "")
    exe = os.path.abspath(sys.executable) if getattr(sys, "frozen", False) else ""
    targets = [str(item) for item in (record.get("targets") or [])]

    if status_text in ("added", "already"):
        ttl = SUCCESS_TTL if scope == "folder" else FILE_SUCCESS_TTL
        covered_current = scope == "folder" or not exe or _norm(exe) in {_norm(t) for t in targets}
        if covered_current and age < ttl:
            live = status()
            if live.get("ok") and _covered(targets, live.get("Exclusions", [])):
                return {"ok": True, "status": "cached", "folder": folder, "scope": scope,
                        "targets": targets, "exclusions": live.get("Exclusions", []),
                        "error": ""}
    if status_text == "declined" and age < DECLINED_TTL:
        return {"ok": False, "status": "declined", "folder": folder, "scope": scope,
                "targets": targets, "exclusions": [], "error": tr('UAC отменён пользователем')}
    if status_text in ("tamper", "unavailable", "invalid", "error") and age < FAIL_TTL:
        return {"ok": False, "status": status_text, "folder": folder, "scope": scope,
                "targets": targets, "exclusions": [],
                "error": str(record.get("error") or tr('повторная попытка позже'))}

    result = ensure_exclusion(folder, elevate=True, name_fallback=False)
    state[key] = {
        "folder": folder,
        "scope": result.get("scope", ""),
        "targets": result.get("targets", []),
        "exclusions": result.get("exclusions", []),
        "status": result.get("status", ""),
        "error": result.get("error", ""),
        "updated": time.time(),
        "version": __version__,
    }
    if result.get("ok"):
        state[key].pop("error", None)
    _save_state(state)
    return result


def summary(folder: str = "") -> dict:
    """Read-only diagnostic summary for ``diagnostics`` and ``defender-status``."""
    folder = os.path.abspath(folder or exe_folder())
    info = {"folder": folder, "ok": False, "error": "", "enabled": False,
            "tamper": False, "running_mode": "", "scope": "", "targets": [],
            "covered": False, "exclusions": []}
    if not IS_WINDOWS:
        info["error"] = tr('только Windows')
        return info
    if not os.path.isdir(folder):
        info["error"] = tr('папка не найдена')
        return info
    if _inside_windows(folder):
        info["error"] = tr('папка внутри C:\\Windows запрещена')
        return info
    current = status()
    if not current.get("ok"):
        info["error"] = current.get("error", tr('Defender недоступен'))
        return info
    scope, targets = _scope_and_targets(folder)
    info.update(
        ok=True,
        enabled=bool(current.get("AntivirusEnabled")),
        tamper=bool(current.get("TamperProtected")),
        running_mode=str(current.get("RunningMode") or ""),
        scope=scope,
        targets=targets,
        covered=_covered(targets, current.get("Exclusions", [])),
        exclusions=current.get("Exclusions", []),
    )
    return info
