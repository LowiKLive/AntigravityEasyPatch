# antigravity-easy-patch: keep a patched 2.38 core for newer Antigravity builds.
"""Compatibility layer for Antigravity 2.39/2.40+.

Google removed the client-side eligibility gate from ``language_server.exe`` in
2.40.0, so the binary patch finds no signature.  This module keeps a verified
copy of the last patchable core (2.38.0) and, when the installed binary becomes
unsupported, swaps it in and patches it automatically.

The 2.38 core is **not bundled** into the exe (it is ~220 MB).  It is imported
once by the user from their own backup and stored in ``%LOCALAPPDATA%\\...\\compat``.
Every import is verified by SHA-256 and by the gate signature before use.
"""

import json
import os
import time

from . import core
from .i18n import tr

COMPAT_VERSION = "2.38.0"          # default label shown when none is known
COMPAT_DIR = os.path.join(core.APP_DIR, "compat")
COMPAT_BIN = os.path.join(COMPAT_DIR, "language_server-compat.exe")
_COMPAT_BIN_LEGACY = os.path.join(COMPAT_DIR, f"language_server-{COMPAT_VERSION}.exe")
COMPAT_META = os.path.join(COMPAT_DIR, "compatible.json")

# Official, unmodified 2.38.0 core hosted as a release asset of this project.
# The hash pins the exact Google binary (no user data, no pre-patch): it is
# verified after download and patched locally on install.
CORE_ASSET = f"language_server-{COMPAT_VERSION}.exe"
CORE_URL = ("https://github.com/LowiKLive/AntigravityEasyPatch/releases/download/"
            f"core-{COMPAT_VERSION}/{CORE_ASSET}")
CORE_SHA256 = "4faa9277c25164c81036012c6aa1c8ebfa49e1aa482f51a0ba64cd5ef0bf9fd4"


def _bin_path() -> str:
    """Stored core path; older releases used a version-named file."""
    if os.path.isfile(COMPAT_BIN):
        return COMPAT_BIN
    if os.path.isfile(_COMPAT_BIN_LEGACY):
        return _COMPAT_BIN_LEGACY
    return COMPAT_BIN


def _empty() -> dict:
    return {
        "ok": False,
        "path": COMPAT_BIN,
        "version": "",
        "sha256": "",
        "size": 0,
        "state": "",
        "source": "",
        "imported_at": "",
        "error": "",
    }


def info() -> dict:
    """Validate the stored compatibility copy and return its metadata."""
    result = _empty()
    path = _bin_path()
    result["path"] = path
    try:
        with open(COMPAT_META, "r", encoding="utf-8-sig") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        result["error"] = tr("совместимая версия не импортирована")
        return result
    if not isinstance(meta, dict):
        result["error"] = tr("метаданные совместимой версии повреждены")
        return result
    for key in ("version", "sha256", "size", "state", "source", "imported_at"):
        result[key] = meta.get(key, "")
    if not os.path.isfile(path):
        result["error"] = tr("файл совместимой версии отсутствует")
        return result
    if not result["sha256"]:
        result["error"] = tr("в метаданных compat нет SHA-256")
        return result
    try:
        size = os.stat(path).st_size
        # Always re-hash: a matching size/mtime does not prove integrity
        # (a targeted edit can preserve both). ~220 MB costs <2 s.
        sha = core.sha256_file(path)
    except (OSError, ValueError) as exc:
        result["error"] = f"{tr('не удалось прочитать совместимую версию: ')}{exc}"
        return result
    if size != result["size"] or (result["sha256"] and sha != result["sha256"]):
        result["error"] = tr("совместимая версия повреждена — импортируйте заново")
        return result
    st = core.check_state(path)
    if st.error:
        result["error"] = st.error
        return result
    if st.state in ("unknown", "ambiguous"):
        result["error"] = tr("файл не подходит: сигнатура гейта не однозначна или не найдена")
        return result
    result["state"] = st.state
    result["sha256"] = sha
    result["size"] = size
    result["ok"] = True
    return result


def available() -> bool:
    return info()["ok"]


def _copy_verified(src: str, dst: str, expected_sha: str) -> None:
    tmp = dst + ".tmp"
    try:
        with open(src, "rb") as fsrc, open(tmp, "wb") as fdst:
            while True:
                block = fsrc.read(1 << 20)
                if not block:
                    break
                fdst.write(block)
        if core.sha256_file(tmp) != expected_sha:
            raise OSError(tr("контрольная сумма не совпала"))
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _source_version(src: str, sha: str) -> str:
    """Version recorded next to the source file (a patcher backup's meta.json)."""
    try:
        with open(os.path.join(os.path.dirname(src), "meta.json"),
                  "r", encoding="utf-8-sig") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return ""
    if not isinstance(meta, dict):
        return ""
    if meta.get("sha256") and str(meta["sha256"]) != sha:
        return ""
    return str(meta.get("version") or "")


def import_file(src_path: str, version: str = "") -> dict:
    """Import a patchable compatibility core from ``src_path``.

    Any version whose gate signature matches is accepted (2.35–2.38). The
    version label comes from ``--version``, else from the backup's meta.json,
    else stays unknown instead of pretending to be 2.38.0.
    """
    src = os.path.abspath(os.path.expanduser(src_path))
    if not os.path.isfile(src):
        return {"ok": False, "error": f"{tr('файл не найден: ')}{src}"}
    st = core.check_state(src)
    if st.error:
        return {"ok": False, "error": st.error}
    if st.state != "unpatched":
        return {"ok": False, "error": tr("import requires an UNPATCHED core with exactly one gate")}
    bin_tmp = COMPAT_BIN + ".new"
    meta_tmp = COMPAT_META + ".new"
    try:
        os.makedirs(COMPAT_DIR, exist_ok=True)
        sha = core.sha256_file(src)
        size = os.path.getsize(src)
        label = version or _source_version(src, sha) or ""
        meta = {
            "version": label,
            "sha256": sha,
            "size": size,
            "mtime": int(os.stat(src).st_mtime),
            "state": st.state,
            "source": os.path.abspath(src),
            "imported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        # Stage both files, then commit. If any step fails the previous
        # working compat store stays intact.
        _copy_verified(src, bin_tmp, sha)
        staged = core.check_state(bin_tmp)
        if staged.error or staged.state != "unpatched":
            raise OSError(staged.error or tr("подготовленное ядро не прошло проверку"))
        with open(meta_tmp, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        gen = time.time_ns()
        prev_bin = f"{COMPAT_BIN}.prev-{gen}"
        prev_meta = f"{COMPAT_META}.prev-{gen}"
        moved_old = []
        placed_new = []
        try:
            for current, previous in ((COMPAT_BIN, prev_bin),
                                      (COMPAT_META, prev_meta)):
                if os.path.isfile(current):
                    os.replace(current, previous)
                    moved_old.append((current, previous))
            os.replace(bin_tmp, COMPAT_BIN)
            placed_new.append(COMPAT_BIN)
            os.replace(meta_tmp, COMPAT_META)
            placed_new.append(COMPAT_META)
        except OSError:
            # Roll back both pairs, no matter which step failed.
            for current in reversed(placed_new):
                try:
                    os.remove(current)
                except OSError:
                    pass
            for current, previous in reversed(moved_old):
                try:
                    if os.path.isfile(previous):
                        os.replace(previous, current)
                except OSError as rollback_exc:
                    core.log(f"compat: import rollback failed for {current}: {rollback_exc}")
            raise
        # Cleanup is strictly best effort: a locked .prev must not turn a
        # successful commit into an error.
        for _, stale in moved_old:
            if os.path.isfile(stale):
                try:
                    os.remove(stale)
                except OSError as exc:
                    core.log(f"compat: prev cleanup skipped: {exc}")
        if os.path.isfile(_COMPAT_BIN_LEGACY) and _COMPAT_BIN_LEGACY != COMPAT_BIN:
            try:
                os.remove(_COMPAT_BIN_LEGACY)
            except OSError as exc:
                core.log(f"compat: legacy cleanup skipped: {exc}")
    except OSError as exc:
        for tmp in (bin_tmp, meta_tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
        return {"ok": False, "error": f"{tr('не удалось импортировать: ')}{exc}"}
    result = {"ok": True, "path": COMPAT_BIN, "version": label,
              "sha256": sha, "size": size, "state": "unpatched",
              "source": os.path.abspath(src), "imported_at": meta["imported_at"],
              "error": ""}
    result["details"] = [
        f"{tr('импортировано из: ')}{src}",
        f"SHA-256: {sha}",
        f"{tr('версия: ')}{label or tr('неизвестна (укажите --version)')}",
    ]
    core.log(f"compat: imported {src} version={label or '?'} sha={sha}")
    return result


def download(url: str = "", timeout: float = 180.0) -> dict:
    """Fetch the official 2.38 core with progress logging, then import it."""
    import urllib.request
    url = url or CORE_URL
    print(f"{tr('Скачивание ядра ')}{COMPAT_VERSION}{tr(' из: ')}{url}")
    os.makedirs(COMPAT_DIR, exist_ok=True)
    tmp = COMPAT_BIN + ".download"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp, open(tmp, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            step = -1
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                pct = int(done * 100 / total) if total else -1
                bucket = pct // 10 if pct >= 0 else done // (32 << 20)
                if bucket != step:
                    step = bucket
                    if pct >= 0:
                        print(f"  {done >> 20} / {total >> 20} МБ ({pct}%)")
                    else:
                        print(f"  {done >> 20} МБ")
            out.flush()
            os.fsync(out.fileno())
    except Exception as exc:  # noqa: BLE001 - network errors are reported
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False, "error": f"{tr('скачивание не удалось: ')}{exc}"}
    try:
        sha = core.sha256_file(tmp)
    except OSError as exc:
        return {"ok": False, "error": f"{tr('не удалось прочитать скачанное: ')}{exc}"}
    print(f"{tr('Скачано. SHA-256: ')}{sha}")
    if sha != CORE_SHA256:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return {"ok": False,
                "error": tr('SHA-256 не совпал с официальным ядром 2.38.0 — файл удалён')}
    result = import_file(tmp, COMPAT_VERSION)
    try:
        os.remove(tmp)
    except OSError:
        pass
    if result["ok"]:
        print(tr('Ядро 2.38 импортировано. Теперь нажмите «Пропатчить» или '
                 'запускайте Antigravity через ярлык.'))
    return result


def _application_backup(path: str) -> str:
    """Original application backup, never a compat-core backup."""
    if not os.path.isdir(core.BACKUP_DIR):
        return ""
    found = []
    for name in os.listdir(core.BACKUP_DIR):
        d = os.path.join(core.BACKUP_DIR, name)
        meta_file = os.path.join(d, "meta.json")
        orig = os.path.join(d, "language_server.exe.orig")
        if not (os.path.isfile(meta_file) and os.path.isfile(orig)):
            continue
        meta = core._read_meta(meta_file)
        if meta.get("compat") or not isinstance(meta.get("original_path"), str):
            continue
        expected_sha = str(meta.get("sha256") or "")
        if not expected_sha:
            continue
        try:
            if core.sha256_file(orig) != expected_sha:
                continue
        except OSError:
            continue
        if (os.path.normcase(os.path.abspath(os.path.expanduser(meta["original_path"])))
                != os.path.normcase(os.path.abspath(path))):
            continue
        stamp = meta.get("patched_at", "")
        found.append((stamp if isinstance(stamp, str) else "", orig))
    return sorted(found)[-1][1] if found else ""


def install(install) -> dict:
    """Replace the installed core with the stored 2.38 copy and patch it."""
    out = {"action": "compat-failed", "state": "error", "error": "", "details": []}
    ci = info()
    if not ci["ok"]:
        out["error"] = ci["error"] or tr("совместимая версия недоступна")
        return out
    path = install.core_path
    if not core.is_pe_with_code(path):
        out["error"] = tr("целевой файл не является PE с исполняемыми секциями — подмена отменена")
        return out
    try:
        current_sha = core.sha256_file(path)
    except OSError as exc:
        out["error"] = f"{tr('не удалось прочитать установленный файл: ')}{exc}"
        return out
    previous = core.patch_record(path)
    state_now = core.check_state(path).state
    if (state_now == "patched"
            and (current_sha == ci["sha256"]
                 or (previous.get("compat") and previous.get("sha256") == current_sha))):
        if not core.latest_backup_for(path, core.read_app_version(install)):
            out["error"] = tr("установлено compat-ядро без валидного бэкапа приложения")
            return out
        out["action"] = "compat-none"
        out["state"] = "patched"
        core._mark_compat_state(path)
        core.clear_compat_failure(path)
        out["details"].append(tr("уже установлена совместимая версия"))
        return out
    # The flag is only trusted when the current file really is our patched
    # compat core; after an Antigravity update it is stale and must not hide
    # the new application core from the backup.
    already_compat = (bool(previous.get("compat"))
                      and previous.get("sha256") == current_sha
                      and state_now == "patched")
    if previous.get("compat") and not already_compat:
        core.log("compat: stale compat flag ignored (core changed)")
    orig = _application_backup(path) if already_compat else ""
    if already_compat and not orig:
        out["error"] = tr("установлено compat-ядро без бэкапа исходного ядра приложения")
        return out
    restore_sha = ""
    if orig:
        restore_sha = str(core._read_meta(
            os.path.join(os.path.dirname(orig), "meta.json")).get("sha256") or "")
    else:
        if state_now == "patched":
            out["error"] = tr(
                "текущее ядро уже пропатчено без исходного бэкапа приложения — "
                "compat-install отменён")
            return out
        try:
            bdir = core._backup_path(path, current_sha)
            candidate = os.path.join(bdir, "language_server.exe.orig")
            if os.path.isfile(candidate) and core.sha256_file(candidate) != current_sha:
                bdir = core._backup_path(path, current_sha + "-conflict")
                candidate = os.path.join(bdir, "language_server.exe.orig")
            orig = candidate
            meta_path = os.path.join(bdir, "meta.json")
            if not (os.path.isfile(orig) and core.sha256_file(orig) == current_sha):
                _copy_verified(path, orig, current_sha)
            existing = core._read_meta(meta_path)
            if (not existing
                    or str(existing.get("sha256") or "") != current_sha
                    or os.path.normcase(os.path.abspath(
                        os.path.expanduser(str(existing.get("original_path") or ""))))
                    != os.path.normcase(os.path.abspath(path))):
                meta = {
                    "original_path": os.path.abspath(path),
                    "sha256": current_sha,
                    "version": core.read_app_version(install),
                    "patched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "tool": "antigravity-easy-patch",
                }
                tmp = meta_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(meta, fh, ensure_ascii=False, indent=2)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, meta_path)
            restore_sha = current_sha
        except OSError as exc:
            out["error"] = f"{tr('не удалось создать резервную копию: ')}{exc}"
            return out
    out["details"].append(f"{tr('резервная копия текущего ядра: ')}{orig}")

    def restore(reason: str) -> None:
        try:
            sha = restore_sha or core.sha256_file(orig)
            _copy_verified(orig, path, sha)
            out["details"].append(tr("исходное ядро восстановлено после неудачной подмены"))
        except OSError as exc:
            out["error"] += f"; {tr('НЕ УДАЛОСЬ ВОССТАНОВИТЬ ИСХОДНОЕ ЯДРО: ')}{exc}"
            core.log(f"compat: RESTORE FAILED ({reason}): {exc}")
        try:
            core._mark_compat_failure(path, out["error"] or reason, core.sha256_file(path))
        except (OSError, ValueError):
            pass

    # Pre-create the compat-core backup WITH its marker: a failed patch must
    # never leave an unmarked compat backup that rollback mistakes for the
    # application original.
    try:
        cbdir = core._backup_path(path, ci["sha256"])
        corig = os.path.join(cbdir, "language_server.exe.orig")
        cmeta = os.path.join(cbdir, "meta.json")
        if not (os.path.isfile(corig) and core.sha256_file(corig) == ci["sha256"]):
            _copy_verified(ci["path"], corig, ci["sha256"])
        cmeta_data = core._read_meta(cmeta)
        if not cmeta_data.get("compat"):
            cmeta_data.update({
                "original_path": os.path.abspath(path),
                "sha256": ci["sha256"],
                "version": ci["version"] or COMPAT_VERSION,
                "patched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "compat": True,
                "tool": "antigravity-easy-patch",
            })
            tmp = cmeta + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(cmeta_data, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, cmeta)
    except OSError as exc:
        out["error"] = f"{tr('не удалось подготовить бэкап compat-ядра: ')}{exc}"
        return out

    try:
        _copy_verified(ci["path"], path, ci["sha256"])
        if core.sha256_file(path) != ci["sha256"] or not core.is_pe_with_code(path):
            raise OSError(tr("проверка скопированного ядра не прошла"))
    except (OSError, ValueError) as exc:
        out["error"] = f"{tr('не удалось установить совместимую версию: ')}{exc}"
        restore("swap")
        return out
    ps = core.apply_patch(path, app_version=ci["version"] or COMPAT_VERSION)
    out["state"] = ps.state
    out["details"].extend(ps.details)
    if ps.error or ps.state != "patched":
        out["error"] = ps.error or tr("совместимая версия не пропатчена")
        restore("patch")
        return out
    try:
        sha = core.sha256_file(path)
        core._record_state(install, ps, "compat-patched",
                           version=core.read_app_version(install), sha256=sha)
        core._mark_compat_state(path)
        core.clear_compat_failure(path)
    except (OSError, ValueError) as exc:
        out["error"] = f"{tr('не удалось сохранить состояние патча: ')}{exc}"
        restore("state")
        return out
    out["action"] = "compat-patched"
    out["state"] = "patched"
    out["details"].append(f"{tr('установлена совместимая версия ')}"
                          f"{ci['version'] or '?'}{tr(' и запатчена')}")
    return out
