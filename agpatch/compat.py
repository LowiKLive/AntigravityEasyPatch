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
    try:
        stat = os.stat(path)
        size = stat.st_size
        # Re-hashing 220 MB on every launch is wasteful: trust the stored hash
        # while size and mtime still match what was written at import time.
        if (result["sha256"] and result["size"] == size
                and meta.get("mtime") and int(stat.st_mtime) == int(meta["mtime"])):
            sha = result["sha256"]
        else:
            sha = core.sha256_file(path)
    except OSError as exc:
        result["error"] = f"{tr('не удалось прочитать совместимую версию: ')}{exc}"
        return result
    if size != result["size"] or (result["sha256"] and sha != result["sha256"]):
        result["error"] = tr("совместимая версия повреждена — импортируйте заново")
        return result
    st = core.check_state(path)
    if st.error:
        result["error"] = st.error
        return result
    if st.state == "unknown":
        result["error"] = tr("файл не подходит: сигнатура гейта не найдена")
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
    if st.state not in ("unpatched", "patched"):
        return {"ok": False, "error": tr("файл не подходит: сигнатура гейта не найдена")}
    try:
        sha = core.sha256_file(src)
        size = os.path.getsize(src)
        os.makedirs(COMPAT_DIR, exist_ok=True)
        _copy_verified(src, COMPAT_BIN, sha)
        label = version or _source_version(src, sha) or ""
        meta = {
            "version": label,
            "sha256": sha,
            "size": size,
            "mtime": int(os.stat(COMPAT_BIN).st_mtime),
            "state": st.state,
            "source": src,
            "imported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        tmp = COMPAT_META + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, COMPAT_META)
        if os.path.isfile(_COMPAT_BIN_LEGACY) and _COMPAT_BIN_LEGACY != COMPAT_BIN:
            try:
                os.remove(_COMPAT_BIN_LEGACY)
            except OSError:
                pass
    except OSError as exc:
        return {"ok": False, "error": f"{tr('не удалось импортировать: ')}{exc}"}
    result = info()
    result["details"] = [
        f"{tr('импортировано из: ')}{src}",
        f"SHA-256: {sha}",
        f"{tr('версия: ')}{label or tr('неизвестна (укажите --version)')}",
    ]
    core.log(f"compat: imported {src} version={label or '?'} sha={sha}")
    return result


def install(install) -> dict:
    """Replace the installed core with the stored 2.38 copy and patch it."""
    out = {"action": "compat-failed", "state": "", "error": "", "details": []}
    ci = info()
    if not ci["ok"]:
        out["error"] = ci["error"] or tr("совместимая версия недоступна")
        return out
    path = install.core_path
    try:
        current_sha = core.sha256_file(path)
    except OSError as exc:
        out["error"] = f"{tr('не удалось прочитать установленный файл: ')}{exc}"
        return out
    if current_sha == ci["sha256"] and core.check_state(path).state == "patched":
        out["action"] = "compat-none"
        out["state"] = "patched"
        out["details"].append(tr("уже установлена совместимая версия"))
        return out

    # Keep a verified rollback copy of whatever is installed right now.
    try:
        bdir = core._backup_path(path, current_sha)
        orig = os.path.join(bdir, "language_server.exe.orig")
        if not (os.path.isfile(orig) and core.sha256_file(orig) == current_sha):
            _copy_verified(path, orig, current_sha)
            meta = {
                "original_path": path,
                "sha256": current_sha,
                "version": core.read_app_version(install),
                "patched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "tool": "antigravity-easy-patch",
            }
            with open(os.path.join(bdir, "meta.json"), "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
        out["details"].append(f"{tr('резервная копия текущего ядра: ')}{orig}")
    except OSError as exc:
        out["error"] = f"{tr('не удалось создать резервную копию: ')}{exc}"
        return out

    # Swap the binary itself; a failed copy leaves the original in place.
    try:
        _copy_verified(COMPAT_BIN, path, ci["sha256"])
    except OSError as exc:
        out["error"] = f"{tr('не удалось установить совместимую версию: ')}{exc}"
        return out

    ps = core.apply_patch(path, app_version=core.read_app_version(install))
    out["state"] = ps.state
    out["details"].extend(ps.details)
    if ps.error or ps.state != "patched":
        out["error"] = ps.error or tr("совместимая версия не пропатчена")
        return out
    try:
        sha = core.sha256_file(path)
    except OSError:
        sha = ci["sha256"]
    core._record_state(install, ps, "compat-patched",
                       version=core.read_app_version(install), sha256=sha)
    out["action"] = "compat-patched"
    out["details"].append(f"{tr('установлена совместимая версия ')}"
                          f"{ci['version'] or '?'}{tr(' и запатчена')}")
    core.log(f"compat: installed {ci['version'] or COMPAT_VERSION} into {path}")
    return out
