# antigravity-easy-patch: opt-in feature flags for the Antigravity app.
"""Enable features that Google ships behind developer flags.

The Electron app persists overrides in ``app_storage.json`` under
``jetski.developer.customFlagOverrides`` (a JSON string). This module edits
that file atomically, with a byte-exact backup for rollback.
"""

import json
import os
import shutil
import time

from . import core
from .i18n import tr

OVERRIDES_KEY = "jetski.developer.customFlagOverrides"
# Remote Control / pairing QR for the Android app.
REMOTE_CONTROL_FLAG = "enable-remote-control-hub-browser-stream"


def storage_path() -> str:
    return os.path.join(os.environ.get("APPDATA", ""), "Antigravity",
                        "app_storage.json")


def _load(path: str) -> dict:
    with open(path, "rb") as fh:
        payload = json.loads(fh.read().decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(tr("неожиданный формат app_storage.json"))
    return payload


def read_overrides(path: str = "") -> dict:
    path = path or storage_path()
    if not os.path.isfile(path):
        return {}
    raw = _load(path).get(OVERRIDES_KEY)
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return raw if isinstance(raw, dict) else {}


def set_flag(flag: str, enabled: bool, path: str = "", force: bool = False) -> dict:
    """Enable/disable one flag; returns a report dict."""
    path = path or storage_path()
    if not os.path.isfile(path):
        return {"ok": False, "error": f"{tr('файл не найден: ')}{path}"}
    if not force:
        try:
            if core._task_running("Antigravity.exe"):
                return {"ok": False,
                        "error": tr("Antigravity запущена — закройте её и повторите")}
        except RuntimeError as exc:
            return {"ok": False, "error": str(exc)}
    try:
        payload = _load(path)
        overrides = read_overrides(path)
        if enabled:
            overrides[flag] = True
        else:
            overrides.pop(flag, None)
        payload[OVERRIDES_KEY] = json.dumps(overrides, separators=(",", ":"))
        backup = path + ".agpatch-backup-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copyfile(path, backup)
        tmp = path + ".agpatch.tmp"
        with open(tmp, "wb") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{tr('не удалось изменить app_storage.json: ')}{exc}"}
    return {"ok": True, "path": path, "backup": backup, "flag": flag,
            "enabled": enabled, "overrides": overrides}


def enable_remote_control(path: str = "", force: bool = False) -> dict:
    return set_flag(REMOTE_CONTROL_FLAG, True, path=path, force=force)


def disable_remote_control(path: str = "", force: bool = False) -> dict:
    return set_flag(REMOTE_CONTROL_FLAG, False, path=path, force=force)
