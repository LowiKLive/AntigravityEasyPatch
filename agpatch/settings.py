"""User settings stored in %LOCALAPPDATA%\\AntigravityEasyPatch\\settings.json."""
from __future__ import annotations

import json
import os

from . import core

PATH = os.path.join(core.APP_DIR, "settings.json")
DEFAULTS = {"defender_auto": False, "language": "auto", "theme": "auto"}


def load() -> dict:
    data = {}
    try:
        with open(PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if isinstance(payload, dict):
            data = payload
    except (OSError, ValueError):
        data = {}
    out = dict(DEFAULTS)
    out.update(data)
    return out


def save(patch: dict) -> None:
    current = load()
    current.update(patch or {})
    try:
        os.makedirs(core.APP_DIR, exist_ok=True)
        tmp = PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(current, fh, ensure_ascii=False, indent=2, sort_keys=True)
        os.replace(tmp, PATH)
    except OSError as exc:
        core.log(f"settings: save failed: {exc}")


def get(key: str, default=None):
    return load().get(key, DEFAULTS.get(key, default))
