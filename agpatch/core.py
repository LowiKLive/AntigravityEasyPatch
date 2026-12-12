# antigravity-easy-patch: core detection & binary patch engine.
"""Signatures, install discovery, patch/rollback logic."""

import hashlib
import json
import mmap
import os
import struct
import time
from dataclasses import dataclass, field
from .i18n import tr

def _default_app_dir() -> str:
    """State directory; ``AGPATCH_HOME`` overrides it (portable/tests).

    The override also keeps a detached helper process in sync with its parent:
    Windows Store Python virtualizes ``%LOCALAPPDATA%`` writes, so both sides
    must resolve the exact same directory explicitly.
    """
    override = (os.environ.get("AGPATCH_HOME") or "").strip()
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "AntigravityEasyPatch")


APP_DIR = _default_app_dir()
BACKUP_DIR = os.path.join(APP_DIR, "backups")
LOG_PATH = os.path.join(APP_DIR, "agpatch.log")
PATCH_STATE_PATH = os.path.join(APP_DIR, "patch_state.json")
PATCH_STATE_SCHEMA = 1

# ---------------------------------------------------------------------------
# Binary signatures.
#
# The Antigravity core (language_server, Go/x64) contains an eligibility gate:
#   48 85 DB            test rbx, rbx
#   75 XX               jne  ...            (XX = wildcard)
#   80 78 08 00         cmp  byte [rax+8], 0   <- "eligible" flag check
#   74 XX               je   skip              (XX = wildcard)
#   48 8B 54 24 70      mov  rdx, [rsp+0x70]   (context tail)
#
# The patch forces the flag to true and removes the conditional jump:
#   80 78 08 00 74 -> C6 40 08 01 90 90
# ---------------------------------------------------------------------------

SIG_CORE = b"\x48\x85\xDB\x75"          # fixed prologue of the gate
SIG_TAIL = b"\x48\x8B\x54\x24\x70"      # context after the gate

# Window layout after SIG_CORE (index -> expected byte or None for wildcard):
#   0: jne disp (wild)   1-4: 80 78 08 00      5: 74 (je opcode)
#   6: je disp (wild)    7-11: SIG_TAIL
_window_fixed_patched = {1: 0xC6, 2: 0x40, 3: 0x08, 4: 0x01, 5: 0x90, 6: 0x90, 7: 0x48, 8: 0x8B, 9: 0x54, 10: 0x24, 11: 0x70}
_window_fixed_unpatched = {1: 0x80, 2: 0x78, 3: 0x08, 4: 0x00, 5: 0x74, 7: 0x48, 8: 0x8B, 9: 0x54, 10: 0x24, 11: 0x70}

# 2.38.0+: the same gate, but the context tail moved one stack slot:
#   48 8B 54 24 78   mov rdx, [rsp+0x78]   (was [rsp+0x70])
# The patched body is identical; only byte 11 of the validation window differs.
_window_fixed_v2 = {1: 0x80, 2: 0x78, 3: 0x08, 4: 0x00, 5: 0x74,
                    7: 0x48, 8: 0x8B, 9: 0x54, 10: 0x24, 11: 0x78}
_window_fixed_v2_patched = {1: 0xC6, 2: 0x40, 3: 0x08, 4: 0x01, 5: 0x90, 6: 0x90,
                            7: 0x48, 8: 0x8B, 9: 0x54, 10: 0x24, 11: 0x78}

UNPATCHED_WINDOWS = (_window_fixed_unpatched, _window_fixed_v2)
PATCHED_WINDOWS = (_window_fixed_patched, _window_fixed_v2_patched)

WINDOW_LEN = 12

# Patch replacement: 6 bytes at offset (hit + 5): "cmp [rax+8],0 / je" -> "mov [rax+8],1 / nop nop"
PATCHED_BODY = bytes([0xC6, 0x40, 0x08, 0x01, 0x90, 0x90])


@dataclass
class Install:
    core_path: str                      # path to language_server.exe
    root: str = ""                      # install root dir
    app_exe: str = ""                   # main GUI exe (Antigravity.exe)
    legacy_main_js: str = ""            # old-layout main.js if present (not patched)

    def __str__(self) -> str:
        return self.core_path


@dataclass
class PatchState:
    path: str
    size: int
    state: str = "unknown"              # patched | unpatched | unknown
    hits_unpatched: int = 0
    hits_patched: int = 0
    error: str = ""
    details: list = field(default_factory=list)


def log(msg: str) -> None:
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Update detection / persistent patch state
# ---------------------------------------------------------------------------
def _load_patch_state() -> dict:
    try:
        with open(PATCH_STATE_PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        if isinstance(payload, dict) and isinstance(payload.get("installs"), dict):
            payload.setdefault("schema", PATCH_STATE_SCHEMA)
            payload.setdefault("warnings", {})
            return payload
    except (OSError, ValueError):
        pass
    return {"schema": PATCH_STATE_SCHEMA, "installs": {}, "warnings": {}}


def _save_patch_state(payload: dict) -> None:
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        tmp = PATCH_STATE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, PATCH_STATE_PATH)
    except OSError as exc:
        log(f"{tr('patch_state: не удалось сохранить: ')}{exc}")


def _state_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def patch_record(core_path: str) -> dict:
    """Return the saved record for this install (or an empty dict)."""
    return _load_patch_state()["installs"].get(_state_key(core_path), {})


def install_root(install: "Install") -> str:
    """Best-effort install root (the folder that contains resources/)."""
    if install.app_exe:
        return os.path.dirname(install.app_exe)
    parent = os.path.dirname(install.core_path)
    if os.path.basename(parent).lower() == "bin":
        resources = os.path.dirname(parent)
        if os.path.basename(resources).lower() == "resources":
            return os.path.dirname(resources)
    return os.path.dirname(parent)


def _asar_version(asar_path: str) -> str:
    """Read package.json version from an Electron app.asar without extra tools."""
    try:
        with open(asar_path, "rb") as fh:
            head = fh.read(16)
            if len(head) < 16:
                return ""
            header_size = struct.unpack_from("<I", head, 4)[0]
            json_len = struct.unpack_from("<I", head, 12)[0]
            if json_len <= 0 or json_len > (16 << 20) or header_size <= 0:
                return ""
            fh.seek(16)
            tree = json.loads(fh.read(json_len).decode("utf-8"))
            entry = (tree.get("files") or {}).get("package.json")
            if not isinstance(entry, dict):
                return ""
            base = 8 + header_size
            fh.seek(base + int(entry.get("offset", 0)))
            pkg = json.loads(fh.read(int(entry.get("size", 0))).decode("utf-8"))
            return str(pkg.get("version") or "")
    except (OSError, ValueError, KeyError, TypeError, struct.error):
        return ""


def read_app_version(install: "Install") -> str:
    """Antigravity version (e.g. 2.35.0), read from app.asar or the version file."""
    root = install_root(install)
    candidates = [os.path.join(root, "resources", "app.asar")]
    if install.root:
        candidates.append(os.path.join(install.root, "app.asar"))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            version = _asar_version(candidate)
            if version:
                return version
    try:
        with open(os.path.join(root, "version"), "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _fingerprint(path: str) -> dict:
    try:
        st = os.stat(path)
    except OSError:
        return {}
    return {"size": st.st_size, "mtime": int(st.st_mtime)}


def warn_once(key: str, title: str, text: str) -> None:
    """Show a Windows message box once per key (used when auto-patch cannot work)."""
    payload = _load_patch_state()
    warnings = payload.setdefault("warnings", {})
    if warnings.get(key):
        return
    warnings[key] = time.strftime("%Y-%m-%d %H:%M:%S")
    _save_patch_state(payload)
    if os.environ.get("AGPATCH_NO_MESSAGE_BOX", "") == "1":
        log(f"warn_once[{key}]: {text}")
        return
    try:
        import ctypes
        # Prefer MessageBoxTimeoutW so a hidden launcher is not blocked forever.
        try:
            ctypes.windll.user32.MessageBoxTimeoutW(
                None, text, title, 0x30 | 0x40000, 0, 15000)
        except AttributeError:
            ctypes.windll.user32.MessageBoxW(None, text, title, 0x30 | 0x40000)
    except Exception:  # noqa: BLE001
        pass



def _iter_window_hits(mm: mmap.mmap, filesize: int) -> "list[int]":
    """Find all SIG_CORE occurrences and validate the full window."""
    hits = []
    pos = 0
    while True:
        idx = mm.find(SIG_CORE, pos)
        # The validated window starts at idx + 4 (after SIG_CORE's 4 bytes) and
        # spans WINDOW_LEN bytes, so the whole window needs idx + 4 + WINDOW_LEN.
        if idx == -1 or idx + 4 + WINDOW_LEN > filesize:
            break
        pos = idx + 1
        if is_unpatched(mm, idx) or is_patched(mm, idx):
            hits.append(idx)
    return hits


def _match_window(mm: mmap.mmap, idx: int, fixed: dict) -> bool:
    for i, byte in fixed.items():
        if mm[idx + 4 + i] != byte:
            return False
    return True


def is_unpatched(mm: mmap.mmap, idx: int) -> bool:
    """True when this hit is an unpatched gate (any known signature variant)."""
    return any(_match_window(mm, idx, w) for w in UNPATCHED_WINDOWS)


def is_patched(mm: mmap.mmap, idx: int) -> bool:
    """True when this hit is an already patched gate (any known variant)."""
    return any(_match_window(mm, idx, w) for w in PATCHED_WINDOWS)


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def find_installs(extra_path: str = "") -> "list[Install]":
    """Discover Antigravity installs by looking for language_server.exe."""
    candidates_roots = []
    local = os.environ.get("LOCALAPPDATA", "")
    pf = os.environ.get("ProgramFiles", "")
    pf86 = os.environ.get("ProgramFiles(x86)", "")
    bases = [os.path.join(local, "Programs"), local, pf, pf86]
    for base in bases:
        if not base or not os.path.isdir(base):
            continue
        try:
            for name in os.listdir(base):
                if "antigravity" in name.lower():
                    p = os.path.join(base, name)
                    if os.path.isdir(p):
                        candidates_roots.append(p)
        except OSError:
            continue
    installs = []
    if extra_path:
        ep = os.path.abspath(extra_path)
        if os.path.isfile(ep):
            resources = os.path.dirname(os.path.dirname(ep))
            root = (os.path.dirname(resources)
                    if os.path.basename(resources).lower() == "resources" else resources)
            installs.append(Install(core_path=ep, root=resources,
                                    app_exe=_find_app_exe(root)))
        elif os.path.isdir(ep):
            candidates_roots.append(ep)

    seen = set()
    for root in candidates_roots:
        for core in _find_core_files(root):
            if core.lower() in seen:
                continue
            seen.add(core.lower())
            inst = Install(core_path=core, root=os.path.dirname(os.path.dirname(core)))
            inst.app_exe = _find_app_exe(root)
            legacy = os.path.join(root, "resources", "app", "out", "main.js")
            if os.path.isfile(legacy):
                inst.legacy_main_js = legacy
            installs.append(inst)
    return installs


def _find_core_files(root: str) -> "list[str]":
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in {
            "node_modules", ".git", ".ag-backups", "cache", "logs", "tmp"}]
        # avoid descending too deep
        rel = os.path.relpath(dirpath, root)
        if rel != "." and rel.count(os.sep) > 5:
            dirnames[:] = []
            continue
        for name in filenames:
            if name.lower() == "language_server.exe":
                found.append(os.path.join(dirpath, name))
    return found


def _find_app_exe(root: str) -> str:
    best = ""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in {"node_modules", ".git"}]
        rel = os.path.relpath(dirpath, root)
        if rel != "." and rel.count(os.sep) > 3:
            dirnames[:] = []
            continue
        for name in filenames:
            low = name.lower()
            if low in ("antigravity.exe", "antigravity ide.exe") and low.endswith(".exe"):
                cand = os.path.join(dirpath, name)
                if "resources" not in cand.lower():
                    best = cand
                    return best
    return best


def check_state(core_path: str) -> PatchState:
    st = PatchState(path=core_path, size=0)
    try:
        st.size = os.path.getsize(core_path)
    except OSError as exc:
        st.error = f"{tr('не удалось открыть файл: ')}{exc}"
        return st
    try:
        with open(core_path, "rb") as fh:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                hits = _iter_window_hits(mm, st.size)
                for idx in hits:
                    if is_unpatched(mm, idx):
                        st.hits_unpatched += 1
                    if is_patched(mm, idx):
                        st.hits_patched += 1
    except (OSError, ValueError) as exc:
        st.error = f"{tr('ошибка чтения: ')}{exc}"
        return st
    if st.hits_unpatched == 1 and st.hits_patched == 0:
        st.state = "unpatched"
    elif st.hits_patched >= 1 and st.hits_unpatched == 0:
        st.state = "patched"
    elif st.hits_unpatched == 0 and st.hits_patched == 0:
        st.state = "unknown"
        st.details.append(tr('сигнатура не найдена: версия не поддерживается или файл другой'))
    else:
        st.state = "ambiguous"
        st.details.append(f"{tr('несколько совпадений (ориг: ')}{st.hits_unpatched}{tr(', патч: ')}{st.hits_patched})")
    return st


def _backup_path(core_path: str, sha: str = "") -> str:
    sha = sha or sha256_file(core_path)
    d = os.path.join(BACKUP_DIR, sha[:16])
    os.makedirs(d, exist_ok=True)
    return d


def apply_patch(core_path: str, force: bool = False, app_version: str = "") -> PatchState:
    log(f"apply_patch: {core_path} force={force}")
    st = check_state(core_path)
    if st.error:
        return st
    if st.state == "patched":
        if not force:
            st.details.append(tr('уже пропатчено — изменений не требуется'))
            return st
        # Force verifies the patched binary and the rollback backup; rewriting a
        # healthy file cannot improve it.
        st.details.append(tr('уже пропатчено — принудительная проверка выполнена'))
        backup = latest_backup_for(core_path)
        if not backup:
            st.details.append(tr('внимание: резервная копия для отката не найдена'))
        else:
            meta_sha = ""
            try:
                with open(os.path.join(os.path.dirname(backup), "meta.json"),
                          "r", encoding="utf-8-sig") as fh:
                    meta_sha = str(json.load(fh).get("sha256") or "")
            except (OSError, ValueError, AttributeError):
                meta_sha = ""
            try:
                actual_sha = sha256_file(backup)
            except OSError as exc:
                st.details.append(f"{tr('внимание: резервную копию не удалось прочитать: ')}{exc}")
            else:
                if meta_sha and actual_sha != meta_sha:
                    st.details.append(
                        f"{tr('внимание: резервная копия повреждена ')}"
                        f"(sha256 {actual_sha[:12]}… != {meta_sha[:12]}…)"
                    )
                else:
                    st.details.append(f"{tr('резервная копия для отката: OK (')}{backup})")
        return st
    if st.state != "unpatched":
        return st

    # Scan before touching anything: a non-matching binary must not leave a
    # junk backup behind, and the copy must be of the still-pristine file.
    targets = []
    try:
        with open(core_path, "rb") as fh:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                targets = [idx for idx in _iter_window_hits(mm, st.size)
                           if is_unpatched(mm, idx)]
    except (OSError, ValueError) as exc:
        st.error = f"{tr('ошибка чтения: ')}{exc}"
        return st
    if not targets:
        st.error = tr('не удалось применить патч: подходящая сигнатура не найдена')
        log(f"apply_patch: {st.error}")
        return st

    done = 0
    try:
        original_sha = sha256_file(core_path)
        bdir = _backup_path(core_path, original_sha)
        orig_copy = os.path.join(bdir, "language_server.exe.orig")
        backup_ok = False
        if os.path.isfile(orig_copy):
            try:
                backup_ok = sha256_file(orig_copy) == original_sha
            except OSError:
                backup_ok = False
        if not backup_ok:
            with open(core_path, "rb") as src, open(orig_copy, "wb") as dst:
                while True:
                    block = src.read(1 << 20)
                    if not block:
                        break
                    dst.write(block)
            if sha256_file(orig_copy) != original_sha:
                st.error = tr('не удалось создать целостную резервную копию — патч отменён')
                log(f"apply_patch: {st.error}")
                return st
            meta = {
                "original_path": core_path,
                "sha256": original_sha,
                "version": app_version,
                "patched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "tool": "antigravity-easy-patch",
            }
            with open(os.path.join(bdir, "meta.json"), "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)

        with open(core_path, "r+b") as fh:
            with mmap.mmap(fh.fileno(), 0) as mm:
                for idx in targets:
                    if not is_unpatched(mm, idx):
                        continue
                    off = idx + 5
                    mm[off:off + len(PATCHED_BODY)] = PATCHED_BODY
                    done += 1
                mm.flush()
    except (OSError, ValueError) as exc:
        st.error = f"{tr('не удалось записать патч: ')}{exc}{tr(' (закройте Antigravity и повторите)')}"
        log(f"apply_patch: {st.error}")
        return st
    if done == 0:
        st.error = tr('не удалось применить патч: файл изменился во время записи')
        log(f"apply_patch: {st.error}")
        return st
    st2 = check_state(core_path)
    st2.details.append(f"{tr('пропатчено байт-патчей: ')}{done}")
    return st2


def _record_state(install: Install, ps: PatchState, action: str, version: str = "",
                  sha256: str = "", previous: dict | None = None) -> dict:
    payload = _load_patch_state()
    key = _state_key(install.core_path)
    previous = previous or payload["installs"].get(key, {})
    fp = _fingerprint(install.core_path)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    record = {
        "path": install.core_path,
        "version": version,
        "size": fp.get("size", 0),
        "mtime": fp.get("mtime", 0),
        "state": ps.state,
        "action": action,
        "checked_at": now,
        "sha256": sha256 or previous.get("sha256", ""),
        "patched_at": previous.get("patched_at", ""),
    }
    if ps.state == "patched":
        record["patched_at"] = previous.get("patched_at") or now
    payload["installs"][key] = record
    _save_patch_state(payload)
    return record


def ensure_patched(install: Install, close_app: bool = True, force: bool = False) -> dict:
    """Detect an Antigravity update and patch the new binary automatically.

    Runs on every shortcut start. ``changed`` is True when the binary or the
    installed version differs from the last saved state. With ``force`` a
    healthy patched binary is re-verified (signature + rollback backup)
    instead of being rewritten.
    """
    path = install.core_path
    version = read_app_version(install)
    fingerprint = _fingerprint(path)
    payload = _load_patch_state()
    previous = payload["installs"].get(_state_key(path), {})
    result = {
        "path": path,
        "version": version,
        "previous_version": previous.get("version", ""),
        "changed": False,
        "action": "checked",
        "state": "unknown",
        "error": "",
        "closed": [],
        "details": [],
        "record": {},
    }
    if not fingerprint:
        result["state"] = "missing"
        result["error"] = tr('файл language_server.exe не найден')
        return result

    changed = bool(previous) and (
        previous.get("size") != fingerprint["size"]
        or previous.get("mtime") != fingerprint["mtime"]
        or previous.get("version") != version
    )
    result["changed"] = changed
    if changed:
        if previous.get("version") and version and previous["version"] != version:
            log(f"{tr('обнаружено обновление Antigravity: ')}{previous['version']} -> {version}")
        else:
            log(f"{tr('файл Antigravity изменился (версия ')}{version or '?'})")

    ps = check_state(path)
    if ps.error:
        result["action"] = "error"
        result["state"] = "error"
        result["error"] = ps.error
        result["record"] = _record_state(install, ps, "error", version=version, previous=previous)
        log(f"{tr('ensure_patched: ошибка чтения ')}{path}: {ps.error}")
        return result

    # Newer Antigravity builds (2.40+) have no client-side gate, so there is
    # no signature to patch.  If the user has imported the last patchable core
    # (2.38), swap it in here and patch that instead of giving up.
    compat_result = None
    if ps.state == "unknown":
        from . import compat
        if compat.available():
            if close_app:
                result["closed"] = ensure_app_closed(install)
            compat_result = compat.install(install)
            result["details"].extend(compat_result.get("details", []))
            if compat_result.get("error"):
                result["error"] = compat_result["error"]
            changed = True
            result["changed"] = True
            ps = check_state(path)
            log(f"{tr('compat: подмена ядра: ')}{compat_result['action']} "
                f"{tr('состояние ')}{ps.state}")

    if ps.state == "unpatched":
        if close_app:
            result["closed"] = ensure_app_closed(install)
        ps = apply_patch(path, force=force, app_version=version)
        result["action"] = "patched" if ps.state == "patched" else "patch-failed"
    elif ps.state == "patched":
        if force:
            ps = apply_patch(path, force=True, app_version=version)
            result["action"] = "verified" if ps.state == "patched" else "verify-failed"
        else:
            result["action"] = "none"
    elif ps.state == "unknown":
        result["action"] = "unsupported"
    else:
        result["action"] = "ambiguous"

    if compat_result is not None:
        result["action"] = ("compat-patched" if ps.state == "patched"
                            else "compat-failed")

    sha = previous.get("sha256", "")
    if (changed or not sha) and ps.state in ("patched", "unpatched"):
        try:
            sha = sha256_file(path)
        except OSError:
            sha = ""
    result["record"] = _record_state(install, ps, result["action"], version=version,
                                     sha256=sha, previous=previous)
    result["state"] = ps.state
    result["error"] = ps.error
    result["details"] = list(ps.details)
    log(f"ensure_patched: {path} version={version or '?'} changed={changed} "
        f"action={result['action']} state={ps.state}")
    return result



def latest_backup_for(core_path: str, version: str = "") -> str:
    """Find the most recent .orig backup whose meta matches this path.

    When ``version`` is given, backups whose meta records a different version
    are skipped; legacy backups without a version field are kept as a fallback.
    """
    best = ""
    best_ts = ""
    candidates = []
    if not os.path.isdir(BACKUP_DIR):
        return best
    for name in os.listdir(BACKUP_DIR):
        d = os.path.join(BACKUP_DIR, name)
        meta_file = os.path.join(d, "meta.json")
        orig_file = os.path.join(d, "language_server.exe.orig")
        if not (os.path.isfile(meta_file) and os.path.isfile(orig_file)):
            continue
        try:
            with open(meta_file, "r", encoding="utf-8-sig") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        if os.path.normcase(meta.get("original_path", "")) != os.path.normcase(core_path):
            continue
        meta_version = str(meta.get("version") or "")
        if version and meta_version and meta_version != version:
            continue
        candidates.append((meta.get("patched_at", ""), orig_file, meta_version))
    if version:
        versioned = [c for c in candidates if c[2] == version]
        if versioned:
            candidates = versioned
    for ts, orig_file, _mv in candidates:
        if ts >= best_ts:
            best_ts = ts
            best = orig_file
    return best


def rollback_patch(core_path: str, expected_version: str = "") -> PatchState:
    log(f"rollback_patch: {core_path} expected_version={expected_version or '?'}")
    orig = latest_backup_for(core_path, expected_version)
    if not orig and expected_version:
        # Fall back to any backup for this binary, but warn about the version gap.
        orig = latest_backup_for(core_path)
    if not orig:
        st = check_state(core_path)
        st.error = tr('резервная копия не найдена — откат невозможен')
        return st
    # Refuse to overwrite a working install with a truncated/corrupted backup.
    meta = {}
    try:
        with open(os.path.join(os.path.dirname(orig), "meta.json"),
                  "r", encoding="utf-8-sig") as fh:
            meta = json.load(fh) or {}
    except (OSError, ValueError, AttributeError):
        meta = {}
    expected = str(meta.get("sha256") or "")
    backup_version = str(meta.get("version") or "")
    if expected_version and backup_version and backup_version != expected_version:
        st = check_state(core_path)
        st.error = (f"{tr('резервная копия от другой версии Antigravity — откат отменён ')}"
                    f"{tr('(бэкап ')}{backup_version}{tr(', установлена ')}{expected_version})")
        log(f"rollback_patch: {st.error}")
        return st
    if expected:
        try:
            actual = sha256_file(orig)
        except OSError as exc:
            st = check_state(core_path)
            st.error = f"{tr('резервная копия недоступна: ')}{exc}"
            return st
        if actual != expected:
            st = check_state(core_path)
            st.error = (f"{tr('резервная копия повреждена — откат отменён ')}"
                        f"(sha256 {actual[:12]}… != {expected[:12]}…)")
            log(f"rollback_patch: {st.error}")
            return st
    tmp = orig + ".restore"
    try:
        with open(orig, "rb") as src, open(tmp, "wb") as dst:
            while True:
                block = src.read(1 << 20)
                if not block:
                    break
                dst.write(block)
        os.replace(tmp, core_path)
    except OSError as exc:
        try:
            os.remove(tmp)
        except OSError:
            pass
        st = check_state(core_path)
        st.error = f"{tr('не удалось восстановить файл: ')}{exc}"
        return st
    st = check_state(core_path)
    if not backup_version:
        st.details.append(tr('внимание: версия резервной копии неизвестна'))
    st.details.append(f"{tr('восстановлено из: ')}{orig}")
    try:
        _record_state(Install(core_path=core_path), st, "rollback")
    except Exception as exc:  # noqa: BLE001 - rollback itself succeeded
        log(f"{tr('rollback: не удалось обновить patch_state: ')}{exc}")
    return st


def ensure_app_closed(install: Install) -> "list[str]":
    """Kill Antigravity processes before patching (returns what was closed).

    ``tasklist`` is used first because ``taskkill`` output is localized and the
    old "SUCCESS" check silently reported nothing on Russian Windows.
    """
    import subprocess
    closed = []
    for image in ("Antigravity.exe", "language_server.exe"):
        running = False
        try:
            listing = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH"],
                capture_output=True, text=True, timeout=20,
            )
            running = image.lower() in (listing.stdout or "").lower()
        except (OSError, subprocess.SubprocessError):
            running = False
        if not running:
            continue
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/IM", image],
                capture_output=True, text=True, timeout=30,
            )
            closed.append(image)
        except (OSError, subprocess.SubprocessError) as exc:
            closed.append(f"{image}{tr(': не удалось закрыть (')}{exc})")
    time.sleep(1)
    return closed
