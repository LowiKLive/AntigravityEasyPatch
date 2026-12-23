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
def _read_meta(meta_file: str) -> dict:
    try:
        with open(meta_file, "r", encoding="utf-8-sig") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return {}
    return meta if isinstance(meta, dict) else {}


def _state_payload(payload) -> dict:
    if not isinstance(payload, dict):
        return {"schema": PATCH_STATE_SCHEMA, "installs": {}, "warnings": {}}
    if not isinstance(payload.get("installs"), dict):
        payload["installs"] = {}
    if not isinstance(payload.get("warnings"), dict):
        payload["warnings"] = {}
    return payload


def _load_patch_state() -> dict:
    try:
        with open(PATCH_STATE_PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        return _state_payload(payload)
    except (OSError, ValueError):
        pass
    return {"schema": PATCH_STATE_SCHEMA, "installs": {}, "warnings": {}}


def _save_patch_state(payload: dict) -> None:
    payload = _state_payload(payload)
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        tmp = PATCH_STATE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, PATCH_STATE_PATH)
    except OSError as exc:
        log(f"{tr('patch_state: не удалось сохранить: ')}{exc}")
        raise


def _state_key(path: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(str(path or ""))))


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



def _pe_exec_ranges(mm: mmap.mmap, filesize: int) -> "list[tuple[int, int]]":
    """Executable PE section ranges (file offsets), or [] when not a PE.

    Scanning only code sections avoids matching the gate pattern inside
    embedded data or resources (idea from QNIX-Dev's open-source patcher).
    """
    try:
        if filesize < 0x40 or mm[0:2] != b"MZ":
            return []
        e_lfanew = struct.unpack_from("<I", mm, 0x3C)[0]
        if e_lfanew + 24 > filesize or mm[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return []
        coff = e_lfanew + 4
        num_sections = struct.unpack_from("<H", mm, coff + 2)[0]
        opt_size = struct.unpack_from("<H", mm, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", mm, opt)[0]
        if magic not in (0x10B, 0x20B):
            return []
        section_table = opt + opt_size
        ranges = []
        for i in range(num_sections):
            off = section_table + i * 40
            if off + 40 > filesize:
                break
            raw_size = struct.unpack_from("<I", mm, off + 16)[0]
            raw_ptr = struct.unpack_from("<I", mm, off + 20)[0]
            characteristics = struct.unpack_from("<I", mm, off + 36)[0]
            if not characteristics & 0x20000000 or not raw_size:  # IMAGE_SCN_MEM_EXECUTE
                continue
            start, end = raw_ptr, min(filesize, raw_ptr + raw_size)
            if start < end:
                ranges.append((start, end))
        return ranges
    except (struct.error, ValueError, IndexError):
        return []


def is_pe_with_code(path: str) -> bool:
    """True only for a PE with at least one executable section."""
    try:
        with open(path, "rb") as fh:
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                return bool(_pe_exec_ranges(mm, mm.size()))
    except (OSError, ValueError):
        return False


def _iter_window_hits(mm: mmap.mmap, filesize: int) -> "list[int]":
    """Find all SIG_CORE occurrences and validate the full window."""
    hits = []
    # Fail closed: a non-PE file or a PE without executable sections is never
    # patched (the old whole-file fallback could modify arbitrary data).
    ranges = _pe_exec_ranges(mm, filesize)
    for start, end in ranges:
        pos = start
        while True:
            idx = mm.find(SIG_CORE, pos, end)
            # The validated window starts at idx + 4 (after SIG_CORE's 4 bytes)
            # and spans WINDOW_LEN bytes, so the whole window needs
            # idx + 4 + WINDOW_LEN inside this range.
            if idx == -1 or idx + 4 + WINDOW_LEN > end:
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


def _registry_roots() -> "list[str]":
    """Install dirs recorded in the Windows uninstall registry keys."""
    if os.name != "nt":
        return []
    roots = []
    try:
        import winreg
    except ImportError:
        return roots
    locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, sub in locations:
        try:
            with winreg.OpenKey(hive, sub) as key:
                for index in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        with winreg.OpenKey(key, winreg.EnumKey(key, index)) as entry:
                            def value(name: str) -> str:
                                try:
                                    return str(winreg.QueryValueEx(entry, name)[0] or "")
                                except OSError:
                                    return ""
                            display, location = value("DisplayName"), value("InstallLocation")
                    except OSError:
                        continue
                    if location and "antigravity" in (display + location).lower():
                        roots.append(location)
        except OSError:
            continue
    return roots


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
    candidates_roots.extend(root for root in _registry_roots() if os.path.isdir(root))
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
    elif st.hits_patched == 1 and st.hits_unpatched == 0:
        st.state = "patched"
    elif st.hits_patched > 1 and st.hits_unpatched == 0:
        st.state = "ambiguous"
        st.details.append(tr("несколько пропатченных гейтов — файл отклонён"))
    elif st.hits_unpatched == 0 and st.hits_patched == 0:
        st.state = "unknown"
        st.details.append(tr('сигнатура не найдена: версия не поддерживается или файл другой'))
    else:
        st.state = "ambiguous"
        st.details.append(f"{tr('несколько совпадений (ориг: ')}{st.hits_unpatched}{tr(', патч: ')}{st.hits_patched})")
    return st


def _backup_path(core_path: str, sha: str = "") -> str:
    """Backup dir isolated per install (same core in two installs must not clash)."""
    sha = sha or sha256_file(core_path)
    key = hashlib.sha256(
        os.path.normcase(os.path.abspath(core_path)).encode("utf-8", "replace")
    ).hexdigest()[:8]
    d = os.path.join(BACKUP_DIR, sha[:12] + "-" + key)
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
        backup = latest_backup_for(core_path, app_version)
        if not backup:
            st.error = tr('резервная копия для отката не найдена — проверка не пройдена')
            log(f"apply_patch: {st.error}")
            return st
        meta = {}
        try:
            with open(os.path.join(os.path.dirname(backup), "meta.json"),
                      "r", encoding="utf-8-sig") as fh:
                loaded = json.load(fh)
            meta = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            pass
        meta_sha = str(meta.get("sha256") or "") if isinstance(meta, dict) else ""
        if not meta_sha:
            st.error = tr('метаданные резервной копии повреждены — проверка не пройдена')
            return st
        try:
            actual_sha = sha256_file(backup)
        except OSError as exc:
            st.error = f"{tr('резервную копию не удалось прочитать: ')}{exc}"
            return st
        if actual_sha != meta_sha:
            st.error = (f"{tr('резервная копия повреждена — проверка не пройдена ')}"
                        f"(sha256 {actual_sha[:12]}… != {meta_sha[:12]}…)")
            return st
        st.details.append(f"{tr('резервная копия для отката: OK (')}{backup})")
        return st
    if st.state != "unpatched":
        if st.state in ("ambiguous", "unknown") and not st.error:
            st.error = tr('сигнатура гейта неоднозначна или не найдена — патч отменён')
        return st

    done = 0
    try:
        # The hash is the source of truth for this whole operation. Every copy
        # is verified against it, so a file changed between the scan, the
        # backup and the patch copy aborts instead of patching a different
        # binary than the one that was backed up (TOCTOU fix).
        original_sha = sha256_file(core_path)
        bdir = _backup_path(core_path, original_sha)
        orig_copy = os.path.join(bdir, "language_server.exe.orig")
        meta_file = os.path.join(bdir, "meta.json")
        backup_ok = False
        if os.path.isfile(orig_copy):
            try:
                backup_ok = sha256_file(orig_copy) == original_sha
            except OSError:
                backup_ok = False
        meta_ok = False
        if backup_ok and os.path.isfile(meta_file):
            try:
                with open(meta_file, "r", encoding="utf-8-sig") as fh:
                    loaded = json.load(fh)
                meta_ok = (
                    isinstance(loaded, dict)
                    and str(loaded.get("sha256") or "") == original_sha
                    and os.path.normcase(os.path.abspath(os.path.expanduser(str(loaded.get("original_path") or ""))))
                    == os.path.normcase(os.path.abspath(core_path))
                )
            except (OSError, ValueError):
                meta_ok = False
        if not backup_ok:
            backup_tmp = orig_copy + ".tmp"
            try:
                with open(core_path, "rb") as src, open(backup_tmp, "wb") as dst:
                    while True:
                        block = src.read(1 << 20)
                        if not block:
                            break
                        dst.write(block)
                    dst.flush()
                    os.fsync(dst.fileno())
                if sha256_file(backup_tmp) != original_sha:
                    st.error = tr('не удалось создать целостную резервную копию — патч отменён')
                    log(f"apply_patch: {st.error}")
                    return st
                os.replace(backup_tmp, orig_copy)
            finally:
                try:
                    os.remove(backup_tmp)
                except OSError:
                    pass
            if sha256_file(orig_copy) != original_sha:
                st.error = tr('не удалось создать целостную резервную копию — патч отменён')
                log(f"apply_patch: {st.error}")
                return st
        if not meta_ok:
            # A valid .orig without valid meta is useless for rollback: repair it.
            meta = {
                "original_path": core_path,
                "sha256": original_sha,
                "version": app_version,
                "patched_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "tool": "antigravity-easy-patch",
            }
            with open(meta_file + ".tmp", "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(meta_file + ".tmp", meta_file)

        patch_tmp = core_path + ".agpatch.tmp"
        try:
            with open(core_path, "rb") as src, open(patch_tmp, "wb") as dst:
                while True:
                    block = src.read(1 << 20)
                    if not block:
                        break
                    dst.write(block)
                dst.flush()
                os.fsync(dst.fileno())
            if sha256_file(patch_tmp) != original_sha:
                raise OSError(tr('файл изменился между чтением и копированием — патч отменён'))
            try:
                os.chmod(patch_tmp, os.stat(core_path).st_mode)
            except OSError:
                pass
            # Re-scan the verified copy: offsets must come from the exact
            # bytes we are about to install, not from an earlier read.
            with open(patch_tmp, "r+b") as fh:
                with mmap.mmap(fh.fileno(), 0) as mm:
                    all_hits = _iter_window_hits(mm, mm.size())
                    fresh = [idx for idx in all_hits if is_unpatched(mm, idx)]
                    if len(all_hits) != 1 or len(fresh) != 1:
                        raise ValueError(
                            f"{tr('ожидался один гейт, найдено ')}{len(fresh)}")
                    for idx in fresh:
                        off = idx + 5
                        mm[off:off + len(PATCHED_BODY)] = PATCHED_BODY
                        done += 1
                    mm.flush()
                    fh.flush()
                    os.fsync(fh.fileno())
            if done:
                if sha256_file(core_path) != original_sha:
                    raise OSError(tr('цель изменилась перед заменой — патч отменён'))
                os.replace(patch_tmp, core_path)
        finally:
            try:
                os.remove(patch_tmp)
            except OSError:
                pass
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


def _mark_compat_failure(path: str, error: str, sha256: str = "") -> None:
    payload = _load_patch_state()
    key = _state_key(path)
    record = payload.get("installs", {}).get(key)
    if not isinstance(record, dict):
        record = {"path": path}
    record.update({"state": "error", "action": "compat-failed",
                   "error": str(error)[:400],
                   "sha256": sha256 or record.get("sha256", ""),
                   "checked_at": time.strftime("%Y-%m-%d %H:%M:%S")})
    payload["installs"][key] = record
    _save_patch_state(payload)


def _set_compat_disabled(path: str, disabled: bool) -> None:
    payload = _load_patch_state()
    record = payload.get("installs", {}).get(_state_key(path))
    if isinstance(record, dict):
        if disabled:
            record["compat_disabled"] = True
        else:
            record.pop("compat_disabled", None)
        _save_patch_state(payload)


def clear_compat_failure(path: str) -> None:
    payload = _load_patch_state()
    record = payload.get("installs", {}).get(_state_key(path))
    if isinstance(record, dict):
        record.pop("error", None)
        if str(record.get("action") or "") == "compat-failed":
            record["action"] = "none"
        record["state"] = check_state(path).state
        record.pop("compat_disabled", None)
        _save_patch_state(payload)


def _mark_compat_state(path: str) -> None:
    payload = _load_patch_state()
    record = payload.get("installs", {}).get(_state_key(path))
    if isinstance(record, dict):
        record["compat"] = True
        _save_patch_state(payload)


def _record_state(install: Install, ps: PatchState, action: str, version: str = "",
                  sha256: str = "", previous: dict | None = None) -> dict:
    payload = _load_patch_state()
    key = _state_key(install.core_path)
    previous = previous or payload["installs"].get(key, {})
    fp = _fingerprint(install.core_path)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    record = {
        "path": os.path.abspath(os.path.expanduser(str(install.core_path))),
        "version": version,
        "size": fp.get("size", 0),
        "mtime": fp.get("mtime", 0),
        "state": ps.state,
        "action": action,
        "checked_at": now,
        "sha256": sha256 or previous.get("sha256", ""),
        "patched_at": previous.get("patched_at", ""),
        "compat": bool(previous.get("compat")) if isinstance(previous, dict) else False,
        "error": (str(previous.get("error") or "")
                   if isinstance(previous, dict) else ""),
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
    if not isinstance(previous, dict):
        previous = {}
    if isinstance(previous, dict) and previous.get("action") == "compat-failed" \
            and previous.get("error"):
        result = {
            "path": path, "version": version,
            "previous_version": previous.get("version", ""),
            "changed": False, "action": "compat-failed", "state": "error",
            "error": tr('прошлый compat-swap завершился ошибкой: ') + str(previous["error"]),
            "closed": [], "details": [], "record": previous,
        }
        log(f"ensure_patched: sticky compat-failure {path}: {previous['error']}")
        return result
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
        if isinstance(previous, dict) and previous.get("compat_disabled"):
            result["action"] = "unsupported"
            result["details"].append(tr(
                'Автоподмена отключена после отката. Включите её: agpatch compat-setup'))
        elif compat.available():
            if close_app:
                try:
                    result["closed"] = ensure_app_closed(install)
                except RuntimeError as exc:
                    result["action"] = "close-failed"
                    result["state"] = "error"
                    result["error"] = str(exc)
                    result["record"] = _record_state(
                        install, check_state(path), "close-failed",
                        version=version, previous=previous)
                    return result
                if not app_close_ok(result["closed"]):
                    result["action"] = "close-failed"
                    result["state"] = "error"
                    result["error"] = tr('не удалось закрыть Antigravity — патч отменён')
                    result["record"] = _record_state(
                        install, check_state(path), "close-failed",
                        version=version, previous=previous)
                    return result
            compat_result = compat.install(install)
            result["details"].extend(compat_result.get("details", []))
            if compat_result.get("error"):
                # Keep the original error and refuse to continue with a
                # replaced but unpatched core.
                result["action"] = "compat-failed"
                result["state"] = "error"
                result["error"] = compat_result["error"]
                _mark_compat_failure(path, compat_result["error"],
                                     sha256_file(path) if os.path.isfile(path) else "")
                result["record"] = patch_record(path)
                log(f"ensure_patched: compat-failed {compat_result['error']}")
                return result
            changed = True
            result["changed"] = True
            ps = check_state(path)
            log(f"{tr('compat: подмена ядра: ')}{compat_result['action']} "
                f"{tr('состояние ')}{ps.state}")

    if ps.state == "unpatched":
        if close_app:
            try:
                result["closed"] = ensure_app_closed(install)
            except RuntimeError as exc:
                result["action"] = "close-failed"
                result["state"] = "error"
                result["error"] = str(exc)
                result["record"] = _record_state(
                    install, ps, "close-failed", version=version, previous=previous)
                return result
            if not app_close_ok(result["closed"]):
                result["action"] = "close-failed"
                result["state"] = "error"
                result["error"] = tr('не удалось закрыть Antigravity — патч отменён')
                result["record"] = _record_state(
                    install, ps, "close-failed", version=version, previous=previous)
                return result
        ps = apply_patch(path, force=force, app_version=version)
        result["action"] = "patched" if ps.state == "patched" else "patch-failed"
    elif ps.state == "patched":
        if force:
            ps = apply_patch(path, force=True, app_version=version)
            result["action"] = ("verified" if ps.state == "patched" and not ps.error
                                else "verify-failed")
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
    current_previous = patch_record(path) if compat_result is not None else previous
    if not isinstance(current_previous, dict):
        current_previous = previous
    current_previous = dict(current_previous)
    if result["action"] in ("patched", "compat-patched", "none", "verified"):
        current_previous["error"] = ""
    result["record"] = _record_state(
        install, ps, result["action"], version=version,
        sha256=sha, previous=current_previous)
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
        if not isinstance(meta, dict):
            continue
        if meta.get("compat"):
            continue
        original_path = meta.get("original_path")
        if not isinstance(original_path, str):
            continue
        if (os.path.normcase(os.path.abspath(os.path.expanduser(original_path)))
                != os.path.normcase(os.path.abspath(core_path))):
            continue
        expected = str(meta.get("sha256") or "")
        if expected:
            try:
                if sha256_file(orig_file) != expected:
                    continue
            except OSError:
                continue
        meta_version = str(meta.get("version") or "")
        if version and meta_version and meta_version != version:
            continue
        stamp = meta.get("patched_at", "")
        candidates.append((stamp if isinstance(stamp, str) else "", orig_file, meta_version))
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
            loaded = json.load(fh)
            meta = loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError, AttributeError):
        meta = {}
    expected = str(meta.get("sha256") or "")
    backup_version = str(meta.get("version") or "") if isinstance(meta, dict) else ""
    if not expected:
        st = check_state(core_path)
        st.error = tr('в резервной копии нет SHA-256 — откат отменён')
        return st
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
    current_sha = sha256_file(core_path)
    # Create the temp file next to the TARGET, not next to the backup:
    # os.replace() cannot move across volumes (WinError 17 on C: -> D:).
    tmp = core_path + ".restore.tmp"
    try:
        with open(orig, "rb") as src, open(tmp, "wb") as dst:
            while True:
                block = src.read(1 << 20)
                if not block:
                    break
                dst.write(block)
            dst.flush()
            os.fsync(dst.fileno())
        if expected and sha256_file(tmp) != expected:
            raise OSError(tr('восстанавливаемая копия не прошла проверку SHA-256'))
        if sha256_file(core_path) != current_sha:
            raise OSError(tr('цель изменилась перед восстановлением — откат отменён'))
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
        _record_state(Install(core_path=core_path), st, "rollback",
                      version=backup_version, sha256=expected)
        # Explicit rollback must not silently trigger another compat swap.
        _set_compat_disabled(core_path, True)
    except Exception as exc:  # noqa: BLE001 - rollback itself succeeded
        log(f"{tr('rollback: не удалось обновить patch_state: ')}{exc}")
    return st


CLOSE_FAIL_MARK = "НЕ ЗАКРЫТ"


def app_close_ok(closed: "list[str]") -> bool:
    return not any(CLOSE_FAIL_MARK in item for item in closed)


def _pid_alive(pid: int) -> bool:
    import subprocess
    try:
        r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                           capture_output=True, text=True, timeout=15)
        return r.returncode == 0 and str(pid) in (r.stdout or "")
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"tasklist PID {pid}: {exc}") from exc


def _task_running(image: str) -> bool:
    """Return True/False; a failed *query* is an error, never "not running"."""
    import subprocess
    try:
        listing = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH"],
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"tasklist {image}: {exc}") from exc
    if listing.returncode != 0:
        raise RuntimeError(f"tasklist {image}: rc={listing.returncode}")
    return image.lower() in (listing.stdout or "").lower()


def _canonical(path: str) -> str:
    return os.path.normcase(os.path.abspath(os.path.expanduser(str(path or ""))))


def _install_pids(install: Install) -> "list[int]":
    """PIDs whose *full executable path* belongs to this installation.

    Basenames are used only to detect ambiguity, never to authorize a kill.
    """
    if os.name != "nt":
        return []
    paths = [_canonical(p) for p in (install.core_path, install.app_exe) if p]
    if not paths:
        return []
    # Fast path: no Antigravity process at all -> skip the ~1.7 s CIM query.
    if not any(_task_running(image)
               for image in ("Antigravity.exe", "language_server.exe")):
        return []
    names = {os.path.basename(p).lower() for p in paths}
    ps = ("Get-CimInstance Win32_Process | Where-Object { "
          "$_.Name -eq 'Antigravity.exe' -or $_.Name -eq 'language_server.exe' } | "
          "Select-Object ProcessId,ExecutablePath,CommandLine | ConvertTo-Json -Compress")
    try:
        import subprocess as sp
        import json
        r = sp.run(["powershell", "-NoProfile", "-Command", ps],
                   capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError(f"CIM rc={r.returncode}")
        raw = (r.stdout or "").strip()
        rows = json.loads(raw) if raw else []
        if rows is None:
            rows = []
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            raise RuntimeError("unexpected CIM output")
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as exc:
        raise RuntimeError(f"{tr('не удалось найти PID установки: ')}{exc}") from exc
    matched = []
    ambiguous = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        image = str(row.get("Name") or os.path.basename(
            str(row.get("ExecutablePath") or ""))).lower()
        executable = str(row.get("ExecutablePath") or "")
        commandline = str(row.get("CommandLine") or "")
        canon = _canonical(executable) if executable else ""
        # Only the full executable path authorizes a kill: a command-line
        # substring (e.g. --backup=<our path>) belongs to another process.
        full_match = bool(canon) and canon in paths
        if full_match:
            try:
                matched.append(int(row["ProcessId"]))
            except (KeyError, TypeError, ValueError):
                ambiguous.append(image)
            continue
        # Basename-only presence means a same-named process from another
        # install: record ambiguity instead of killing it.
        if image in names or any(os.path.basename(target) in commandline.lower()
                                 for target in paths):
            ambiguous.append(image or "unknown")
    if ambiguous:
        raise RuntimeError(
            tr('обнаружены процессы с тем же именем из другой установки: ')
            + ", ".join(sorted(set(ambiguous))))
    return matched


def ensure_app_closed(install: Install) -> "list[str]":
    """Close only processes belonging to this installation (fail-closed)."""
    import subprocess
    closed = []
    pids = _install_pids(install)
    if not pids:
        # A same-named process may still be running from this install under a
        # relative/short path. Fail closed if any candidate image exists.
        for image in ("Antigravity.exe", "language_server.exe"):
            try:
                if _task_running(image):
                    raise RuntimeError(
                        tr('обнаружен процесс Antigravity без подтверждения принадлежности установке: ')
                        + image)
            except RuntimeError as exc:
                closed.append(f"{image}: {CLOSE_FAIL_MARK} ({exc})")
        if closed:
            raise RuntimeError(tr('не удалось подтверрить закрытие Antigravity: ') + ", ".join(closed))
        return closed
    for pid in pids:
        rc = None
        try:
            killed = subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True, text=True, timeout=30,
            )
            rc = killed.returncode
        except (OSError, subprocess.SubprocessError) as exc:
            rc = str(exc)
        time.sleep(0.5)
        try:
            still = _pid_alive(pid)
        except RuntimeError as exc:
            closed.append(f"PID {pid}: {CLOSE_FAIL_MARK} ({exc})")
            continue
        # rc may be nonzero (e.g. 128) when the process already exited: the
        # authoritative check is liveness, not taskkill's exit code.
        closed.append(f"PID {pid}: {CLOSE_FAIL_MARK} (taskkill {rc})"
                      if still else f"PID {pid}")
    if not app_close_ok(closed):
        raise RuntimeError(tr('не удалось подтвердить закрытие Antigravity: ')
                           + ", ".join(closed))
    return closed
