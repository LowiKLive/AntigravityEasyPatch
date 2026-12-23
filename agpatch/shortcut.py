# antigravity-easy-patch: desktop shortcut creation (via PowerShell + WScript.Shell).
"""Creates an 'Antigravity (RF)' shortcut that self-heals the patch on every start."""

import os
import shutil
import subprocess

from . import core
from .i18n import tr

VBS_NAME = "launch-antigravity-rf.vbs"


def _write_vbs(exe_path: str, target_dir: str = "", portable: bool = False,
               out_path: str = "") -> str:
    """Write the launcher VBS to the stable app dir, not next to the exe.

    ``portable`` omits all absolute paths — the script then only scans its own
    folder. Used for the release asset so no developer paths leak into it.
    """
    os.makedirs(core.APP_DIR, exist_ok=True)
    vbs = out_path or os.path.join(core.APP_DIR, VBS_NAME)
    folder = os.path.dirname(exe_path)
    lines = [
        'Set sh = CreateObject("WScript.Shell")',
        'Set fso = CreateObject("Scripting.FileSystemObject")',
        'Function FindBest(fldr)',
        '  Dim best, bestDate, f, n, ok',
        '  best = ""',
        '  bestDate = #1/1/1980#',
        '  If fso.FolderExists(fldr) Then',
        '    For Each f In fso.GetFolder(fldr).Files',
        '      n = LCase(f.Name)',
        '      If Right(n, 4) = ".exe" Then',
        '        ok = (n = "antigravityeasypatch.exe") Or (Left(n, 21) = "antigravityeasypatch-")',
        '        If ok Then',
        '          If f.DateLastModified > bestDate Then',
        '            bestDate = f.DateLastModified',
        '            best = f.Path',
        '          End If',
        '        End If',
        '      End If',
        '    Next',
        '    If best = "" Then',
        '      For Each f In fso.GetFolder(fldr).Files',
        '        n = LCase(f.Name)',
        '        If Right(n, 4) = ".exe" And ((Left(n, 9) = "agpatch-v") Or (n = "agpatch.exe")) Then',
        '          If f.DateLastModified > bestDate Then',
        '            bestDate = f.DateLastModified',
        '            best = f.Path',
        '          End If',
        '        End If',
        '      Next',
        '    End If',
        '  End If',
        '  FindBest = best',
        'End Function',
        ('exe = ""' if portable else f'exe = "{exe_path}"'),
        ('folder = ""' if portable else f'folder = "{folder}"'),
        ('folder2 = ""' if portable else f'folder2 = "{target_dir or folder}"'),
        'vbsFolder = fso.GetParentFolderName(WScript.ScriptFullName)',
        'If Not fso.FileExists(exe) Then',
        '  expected = fso.GetFileName(exe)',
        '  best = FindBest(folder)',
        '  If best = "" Then best = FindBest(vbsFolder)',
        '  If best = "" And LCase(folder2) <> LCase(folder) And LCase(folder2) <> LCase(vbsFolder) Then',
        '    best = FindBest(folder2)',
        '  End If',
        '  If best <> "" Then',
        '    appDir = fso.GetParentFolderName(WScript.ScriptFullName)',
        '    On Error Resume Next',
        '    Set logFile = fso.OpenTextFile(appDir & "\\shortcut.log", 8, True)',
        '    If Err.Number = 0 Then',
        '      logFile.WriteLine Now & " VBS fallback: " & expected & " missing; using " & fso.GetFileName(best)',
        '      logFile.Close',
        '    End If',
        '    Err.Clear',
        '    marker = appDir & "\\fallback-warned-" & fso.GetBaseName(exe) & ".txt"',
        '    If Not fso.FileExists(marker) Then',
        '      MsgBox "AntigravityEasyPatch / patcher.exe not found (possibly removed by antivirus)." & vbCrLf & "Fallback: " & fso.GetFileName(best) & vbCrLf & "Details: shortcut.log. Shown once.", 48, "Antigravity (RF)"',
        '      Set markerFile = fso.CreateTextFile(marker, True)',
        '      markerFile.WriteLine Now & " " & fso.GetFileName(best)',
        '      markerFile.Close',
        '    End If',
        '    On Error GoTo 0',
        '    exe = best',
        '  End If',
        'End If',
        'If Not fso.FileExists(exe) Then',
        '  MsgBox "AntigravityEasyPatch.exe not found. Run the patcher manually.", 16, "Antigravity (RF)"',
        '  WScript.Quit 1',
        'End If',
        'sh.CurrentDirectory = fso.GetParentFolderName(exe)',
        'sh.Run Chr(34) & exe & Chr(34) & " check-run", 0, False',
    ]
    # WSH reliably reads UTF-16 LE with BOM (supports Cyrillic paths).
    # newline="" keeps the explicit CRLF above from turning into CRCRLF.
    with open(vbs, "w", encoding="utf-16", newline="") as fh:
        fh.write("\r\n".join(lines) + "\r\n")
    return vbs


def export_portable_vbs(directory: str) -> str:
    """Write a path-neutral launcher VBS into ``directory`` for a release."""
    os.makedirs(directory, exist_ok=True)
    return _write_vbs("", "", portable=True,
                      out_path=os.path.join(directory, VBS_NAME))


def _ps_quote(value: str) -> str:
    return (value or "").replace("'", "''")


def preferred_exe(exe_path: str) -> str:
    """Prefer a windowed GUI build in the same folder over the console exe.

    The shortcut launches ``check-run``; a console build flashes a window on
    every start, so when the GUI and CLI exes ship side by side the newest
    ``AntigravityEasyPatch*.exe`` becomes the shortcut target.
    """
    folder = os.path.dirname(os.path.abspath(exe_path))
    best, best_time = "", 0.0
    try:
        names = os.listdir(folder)
    except OSError:
        return exe_path
    for name in names:
        low = name.lower()
        if not low.endswith(".exe"):
            continue
        if not (low == "antigravityeasypatch.exe" or low.startswith("antigravityeasypatch-")):
            continue
        path = os.path.join(folder, name)
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        if mtime > best_time:
            best, best_time = path, mtime
    return best or exe_path


def create_shortcut(exe_path: str, app_exe: str, target_dir: str = "", location: str = "both",
                    export_vbs_dir: str = "") -> str:
    """Create desktop and/or Start Menu shortcuts that run check-and-run hidden."""
    target_dir = target_dir or os.path.dirname(exe_path)
    vbs = _write_vbs(exe_path, target_dir)
    if export_vbs_dir:
        try:
            os.makedirs(export_vbs_dir, exist_ok=True)
            shutil.copyfile(vbs, os.path.join(export_vbs_dir, VBS_NAME))
        except OSError:
            # Non-fatal: the launcher in %LOCALAPPDATA% is still authoritative.
            pass
    created = []
    locations = []
    if location in ("desktop", "both"):
        desktop = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
        onedrive = os.environ.get("OneDrive", "")
        if onedrive and os.path.isdir(os.path.join(onedrive, "Desktop")):
            desktop = os.path.join(onedrive, "Desktop")
        locations.append(("Desktop", desktop))
    if location in ("start", "both"):
        locations.append(("Start Menu", os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Start Menu", "Programs")))
    last_error = ""
    for label, folder in locations:
        try:
            os.makedirs(folder, exist_ok=True)
        except OSError as exc:
            last_error = str(exc)
            continue
        lnk = os.path.join(folder, "Antigravity (RF).lnk")
        ps = (
            "$ws = New-Object -ComObject WScript.Shell; "
            f"$lnk = $ws.CreateShortcut('{_ps_quote(lnk)}'); "
            "$lnk.TargetPath = 'C:\\Windows\\System32\\wscript.exe'; "
            f"$lnk.Arguments = '//Nologo \"{_ps_quote(vbs)}\"'; "
            f"$lnk.WorkingDirectory = '{_ps_quote(target_dir)}'; "
            f"$lnk.IconLocation = '{_ps_quote(app_exe)},0'; "
            "$lnk.Description = 'Antigravity with auto regional-block patch'; "
            "$lnk.Save()"
        )
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60)
        if r.returncode == 0 and os.path.isfile(lnk):
            created.append(f"{label}: {lnk}")
        else:
            last_error = (r.stderr or r.stdout or last_error or "").strip()
    if not created:
        raise RuntimeError(tr('не удалось создать ярлык: ') + (last_error or tr('неизвестная ошибка')))
    return "\n".join(created)

