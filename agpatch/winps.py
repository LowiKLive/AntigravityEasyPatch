"""Small helpers for running inline PowerShell on Windows.

Kept in a separate module so both the Defender helper and the CLI can use the
same quoting/execution code without importing each other's private names.
"""
from __future__ import annotations

import base64
import os
import subprocess

IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CMD_TIMEOUT = 30.0


def ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def ps_list(paths) -> str:
    return ",".join(ps_quote(path) for path in paths)


def run_ps(script: str, timeout: float = CMD_TIMEOUT) -> "tuple[int, str, str]":
    """Run PowerShell with UTF-8 output; return (rc, stdout, stderr)."""
    if not IS_WINDOWS:
        return 1, "", "not Windows"
    prefix = (
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
        "$ErrorActionPreference = 'Stop'\n"
    )
    encoded = base64.b64encode((prefix + script).encode("utf-16-le")).decode("ascii")
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", str(exc)
    out = proc.stdout.decode("utf-8", "replace").strip()
    err = proc.stderr.decode("utf-8", "replace").strip()
    return proc.returncode, out, err


# Backwards-compatible private aliases used by defender.py and cli.py.
_ps_quote = ps_quote
_ps_list = ps_list
_ps = run_ps
