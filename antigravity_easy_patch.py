#!/usr/bin/env python3
"""antigravity-easy-patch entry point: no args -> GUI, args -> CLI."""

import os
import sys
import traceback


def _setup_frozen_stdio() -> None:
    """Windowed (--noconsole) exe has no stdout/stderr; log instead of crashing."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    override = (os.environ.get("AGPATCH_HOME") or "").strip()
    if override:
        log_dir = os.path.abspath(os.path.expanduser(override))
    else:
        log_dir = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "AntigravityEasyPatch")
    try:
        os.makedirs(log_dir, exist_ok=True)
        stream = open(os.path.join(log_dir, "shortcut.log"), "a", encoding="utf-8", buffering=1)
    except OSError:
        stream = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


def main() -> int:
    if len(sys.argv) > 1:
        from agpatch.cli import main as cli_main
        return cli_main()
    from agpatch.gui import run
    run()
    return 0


if __name__ == "__main__":
    _setup_frozen_stdio()
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001 - never die silently in a hidden shortcut
        traceback.print_exc()
        raise SystemExit(1)
