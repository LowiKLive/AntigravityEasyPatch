"""Local SOCKS5 bridge that fronts an authenticated upstream proxy.

Electron/Chromium cannot pass SOCKS5 credentials in ``--proxy-server`` and Go
reads them from ``HTTPS_PROXY`` only. To make both work, Antigravity is pointed
at ``socks5://127.0.0.1:<port>`` (no auth) and this bridge forwards every
connection to the real upstream proxy using its username/password.

The bridge runs as a detached helper process so it outlives the launcher.
"""

# encodings.idna is imported for its codec-registration side effect (PyInstaller).
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

from . import core, proxies
from .i18n import tr

PID_FILE = os.path.join(core.APP_DIR, "bridge.json")
TOKEN_ENV = "AGPATCH_BRIDGE_TOKEN"
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
# Credentials travel in the child's environment, never in its command line:
# Win32_Process.CommandLine is world-readable, the environment block is not.
UPSTREAM_ENV = "AGPATCH_BRIDGE_UPSTREAM"


# ---------------------------------------------------------------------------
# Upstream hand-off (argv -> environment)
# ---------------------------------------------------------------------------
def proxy_to_env(proxy: proxies.Proxy) -> str:
    """Serialize an upstream proxy for the detached helper."""
    return json.dumps({
        "scheme": proxy.scheme,
        "host": proxy.host,
        "port": proxy.port,
        "username": proxy.username,
        "password": proxy.password,
        "name": proxy.name,
    }, ensure_ascii=False)


def proxy_from_env(raw: str) -> "proxies.Proxy | None":
    """Rebuild a proxy from ``UPSTREAM_ENV``; tolerate plain URLs too."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        payload = json.loads(text)
    except ValueError:
        payload = None
    if isinstance(payload, dict) and payload.get("host"):
        try:
            port = int(payload.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not 1 <= port <= 65535:
            return None
        scheme = str(payload.get("scheme") or proxies.DEFAULT_SCHEME).lower()
        if scheme not in proxies.SUPPORTED_SCHEMES:
            return None
        host = str(payload["host"])
        try:
            # Reuse URL validation and correct IPv6/userinfo handling.
            parsed = proxies.parse(
                f"{scheme}://{proxies._url_host(host)}:{port}"
            )
        except ValueError:
            return None
        username = str(payload.get("username") or "")
        password = str(payload.get("password") or "")
        # These bypass URL parsing, so apply the same limits explicitly.
        if (len(username.encode("utf-8")) > 255
                or len(password.encode("utf-8")) > 255):
            return None
        parsed.name = str(payload.get("name") or "")
        parsed.username = username
        parsed.password = password
        return parsed
    if not _env_url_ok(text):
        return None
    try:
        return proxies.parse(text)
    except ValueError:
        return None


def _env_url_ok(text: str) -> bool:
    """Guard the plain-URL fallback against junk left in the environment."""
    if "://" not in text and ":" not in text:
        return False
    try:
        proxy = proxies.parse(text)
    except ValueError:
        return False
    return bool(proxy.host) and not any(ch in proxy.host for ch in "{} \t\r\n/\\")


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
class Bridge:
    def __init__(self, proxy: proxies.Proxy, token: str = ""):
        self.proxy = proxy
        self.token = token
        self.sock: socket.socket | None = None
        self.port = 0
        self.last_activity = time.time()
        self._stop = threading.Event()

    def touch(self) -> None:
        self.last_activity = time.time()

    def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        try:
            if self.sock:
                self.sock.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except OSError:
                break
            self.last_activity = time.time()
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        upstream = None
        dst_host = "?"
        dst_port = 0
        try:
            conn.settimeout(30)
            ver, n_methods = proxies._recv_exact(conn, 2)
            if ver != 5:
                raise OSError("bad SOCKS version")
            methods = proxies._recv_exact(conn, n_methods)
            if self.token:
                if 2 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x02")
                _aver, ulen = proxies._recv_exact(conn, 2)
                user = proxies._recv_exact(conn, ulen)
                plen = proxies._recv_exact(conn, 1)[0]
                password = proxies._recv_exact(conn, plen)
                if (user != b"agpatch"
                        or password.decode("utf-8", "replace") != self.token):
                    conn.sendall(b"\x01\x01")
                    return
                conn.sendall(b"\x01\x00")
            else:
                if 0 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x00")
            _ver, cmd, _rsv, atyp = proxies._recv_exact(conn, 4)
            if cmd != 1:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dst_host, dst_port = _read_address(conn, atyp)
            upstream = proxies._socks5_tunnel(self.proxy, dst_host, dst_port, 25)
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.settimeout(None)
            upstream.settimeout(None)
            _relay(conn, upstream, self.touch)
        except Exception as exc:  # noqa: BLE001 - one bad client must not kill the bridge
            core.log(f"proxy-bridge: client error: {exc!r} dst={dst_host}:{dst_port}")
            try:
                conn.sendall(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
        finally:
            for sock in (conn, upstream):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


def _read_address(conn: socket.socket, atyp: int) -> "tuple[str, int]":
    if atyp == 1:
        host = socket.inet_ntoa(proxies._recv_exact(conn, 4))
    elif atyp == 3:
        length = proxies._recv_exact(conn, 1)[0]
        host = proxies._recv_exact(conn, length).decode("ascii", "replace")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, proxies._recv_exact(conn, 16))
    else:
        raise OSError(f"unsupported address type {atyp}")
    port = struct.unpack("!H", proxies._recv_exact(conn, 2))[0]
    return host, port


def _pipe(src: socket.socket, dst: socket.socket, on_data=None) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if on_data:
                on_data()
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _relay(client: socket.socket, upstream: socket.socket, on_data=None) -> None:
    threads = [
        threading.Thread(target=_pipe, args=(client, upstream, on_data), daemon=True),
        threading.Thread(target=_pipe, args=(upstream, client, on_data), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


# ---------------------------------------------------------------------------
# Detached helper process
# ---------------------------------------------------------------------------
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _self_argv() -> "list[str]":
    if getattr(sys, "frozen", False):
        return [sys.executable]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    entry = os.path.join(root, "antigravity_easy_patch.py")
    if os.path.isfile(entry):
        return [sys.executable, entry]
    return [sys.executable, os.path.abspath(sys.argv[0])]


def _read_pid() -> dict:
    try:
        with open(PID_FILE, "r", encoding="utf-8") as fh:
            info = json.load(fh)
    except (OSError, ValueError):
        return {}
    return info if isinstance(info, dict) else {}


def _pid_image(pid: int) -> str:
    """Return the image name for a PID, or "" when it cannot be resolved."""
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
            capture_output=True, text=True, timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        line = (result.stdout or "").strip().splitlines()
        if not line:
            return ""
        # CSV: "image.exe","1234","Console","1","12 345 K"
        first = line[0].split(",")[0].strip().strip('"')
        return first.lower()
    except (OSError, subprocess.SubprocessError):
        return ""


def _is_bridge_image(image: str) -> bool:
    """Only our own helper images are eligible for taskkill."""
    low = (image or "").lower()
    return ("python" in low or "agpatch" in low or "antigravityeasypatch" in low)


def _pid_cmdline(pid: int) -> str:
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"],
            capture_output=True, text=True, timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        return result.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _is_our_bridge(pid: int) -> bool:
    image = _pid_image(pid)
    cmdline = _pid_cmdline(pid)
    return bool(image) and _is_bridge_image(image) and "proxy-bridge" in cmdline


def stop_previous() -> bool:
    """Stop only a verified helper; never delete the PID file on failure."""
    info = _read_pid()
    pid = info.get("pid")
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        pid_int = 0
    stored_hash = str(info.get("token_sha256")
                     or _token_hash(str(info.get("token") or "")))
    if not pid_int or not _pid_alive(pid_int):
        _clear_pid_file(expected_hash=stored_hash)
        return True
    if not _is_our_bridge(pid_int):
        core.log(tr('proxy-bridge: PID не принадлежит нашему мосту, завершение отменено: ') + str(pid_int))
        return False
    try:
        result = subprocess.run(
            ["taskkill", "/F", "/PID", str(pid_int)],
            capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            return False
    except (OSError, subprocess.SubprocessError):
        return False
    if _pid_alive(pid_int):
        return False
    _clear_pid_file(expected_hash=stored_hash)
    return True


def _token_hash(token: str) -> str:
    import hashlib
    return hashlib.sha256(token.encode()).hexdigest() if token else ""


def _clear_pid_file(expected_token: str = "", expected_hash: str = "") -> None:
    # A helper must never delete a PID file belonging to a newer helper.
    info = _read_pid()
    stored = str(info.get("token_sha256") or _token_hash(str(info.get("token") or "")))
    wanted = expected_hash or _token_hash(expected_token)
    if stored and stored != wanted:
        return
    try:
        os.remove(PID_FILE)
    except OSError:
        pass


def start_detached(proxy: proxies.Proxy, wait: float = 12.0) -> int:
    """Spawn the bridge in its own process; return the local port."""
    if os.name != "nt":
        raise RuntimeError(tr('отдельный процесс прокси-моста поддерживается только в Windows'))
    if proxy.scheme not in proxies.SUPPORTED_SCHEMES:
        raise RuntimeError(tr('мост поддерживает только SOCKS5-прокси'))
    if not stop_previous():
        raise RuntimeError(tr('не удалось остановить предыдущий прокси-мост — запуск отменён'))
    port = free_port()
    import uuid
    token = uuid.uuid4().hex
    # No credentials in argv: --upstream stays out entirely and the helper
    # reads UPSTREAM_ENV instead.
    argv = _self_argv() + [
        "proxy-bridge",
        "--port", str(port),
        "--watch", "Antigravity.exe",
    ]
    os.makedirs(core.APP_DIR, exist_ok=True)
    log_path = os.path.join(core.APP_DIR, "bridge.log")
    # Pin the state dir for the child: Windows Store Python redirects
    # %LOCALAPPDATA% writes into a per-package LocalCache, which would hide
    # bridge.json from proxy-stop/status. An explicit absolute path keeps the
    # parent and the detached helper on the same file.
    env = os.environ.copy()
    # A PyInstaller onefile child reuses the parent's extracted runtime when
    # these variables are inherited. PyInstaller <=5 used _MEIPASS2; 6.x uses
    # _PYI_*. Reusing the parent's _MEI directory keeps its DLLs locked, so the
    # parent cannot delete the temp dir: it shows a "Failed to remove temporary
    # directory" dialog and never exits, and the bridge would die as soon as
    # that directory goes away. Drop them so the helper extracts its own copy.
    for _pyi_var in (
        "_MEIPASS2",
        "MEIPASS",
        "_PYI_APPLICATION_HOME_DIR",
        "_PYI_ARCHIVE_FILE",
        "_PYI_PARENT_PROCESS_LEVEL",
        "_PYI_SPLASH_IPC",
    ):
        env.pop(_pyi_var, None)
    env["AGPATCH_HOME"] = core.APP_DIR
    env[UPSTREAM_ENV] = proxy_to_env(proxy)
    env[TOKEN_ENV] = token
    log_handle = open(log_path, "ab")
    proc = None
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL, stdout=log_handle, stderr=log_handle,
            close_fds=True, env=env, cwd=core.APP_DIR,
            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
        )
    finally:
        log_handle.close()
    deadline = time.monotonic() + max(0.05, wait)
    while time.monotonic() < deadline:
        info = _read_pid()
        if (info.get("port") == port
                and str(info.get("token_sha256") or "") == _token_hash(token)
                and str(info.get("pid") or "") == str(proc.pid if proc else "")):
            try:
                # Identity was pinned by PID file token + spawned proc.pid;
                # a CIM/tasklist check here would blow the wait budget.
                remaining = max(0.01, min(0.5, deadline - time.monotonic()))
                with socket.create_connection(("127.0.0.1", port), timeout=remaining):
                    return port
            except (OSError, ValueError):
                pass
        time.sleep(0.2)
    tail = ""
    for candidate in (log_path, core.LOG_PATH):
        try:
            with open(candidate, "r", encoding="utf-8", errors="replace") as fh:
                tail = fh.read()[-800:]
        except OSError:
            continue
        if tail.strip():
            break
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:  # noqa: BLE001 - best effort cleanup
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
    # Never clear a PID file while the spawned child is still alive.
    if proc is None or proc.poll() is not None:
        _clear_pid_file(token)
    raise RuntimeError(tr('локальный прокси-мост не запустился') + (f": {tail}" if tail else ""))


def _process_running(image: str) -> bool:
    try:
        result = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH"],
            capture_output=True, text=True, timeout=15, creationflags=CREATE_NO_WINDOW,
        )
        return image.lower() in (result.stdout or "").lower()
    except (OSError, subprocess.SubprocessError):
        return False


def serve(proxy: proxies.Proxy, port: int, watch: str = "") -> int:
    """Blocking bridge server (runs inside the detached helper)."""
    if not 1 <= int(port) <= 65535:
        raise ValueError(tr('некорректный порт прокси-моста'))
    if proxy.scheme not in proxies.SUPPORTED_SCHEMES:
        raise ValueError(tr('мост поддерживает только SOCKS5-прокси'))
    os.makedirs(core.APP_DIR, exist_ok=True)
    token = os.environ.pop(TOKEN_ENV, "")
    if not token:
        import uuid
        token = uuid.uuid4().hex
    bridge = Bridge(proxy)
    bridge.start(port=port)
    tmp = PID_FILE + ".tmp"
    import hashlib
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({
            "pid": os.getpid(),
            "port": bridge.port,
            "upstream": proxy.label,
            "token_sha256": (hashlib.sha256(token.encode()).hexdigest()
                             if token else ""),
            "started": time.strftime("%Y-%m-%d %H:%M:%S"),
        }, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, PID_FILE)
    core.log(f"proxy-bridge: 127.0.0.1:{bridge.port} -> {proxy.endpoint()}")

    seen_app = False
    misses = 0
    started_at = time.time()
    try:
        while not bridge._stop.is_set():
            time.sleep(15)
            if watch:
                if _process_running(watch):
                    seen_app = True
                    misses = 0
                elif seen_app or time.time() - started_at > 180:
                    misses += 1
                    if misses >= 4:
                        core.log(tr('proxy-bridge: Antigravity не запущена, останавливаюсь'))
                        break
            if time.time() - bridge.last_activity > 7200:
                core.log(tr('proxy-bridge: 2 часа без соединений, останавливаюсь'))
                break
    except KeyboardInterrupt:
        pass
    finally:
        bridge.stop()
        _clear_pid_file(token)
    return 0


def status() -> dict:
    info = _read_pid()
    if not info.get("pid"):
        return {"running": False}
    try:
        pid = int(info["pid"])
    except (TypeError, ValueError):
        info["running"] = False
        return info
    info["running"] = _pid_alive(pid) and _is_our_bridge(pid)
    return info


def is_running() -> bool:
    """Fast identity-checked liveness (GUI-safe)."""
    info = _read_pid()
    pid = info.get("pid")
    if not pid:
        return False
    try:
        return _pid_alive(int(pid)) and _is_our_bridge(int(pid))
    except (TypeError, ValueError):
        return False


def _pid_alive(pid: int) -> bool:
    try:
        import ctypes
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if handle:
            # A handle alone also exists for exited (zombie) processes.
            code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(handle)
            return bool(ok and code.value == 259)  # STILL_ACTIVE
    except Exception:  # noqa: BLE001 - non-Windows / restricted
        pass
    return False
