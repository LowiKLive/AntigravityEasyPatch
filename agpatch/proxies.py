"""SOCKS5/HTTP proxy storage, parsing and live testing.

Built-in proxies live in ``data.BUILTIN_PROXIES``; user-added proxies are kept
in ``%LOCALAPPDATA%\\AntigravityEasyPatch\\proxies.json``. A proxy is only
offered to the launcher after a real CONNECT + TLS round-trip succeeds.
"""

import ipaddress
# Imported for codec-registration side effect (PyInstaller).
import encodings
import encodings.idna
import json
import os
import socket
import ssl
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, quote, unquote, urlparse
# urllib.request is used by the Proxy Hub importer below.
import urllib.error
import urllib.request

from . import core, data
from .i18n import tr

SUPPORTED_SCHEMES = ("socks5", "socks5h", "http", "https")
DEFAULT_SCHEME = "socks5"


@dataclass
class Proxy:
    url: str
    name: str = ""
    builtin: bool = False
    scheme: str = DEFAULT_SCHEME
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""
    note: str = ""

    @property
    def label(self) -> str:
        if self.name:
            return self.name
        return f"{self.host}:{self.port}"

    @property
    def kind(self) -> str:
        return tr('встроенный') if self.builtin else tr('свой')

    def endpoint(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def with_auth(self) -> str:
        if self.username:
            return f"{self.scheme}://{self.username}:{self.password}@{self.host}:{self.port}"
        return self.endpoint()

    def __str__(self) -> str:
        return f"{self.label} ({self.endpoint()})"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def parse(value: str, name: str = "") -> Proxy:
    """Parse ``scheme://[user:pass@]host:port[#label]``. Raises ValueError."""
    raw = (value or "").strip()
    if not raw:
        raise ValueError(tr('пустой адрес прокси'))
    if "#" in raw:
        raw, fragment = raw.split("#", 1)
        name = name or fragment.strip()
    if "://" not in raw:
        raw = f"{DEFAULT_SCHEME}://{raw}"
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ValueError(f"{tr('неподдерживаемая схема: ')}{scheme}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError(tr('не указан адрес прокси'))
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(tr('некорректный порт прокси')) from exc
    if not port:
        default_port = 1080 if scheme.startswith("socks") else 8080
        port = default_port
    username = unquote(parsed.username) if parsed.username else ""
    password = unquote(parsed.password) if parsed.password else ""
    return Proxy(
        url=raw,
        name=name,
        scheme=scheme,
        host=host,
        port=port,
        username=username,
        password=password,
    )


# ---------------------------------------------------------------------------
# LowiK Proxy Hub importer (temporary proxies)
# ---------------------------------------------------------------------------
HUB_URL = "https://proxy.lowik.watch/index.php?action=list"
HUB_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
TEMP_NOTE = "temporary"


def parse_hub_rows(rows, max_items: int = 20) -> "list[Proxy]":
    """Turn hub JSON rows into Proxy objects marked as temporary."""
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        proto = str(row.get("proto") or "")
        if proto != "SOCKS5":
            continue  # the local bridge speaks SOCKS5 only
        if str(row.get("cc") or "").upper() == "RU":
            continue  # RU exits are useless for the regional bypass
        host = str(row.get("server") or "").strip()
        try:
            port = int(row.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not host or not port:
            continue
        query = parse_qs(urlparse(str(row.get("link") or "")).query)
        user = unquote((query.get("user") or [""])[0])
        password = unquote((query.get("pass") or [""])[0])
        if user:
            url = f"socks5://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}"
        else:
            url = f"socks5://{host}:{port}"
        try:
            proxy = parse(url, f"[hub] {row.get('cc') or '??'} {host}:{port}")
        except ValueError:
            continue
        proxy.note = TEMP_NOTE
        out.append(proxy)
        if len(out) >= max_items:
            break
    return out


def import_hub_proxies(timeout: float = 20.0, max_items: int = 20) -> "list[str]":
    """Fetch the public hub list and store new SOCKS5/HTTP proxies temporarily."""
    request = urllib.request.Request(
        HUB_URL, headers={"User-Agent": HUB_UA, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.load(response)
    if not isinstance(payload, dict) or not payload.get("ok"):
        raise ValueError(tr('хаб вернул пустой список'))
    incoming = parse_hub_rows(payload.get("list"), max_items=max_items)
    items = _load_custom()
    known = {p.with_auth().lower() for p in items}
    known.update(p.with_auth().lower() for p in all_proxies() if p.builtin)
    added = []
    for proxy in incoming:
        key = proxy.with_auth().lower()
        if key in known:
            continue
        known.add(key)
        items.append(proxy)
        added.append(proxy.label)
    if added:
        _save_custom(items)
    return added


def remove_temporary() -> int:
    items = _load_custom()
    kept = [p for p in items if p.note != TEMP_NOTE]
    removed = len(items) - len(kept)
    if removed:
        _save_custom(kept)
    return removed


# ---------------------------------------------------------------------------
# Storage
# ---------------------------------------------------------------------------
def _store_path() -> str:
    return os.path.join(core.APP_DIR, "proxies.json")


def _load_custom() -> "list[Proxy]":
    path = _store_path()
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            rows = json.load(fh)
    except (OSError, ValueError):
        return []
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not row.get("url"):
            continue
        try:
            proxy = parse(row["url"], row.get("name", ""))
        except ValueError:
            continue
        proxy.note = row.get("note", "")
        out.append(proxy)
    return out


def _save_custom(items: "list[Proxy]") -> None:
    os.makedirs(core.APP_DIR, exist_ok=True)
    rows = [{"url": p.url, "name": p.name, "note": p.note} for p in items]
    with open(_store_path(), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=2)


def all_proxies() -> "list[Proxy]":
    out = []
    for row in data.BUILTIN_PROXIES:
        try:
            proxy = parse(row["url"], row.get("name", ""))
        except ValueError:
            continue
        proxy.builtin = True
        proxy.note = row.get("note", "")
        out.append(proxy)
    out.extend(_load_custom())
    return out


def find(identifier: str) -> "Proxy | None":
    needle = (identifier or "").strip().lower()
    if not needle:
        return None
    items = all_proxies()
    for proxy in items:
        if needle in (proxy.label.lower(), proxy.name.lower(), proxy.url.lower()):
            return proxy
    # allow 1-based index from proxy-list
    if needle.isdigit():
        index = int(needle) - 1
        if 0 <= index < len(items):
            return items[index]
    # match by host:port
    for proxy in items:
        if needle == f"{proxy.host}:{proxy.port}".lower():
            return proxy
    return None


def add(value: str, name: str = "") -> Proxy:
    proxy = parse(value, name)
    items = _load_custom()
    for existing in items:
        if existing.with_auth().lower() == proxy.with_auth().lower():
            if name:
                existing.name = name
                _save_custom(items)
            return existing
    items.append(proxy)
    _save_custom(items)
    return proxy


def remove(identifier: str) -> bool:
    target = (identifier or "").strip().lower()
    items = _load_custom()
    kept = [
        p for p in items
        if target not in (p.label.lower(), p.name.lower(), p.url.lower(),
                          p.with_auth().lower(), f"{p.host}:{p.port}".lower())
    ]
    if len(kept) == len(items):
        return False
    _save_custom(kept)
    return True


def resolve(identifier: str) -> "Proxy | None":
    """Find a stored proxy or parse an inline address."""
    found = find(identifier)
    if found:
        return found
    try:
        return parse(identifier)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Testing (real CONNECT + TLS handshake)
# ---------------------------------------------------------------------------
def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError(tr('соединение закрыто'))
        buf += chunk
    return buf


def _socks5_target(host: str, port: int) -> bytes:
    """Encode a SOCKS5 destination: IP literals keep their type, names use ATYP 3."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        return b"\x03" + bytes([len(raw)]) + raw + struct.pack("!H", port)
    atyp = b"\x01" if addr.version == 4 else b"\x04"
    return atyp + addr.packed + struct.pack("!H", port)


def _socks5_tunnel(proxy: Proxy, host: str, port: int, timeout: float):
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    sock.settimeout(timeout)
    methods = b"\x00\x02" if proxy.username else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    _ver, method = _recv_exact(sock, 2)
    if method == 2:
        user = proxy.username.encode("utf-8")
        pwd = proxy.password.encode("utf-8")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pwd)]) + pwd)
        _ver, status = _recv_exact(sock, 2)
        if status != 0:
            raise OSError(f"{tr('SOCKS5: авторизация отклонена (код ')}{status})")
    elif method != 0:
        raise OSError(f"{tr('SOCKS5: нет подходящего метода авторизации (')}{method})")
    request = b"\x05\x01\x00" + _socks5_target(host, port)
    sock.sendall(request)
    _ver, rep, _rsv, atyp = _recv_exact(sock, 4)
    if rep != 0:
        raise OSError(f"{tr('SOCKS5: CONNECT отклонён (код ')}{rep})")
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 3:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length)
    elif atyp == 4:
        _recv_exact(sock, 16)
    _recv_exact(sock, 2)
    return sock


def _http_tunnel(proxy: Proxy, host: str, port: int, timeout: float):
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    sock.settimeout(timeout)
    target = f"{host}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if proxy.username:
        import base64
        token = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError(tr('HTTP-прокси закрыл соединение'))
        head += chunk
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200 " not in status_line:
        raise OSError(f"HTTP CONNECT: {status_line}")
    return sock


def test(proxy: Proxy, timeout: float = 12.0) -> dict:
    """Verify the proxy end-to-end and return its exit IP/country."""
    started = time.perf_counter()
    result = {"ok": False, "ip": "", "country": "", "city": "", "ms": 0, "error": ""}
    try:
        if proxy.scheme.startswith("socks"):
            sock = _socks5_tunnel(proxy, "ipinfo.io", 443, timeout)
        else:
            sock = _http_tunnel(proxy, "ipinfo.io", 443, timeout)
        with sock:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(sock, server_hostname="ipinfo.io") as tls:
                tls.settimeout(timeout)
                tls.sendall(
                    b"GET /json HTTP/1.1\r\nHost: ipinfo.io\r\n"
                    b"User-Agent: agpatch-proxy-test\r\nConnection: close\r\n\r\n"
                )
                data = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
        body = data.split(b"\r\n\r\n", 1)[-1]
        payload = json.loads(body.decode("utf-8", "replace"))
        result.update({
            "ok": True,
            "ip": payload.get("ip", "?"),
            "country": (payload.get("country") or "?").upper(),
            "city": payload.get("city", ""),
        })
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["error"] = str(exc) or type(exc).__name__
    result["ms"] = int((time.perf_counter() - started) * 1000)
    return result


def test_all(timeout: float = 12.0) -> "list[tuple[Proxy, dict]]":
    return [(proxy, test(proxy, timeout=timeout)) for proxy in all_proxies()]
