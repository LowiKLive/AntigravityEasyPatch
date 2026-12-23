"""SOCKS5/HTTP proxy storage, parsing and live testing.

Built-in proxies live in ``data.BUILTIN_PROXIES``; user-added proxies are kept
in ``%LOCALAPPDATA%\\AntigravityEasyPatch\\proxies.json``. A proxy is only
offered to the launcher after a real CONNECT + TLS round-trip succeeds.
"""

import ipaddress
import json
import os
import socket
import threading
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

# The local bridge speaks SOCKS5 only; accepting HTTP(S) here would silently
# break launching, so they are rejected at input instead.
SUPPORTED_SCHEMES = ("socks5", "socks5h")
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
        return f"{self.scheme}://{_url_host(self.host)}:{self.port}"

    def with_auth(self) -> str:
        if self.username:
            user = quote(self.username, safe="")
            password = quote(self.password, safe="")
            return f"{self.scheme}://{user}:{password}@{_url_host(self.host)}:{self.port}"
        return self.endpoint()

    def __str__(self) -> str:
        return f"{self.label} ({self.endpoint()})"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def _url_host(host: str) -> str:
    """Format a host for a URL authority, including IPv6 literals."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host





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
    # A bare trailing slash is a common copy-paste artefact and harmless;
    # anything else after the authority is not a proxy address.
    if parsed.path not in ("", "/") or parsed.params or parsed.query:
        raise ValueError(tr('адрес прокси не должен содержать путь или параметры'))
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(tr('некорректный порт прокси')) from exc
    if port is None:
        default_port = 1080 if scheme.startswith("socks") else 8080
        port = default_port
    elif not 1 <= port <= 65535:
        raise ValueError(tr('некорректный порт прокси'))
    username = unquote(parsed.username) if parsed.username else ""
    password = unquote(parsed.password) if parsed.password else ""
    if len(username.encode("utf-8")) > 255 or len(password.encode("utf-8")) > 255:
        raise ValueError(tr('логин или пароль прокси слишком длинный'))
    if any(ch.isspace() or ch in "[]/\\" for ch in host):
        raise ValueError(tr('некорректный адрес прокси'))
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
    if max_items <= 0:
        return []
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
    known = {_identity(p) for p in items}
    known.update(_identity(p) for p in all_proxies() if p.builtin)
    added = []
    for proxy in incoming:
        key = _identity(proxy)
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
    path = _store_path()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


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


def _identity(proxy: "Proxy") -> tuple:
    """Credentials are case-sensitive: never lowercase the authenticated URL."""
    return (proxy.scheme, proxy.host.lower(), proxy.port,
            proxy.username, proxy.password)


def find(identifier: str, allow_inline: bool = True) -> "Proxy | None":
    needle = (identifier or "").strip()
    if not needle:
        return None
    items = all_proxies()
    # A full URL identifies an exact proxy including case-sensitive credentials.
    if "://" in needle:
        try:
            exact = parse(needle)
        except ValueError:
            return None
        for proxy in items:
            if _identity(proxy) == _identity(exact):
                return proxy
        return exact if allow_inline else None
    low = needle.lower()
    matches = [p for p in items
               if low in (p.label.lower(), p.name.lower(), p.url.lower())]
    if len(matches) > 1:
        # Ambiguous label/name: never silently pick the first one.
        return None
    if matches:
        return matches[0]
    if low.isdigit():
        index = int(low) - 1
        if 0 <= index < len(items):
            return items[index]
    by_endpoint = [p for p in items if low == f"{p.host}:{p.port}".lower()]
    if len(by_endpoint) == 1:
        return by_endpoint[0]
    return None


def add(value: str, name: str = "") -> Proxy:
    proxy = parse(value, name)
    items = _load_custom()
    for existing in items:
        if _identity(existing) == _identity(proxy):
            if name:
                existing.name = name
                _save_custom(items)
            return existing
    items.append(proxy)
    _save_custom(items)
    return proxy


def _identity_from_text(value: str) -> tuple:
    try:
        p = parse(value)
    except ValueError:
        return ()
    return _identity(p)


def remove(identifier: str) -> bool:
    target = (identifier or "").strip()
    if not target:
        return False
    low = target.lower()
    items = _load_custom()
    matches = [
        p for p in items
        if low in (p.label.lower(), p.name.lower(), f"{p.host}:{p.port}".lower())
        or target == p.with_auth() or target == p.url
        or (_identity_from_text(target) and _identity(p) == _identity_from_text(target))
    ]
    if len(matches) != 1:
        return False
    kept = [p for i, p in enumerate(items) if i != items.index(matches[0])]
    if len(kept) == len(items):
        return False
    _save_custom(kept)
    return True


def resolve(identifier: str, allow_inline: bool = True) -> "Proxy | None":
    """Find a stored proxy; parse inline URLs only when explicitly allowed."""
    found = find(identifier, allow_inline=allow_inline)
    if found:
        return found
    if not allow_inline or "://" not in identifier:
        return None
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


def _resolve_host_bound(host: str, timeout: float) -> str:
    """Resolve with a hard timeout; stuck system resolvers cannot hang launch."""
    result = {}
    def worker():
        try:
            result["ip"] = socket.gethostbyname(host)
        except OSError as exc:
            result["error"] = exc
    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(max(0.01, timeout))
    if thread.is_alive():
        raise OSError(tr('резолвинг хоста превысил таймаут'))
    if "error" in result:
        raise OSError(str(result["error"]))
    return result.get("ip", "")


def _socks5_target(host: str, port: int, remote_dns: bool = True,
                   timeout: float = 5.0) -> bytes:
    """Encode a SOCKS5 destination; socks5 resolves locally, socks5h remotely."""
    if not 1 <= int(port) <= 65535:
        raise ValueError(tr('некорректный порт назначения'))
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    if not remote_dns and addr is None:
        try:
            addr = ipaddress.ip_address(_resolve_host_bound(host, timeout))
        except (OSError, ValueError) as exc:
            raise ValueError(tr('не удалось резолвить имя назначения')) from exc
    if addr is not None:
        atyp = b"\x01" if addr.version == 4 else b"\x04"
        return atyp + addr.packed + struct.pack("!H", port)
    try:
        raw = host.rstrip(".").encode("idna")
    except UnicodeError as exc:
        raise ValueError(tr('некорректное имя назначения')) from exc
    if not raw or len(raw) > 255 or any(len(label) > 63 for label in raw.split(b".")):
        raise ValueError(tr('слишком длинное имя назначения'))
    return b"\x03" + bytes([len(raw)]) + raw + struct.pack("!H", port)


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
    request = b"\x05\x01\x00" + _socks5_target(
        host, port, remote_dns=proxy.scheme == "socks5h", timeout=timeout)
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


def test(proxy: Proxy, timeout: float = 12.0) -> dict:
    """Verify the proxy end-to-end and return its exit IP/country."""
    started = time.perf_counter()
    result = {"ok": False, "ip": "", "country": "", "city": "", "ms": 0, "error": ""}
    try:
        if proxy.scheme not in SUPPORTED_SCHEMES:
            raise OSError(tr('поддерживается только SOCKS5-прокси'))
        sock = _socks5_tunnel(proxy, "ipinfo.io", 443, timeout)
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
        head, _, body = data.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            raise OSError(f"ipinfo.io HTTP {status_line}")
        payload = json.loads(body.decode("utf-8", "replace"))
        if not isinstance(payload, dict):
            raise OSError("ipinfo.io: unexpected response")
        country = str(payload.get("country") or "").strip().upper()
        ip = str(payload.get("ip") or "").strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise OSError(f"ipinfo.io: некорректный IP {ip!r}") from exc
        if country in ("", "?", "??", "RU", "RUSSIA", "РФ", "РОССИЯ"):
            raise OSError(f"выход {country or '?'} не подходит для обхода RU")
        result.update({
            "ok": True,
            "ip": payload.get("ip", "?"),
            "country": country,
            "city": payload.get("city", ""),
        })
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["error"] = str(exc) or type(exc).__name__
    result["ms"] = int((time.perf_counter() - started) * 1000)
    return result


def test_all(timeout: float = 12.0) -> "list[tuple[Proxy, dict]]":
    return [(proxy, test(proxy, timeout=timeout)) for proxy in all_proxies()]
