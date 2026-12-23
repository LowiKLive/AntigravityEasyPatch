"""User-added geo-bypass DNS resolvers.

Stored in ``%LOCALAPPDATA%\\AntigravityEasyPatch\\dns.json``. Each entry follows
the same schema as ``data.BYPASS_RESOLVERS`` so the DNS tester and the hosts
pinner can consume it unchanged. User entries are appended to the built-in
list at runtime (``all_resolvers``); they are never written into ``data.py``.
"""
import ipaddress
import json
import os
from urllib.parse import urlparse

from . import core, data
from .i18n import tr

PATH = os.path.join(core.APP_DIR, "dns.json")


def _split_ip(value: str) -> "tuple[list[str], list[str]]":
    """Return ([v4], [v6]) only for real IP literals, never hostnames."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return [], []
    return ([value], []) if addr.version == 4 else ([], [value])


def _load_raw() -> list:
    try:
        with open(PATH, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return []
    if isinstance(payload, list):
        return [e for e in payload if isinstance(e, dict) and e.get("name")]
    if isinstance(payload, dict) and isinstance(payload.get("servers"), list):
        return [e for e in payload["servers"] if isinstance(e, dict) and e.get("name")]
    return []


def _save_raw(entries: list) -> None:
    os.makedirs(core.APP_DIR, exist_ok=True)
    tmp = PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"schema": 1, "servers": entries}, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, PATH)


def normalize(name: str, typ: str, value: str, host: str = "", bootstrap: str = "") -> dict:
    """Build a BYPASS_RESOLVERS-shaped entry from CLI/GUI input."""
    typ = (typ or "").lower().strip()
    value = (value or "").strip()
    name = (name or "").strip() or value
    if typ == "udp4":
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(tr('UDP/IPv4: укажите IP-адрес, например 8.8.8.8')) from exc
        if addr.version != 4:
            raise ValueError(tr('UDP/IPv4: нужен IPv4-адрес'))
        return {"name": name, "host": value, "ipv4": [value], "ipv6": [],
                "doh": "", "doq": "", "supports_udp": True, "supports_dot": False, "user": True}
    if typ == "udp6":
        try:
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(tr('UDP/IPv6: укажите IPv6-адрес')) from exc
        if addr.version != 6:
            raise ValueError(tr('UDP/IPv6: нужен IPv6-адрес'))
        return {"name": name, "host": value, "ipv4": [], "ipv6": [value],
                "doh": "", "doq": "", "supports_udp": True, "supports_dot": False, "user": True}
    if typ == "dot":
        h = (host or value).strip()
        if not h:
            raise ValueError(tr('DoT: укажите имя хоста или IP-адрес'))
        if "://" in h or "/" in h or "@" in h or (":" in h and not _split_ip(h)[1]):
            raise ValueError(tr('DoT: укажите только имя хоста или IP-адрес'))
        ips, ip6 = _split_ip(value)
        return {"name": name, "host": h, "ipv4": ips, "ipv6": ip6,
                "doh": "", "doq": "", "supports_udp": False, "supports_dot": True, "user": True}
    if typ == "doq":
        h = (host or value).strip()
        if not h:
            raise ValueError(tr('DoQ: укажите имя хоста или IP-адрес'))
        if "://" in h or "/" in h or "@" in h or (":" in h and not _split_ip(h)[1]):
            raise ValueError(tr('DoQ: укажите только имя хоста или IP-адрес'))
        ips, ip6 = _split_ip(value)
        # DoQ is its own transport; claiming DoT here made the tester run a
        # pointless (and always failing) DoT probe for DoQ-only resolvers.
        return {"name": name, "host": h, "ipv4": ips, "ipv6": ip6,
                "doh": "", "doq": f"quic://{h}", "supports_udp": False, "supports_dot": False, "user": True}
    if typ == "doh":
        url = value
        try:
            parsed = urlparse(url)
            port = parsed.port
        except ValueError as exc:
            raise ValueError(tr('DoH: некорректный URL')) from exc
        if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError(tr('DoH: укажите HTTPS URL без логина и пароля'))
        if port is not None and not 1 <= port <= 65535:
            raise ValueError(tr('DoH: некорректный порт'))
        h = (host or "").strip()
        if not h:
            h = parsed.hostname or ""
        if "://" in h or "/" in h or "@" in h:
            raise ValueError(tr('DoH: укажите только имя хоста или IP-адрес'))
        bs4: list[str] = []
        bs6: list[str] = []
        for item in (bootstrap or "").split(","):
            item = item.strip()
            if not item:
                continue
            v4, v6 = _split_ip(item)
            if not v4 and not v6:
                raise ValueError(tr('Bootstrap должен содержать только IP-адреса'))
            bs4.extend(v4)
            bs6.extend(v6)
        return {"name": name, "host": h, "ipv4": bs4, "ipv6": bs6,
                "doh": url, "doq": "", "supports_udp": False, "supports_dot": False, "user": True}
    raise ValueError(f"{tr('неизвестный тип DNS: ')}{typ}")


def list_user() -> list:
    return _load_raw()


def all_resolvers() -> list:
    """Built-in resolvers followed by user-added ones."""
    return list(data.BYPASS_RESOLVERS) + list(_load_raw())


def add(entry: dict) -> bool:
    entries = _load_raw()
    # Replace an existing entry with the same name (case-insensitive).
    name = (entry.get("name") or "").lower()
    entries = [e for e in entries if (e.get("name") or "").lower() != name]
    entries.append(entry)
    _save_raw(entries)
    return True


def remove(name: str) -> bool:
    entries = _load_raw()
    before = len(entries)
    entries = [e for e in entries if (e.get("name") or "").lower() != (name or "").lower()]
    if len(entries) == before:
        return False
    _save_raw(entries)
    return True


