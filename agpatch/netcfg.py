# antigravity-easy-patch: DNS/hosts geo-bypass automation (Windows).
"""TLS-probe SNI frontends, pin hosts, manage NRPT rules for studio domains."""

import concurrent.futures
import os
import re
import socket
import ssl
import subprocess
import time

from . import data, dnsstore
from .i18n import tr


def is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def probe_frontend(ip: str, host: str, timeout: float = data.PROBE_TIMEOUT):
    """TCP+TLS handshake with real certificate check; returns latency ms or None."""
    t0 = time.perf_counter()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                tls.sendall(
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agpatch-probe\r\nConnection: close\r\n\r\n".encode()
                )
                tls.settimeout(timeout)
                head = tls.recv(256)
        ms = int((time.perf_counter() - t0) * 1000)
        if head.startswith(b"HTTP/"):
            return ms
    except (OSError, ssl.SSLError, TimeoutError):
        return None
    return None


def scan_frontends(domains=None):
    """Probe every (frontend, domain) pair; return {domain: [(ms, ip), ...]} sorted."""
    domains = domains or data.AGENT_DOMAINS
    result = {}
    for host in domains:
        rows = []
        for ip in data.FRONTEND_V4:
            ms = probe_frontend(ip, host)
            if ms is not None:
                rows.append((ms, ip))
        rows.sort()
        result[host] = rows
    return result


def read_hosts() -> str:
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")


def _split_block(text: str):
    pattern = re.compile(re.escape(data.HOSTS_BEGIN) + r".*?" + re.escape(data.HOSTS_END) + r"\n?", re.S)
    return pattern.sub("", text)


def build_block(pins: "dict[str,str]") -> str:
    lines = [data.HOSTS_BEGIN]
    for host, ip in pins.items():
        lines.append(f"{ip}\t{host}")
    lines.append(data.HOSTS_END)
    return "\n".join(lines) + "\n"


def _probe_bypass_domain(entry: dict, domain: str, timeout: float = 5.0):
    """Ask one DoH resolver for a domain and return its first cert-valid non-Google IP."""
    from . import dnstest

    result = None
    targets = [""] + list(entry.get("ipv4") or [])[:1]
    for ip in targets:
        try:
            result = dnstest.query_doh(entry["doh"], domain, "A", ip=ip, timeout=timeout)
            break
        except (OSError, ssl.SSLError, ValueError):
            continue
    if not result:
        return domain, ""
    for _rtype, ip in result["answers"]:
        if dnstest.is_google_ip(ip):
            continue
        if dnstest.tls_ok(ip, domain, timeout=timeout):
            return domain, ip
    return domain, ""


def probe_bypass_resolver(entry: dict, domains, workers: int = 16, timeout: float = 5.0):
    """Resolve+pverify every domain through one resolver; return {domain: ip}."""
    if not entry.get("doh"):
        return {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(lambda d: _probe_bypass_domain(entry, d, timeout), domains))
    return {domain: ip for domain, ip in rows if ip}


def find_bypass_pins():
    """Return (resolver, pins) for the first resolver that substitutes every required domain.

    Fail closed: a resolver is rejected unless all core canaries resolve to a
    live SNI proxy with a valid certificate. Optional domains are best effort.
    """
    deadline = time.monotonic() + 120.0
    entries = dnsstore.all_resolvers()
    for index, entry in enumerate(entries):
        if time.monotonic() > deadline:
            break
        # The first resolver is the known-good primary; retry it a few times
        # because its Cloudflare frontend is occasionally slow on first contact.
        attempts = 4 if index == 0 else 1
        timeout = 8.0 if index == 0 else 5.0
        required = {}
        for attempt in range(attempts):
            missing = [d for d in data.BYPASS_REQUIRED_DOMAINS if d not in required]
            if not missing:
                break
            required.update(probe_bypass_resolver(entry, missing, workers=6, timeout=timeout))
            if len(required) < len(data.BYPASS_REQUIRED_DOMAINS) and attempt + 1 < attempts:
                time.sleep(2.0)
            if time.monotonic() > deadline:
                break
        if not all(domain in required for domain in data.BYPASS_REQUIRED_DOMAINS):
            continue
        optional = [d for d in data.BYPASS_PIN_DOMAINS if d not in required]
        extra = probe_bypass_resolver(entry, optional, workers=8, timeout=5.0) if optional else {}
        found = dict(required)
        found.update(extra)
        pins = {domain: found[domain] for domain in data.BYPASS_PIN_DOMAINS if domain in found}
        return entry, pins
    return None, {}


def apply_dns(domains=None, dry_run: bool = False, allow_frontend: bool = False) -> dict:
    """Pin a verified geo-bypass route into hosts; optionally probe SNI frontends."""
    domains = domains or data.AGENT_DOMAINS
    report = {
        "probes": {},
        "hosts": "",
        "nrpt": [],
        "nrpt_removed": 0,
        "pins": {},
        "resolver": "",
        "mode": "",
        "error": "",
    }

    entry, pins = find_bypass_pins()
    if pins:
        report["mode"] = "doh"
        report["resolver"] = entry["name"]
        report["pins"] = pins
        report["probes"] = {host: [f"{ip}{tr(' (SNI-прокси)')}"] for host, ip in pins.items()}
        block = build_block(pins)
        report["hosts"] = block
        if dry_run:
            return report

        hp = hosts_path()
        _backup_and_write(hp, block)
        # Old NRPT rules point at substituting UDP servers that may be dead;
        # hosts pins must not be shadowed by them.
        report["nrpt_removed"] = remove_nrpt()
        _flush_dns()
        return report

    if not allow_frontend:
        report["mode"] = "none"
        report["error"] = (
            f"{tr('ни один DoH-резолвер «Обход геоблока» сейчас не подтвердил подмену. ')}"
            f"{tr('Повторите через минуту или используйте встроенный SOCKS5-прокси.')}"
        )
        return report

    report["mode"] = "frontend"
    report["resolver"] = "-"
    scanned = scan_frontends(domains)
    report["probes"] = {h: [f"{ip} ({ms} ms)" for ms, ip in rows[:3]] for h, rows in scanned.items()}
    missing = [h for h, rows in scanned.items() if not rows]
    if missing:
        report["error"] = tr('нет ни одного живого SNI-фронтида для: ') + ", ".join(missing)
        return report

    pins = {h: rows[0][1] for h, rows in scanned.items()}
    report["pins"] = pins
    block = build_block(pins)
    report["hosts"] = block
    if dry_run:
        return report

    _backup_and_write(hosts_path(), block)
    report["nrpt"] = apply_nrpt()
    _flush_dns()
    return report


def write_hosts(text: str) -> None:
    """Write hosts with a short retry for transient Defender file locks."""
    hp = hosts_path()
    last_error = None
    for attempt in range(3):
        try:
            with open(hp, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(text)
            return
        except PermissionError as exc:
            last_error = exc
            time.sleep(0.4 * (attempt + 1))
    if last_error is not None:
        raise last_error


def _backup_and_write(hp: str, block: str) -> None:
    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1_000_000:06d}"
    backup = hp + ".agpatch-backup-" + stamp
    text = read_hosts()
    cleaned = _split_block(text).rstrip() + "\n\n" + block
    with open(backup, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(text)
    write_hosts(cleaned)


def _flush_dns() -> None:
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=30)
    except OSError:
        pass



def apply_nrpt() -> "list[str]":
    """Point the studio domains at a substituting UDP DNS (NRPT), one PowerShell call."""
    server = data.DNS_SUBSTITUTORS[0]
    names = []
    for domain in data.STUDIO_DOMAINS:
        names.append(domain if domain.startswith(".") else "." + domain)
    if not names:
        return []
    quoted = ", ".join(f"'{name}'" for name in names)
    ps = (
        f"$names = @({quoted}); "
        "foreach ($ns in $names) { "
        "try { Add-DnsClientNrptRule -Namespace $ns -NameServers '" + server + "' "
        "-Comment 'antigravity-easy-patch' -ErrorAction Stop | Out-Null; Write-Output $ns } catch {} "
        "}"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=180,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line for line in (r.stdout or "").splitlines() if line.strip()]


def remove_nrpt() -> int:
    # Remove-DnsClientNrptRule accepts -Name (the rule id), not -NameServers/-Comment.
    ps = (
        "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'antigravity-easy-patch' } | "
        "ForEach-Object { $ns = $_.Namespace; "
        "Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction SilentlyContinue; "
        "Write-Output $ns }"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    return len([line for line in (r.stdout or "").splitlines() if line.strip()])


def _parse_hosts_pins(text: str) -> "list[tuple[str, str]]":
    """Extract (ip, host) rows from our managed hosts block only."""
    pinned = []
    inside = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == data.HOSTS_BEGIN:
            inside = True
            continue
        if stripped == data.HOSTS_END:
            inside = False
            continue
        if not inside or not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            pinned.append((parts[0], parts[1]))
    return pinned


def dns_status() -> dict:
    try:
        text = read_hosts()
    except OSError:
        text = ""
    return {
        "hosts_active": data.HOSTS_BEGIN in text,
        "pinned": _parse_hosts_pins(text),
        "nrpt_rules": list_nrpt(),
    }


def dns_status_fast() -> dict:
    """Hosts-only status (no PowerShell), safe to call from the GUI thread."""
    try:
        text = read_hosts()
    except OSError as exc:
        return {"hosts_active": False, "pinned": [], "nrpt_rules": [],
                "error": f"{tr('hosts недоступен: ')}{exc}"}
    return {"hosts_active": data.HOSTS_BEGIN in text, "pinned": _parse_hosts_pins(text),
            "nrpt_rules": [], "error": ""}


def pin_health(pins=None, timeout: float = 3.0) -> dict:
    """Probe the first active hosts pin and report whether the node is alive.

    A stale hosts block can outlive its SNI-proxy node: TCP/443 may still
    accept connections while TLS is dead, which makes Antigravity fail with
    ``loadCodeAssist: EOF``. This probe is the cheap canary used by
    ``check-run``, ``status`` and the GUI before launching the app.
    """
    ds = dns_status_fast()
    rows = list(pins if pins is not None else ds.get("pinned") or [])
    if not rows:
        return {"checked": False, "ok": False, "ip": "", "host": "", "ms": None,
                "count": 0, "hosts_active": bool(ds.get("hosts_active"))}
    ip, host = rows[0]
    ms = probe_frontend(ip, host, timeout=timeout)
    return {"checked": True, "ok": ms is not None, "ip": ip, "host": host,
            "ms": ms, "count": len(rows), "hosts_active": True}


# GUI refresh() is synchronous; cache the last probe so it never blocks the
# Tk main loop for repeated status redraws.
_PIN_CACHE: dict = {}


def pin_cache_get(pins, ttl: float = 45.0):
    hit = _PIN_CACHE.get(tuple(pins))
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    return None


def pin_health_cached(pins, ttl: float = 45.0, timeout: float = 3.0) -> dict:
    cached = pin_cache_get(pins, ttl)
    if cached is not None:
        return cached
    result = pin_health(list(pins), timeout=timeout)
    _PIN_CACHE[tuple(pins)] = (time.monotonic(), result)
    return result



def list_nrpt() -> "list[str]":
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'antigravity-easy-patch' } | "
             "Select-Object -ExpandProperty Namespace"],
            capture_output=True, text=True, timeout=60,
        )
        return [x for x in (r.stdout or "").splitlines() if x.strip()]
    except (OSError, subprocess.SubprocessError):
        return []


def rollback_dns() -> dict:
    report = {"hosts_removed": False, "nrpt_removed": 0, "error": ""}
    hp = hosts_path()
    text = read_hosts()
    if data.HOSTS_BEGIN in text:
        cleaned = _split_block(text)
        write_hosts(cleaned)
        report["hosts_removed"] = True
    removed = remove_nrpt()
    report["nrpt_removed"] = removed
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=30)
    except OSError:
        pass
    return report

