# antigravity-easy-patch: DNS/hosts geo-bypass automation (Windows).
"""TLS-probe SNI frontends, pin hosts, manage NRPT rules for studio domains."""

import os
import threading
queue_mod = __import__("queue")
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
        parts = head.split(b" ")
        if head.startswith(b"HTTP/") and len(parts) >= 2:
            try:
                status = int(parts[1])
            except ValueError:
                return None
            if 200 <= status < 400:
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


def read_hosts_bytes() -> bytes:
    with open(hosts_path(), "rb") as fh:
        return fh.read()


def read_hosts() -> str:
    return read_hosts_bytes().decode("utf-8", "replace")


def hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")


def _split_block(text: str):
    pattern = re.compile(re.escape(data.HOSTS_BEGIN) + r".*?" + re.escape(data.HOSTS_END) + r"\r?\n?", re.S)
    return pattern.sub("", text)


def _split_block_bytes(raw: bytes) -> bytes:
    pattern = re.compile(
        re.escape(data.HOSTS_BEGIN.encode()) + rb".*?" +
        re.escape(data.HOSTS_END.encode()) + rb"\r?\n?", re.S)
    return pattern.sub(b"", raw)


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
    try:
        answers = dnstest.parse_response_ips(result, "A")
    except (OSError, ValueError):
        return domain, ""
    for ip in answers:
        if dnstest.is_google_ip(ip):
            continue
        if not dnstest.tls_ok(ip, domain, timeout=timeout):
            continue
        if (domain in data.BYPASS_REQUIRED_DOMAINS
                and not dnstest.region_ok(domain, ip, timeout)):
            continue
        return domain, ip
    return domain, ""


def probe_bypass_resolver(entry: dict, domains, workers: int = 16, timeout: float = 5.0):
    """Resolve+verify every domain with a hard overall deadline.

    Daemon workers are used instead of ThreadPoolExecutor: pool.map() waits
    for every probe even after the timeout, which broke the global DNS budget.
    """
    if not entry.get("doh") or not domains:
        return {}
    queue = queue_mod.Queue()
    results = {}
    domains = list(domains)

    def probe(domain):
        try:
            queue.put(_probe_bypass_domain(entry, domain, timeout))
        except Exception:  # noqa: BLE001 - one probe must not abort the report
            queue.put((domain, ""))

    pending = list(domains)
    running = 0
    threads = []
    deadline = time.monotonic() + max(0.05, timeout) * 2
    while pending or running:
        while pending and running < max(1, workers):
            thread = threading.Thread(target=probe, args=(pending.pop(0),), daemon=True)
            thread.start()
            threads.append(thread)
            running += 1
        if time.monotonic() >= deadline:
            break
        try:
            domain, ip = queue.get(timeout=max(0.01, deadline - time.monotonic()))
            running -= 1
            if ip:
                results[domain] = ip
        except queue_mod.Empty:
            break
    for thread in threads:
        thread.join(0.1)
    return results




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
        original = read_hosts_bytes()
        nrpt_before = []
        try:
            nrpt_before = nrpt_rules()
            _backup_and_write(hp, block)
            # Old NRPT rules point at substituting UDP servers that may be dead;
            # hosts pins must not be shadowed by them.
            report["nrpt_removed"] = remove_nrpt()
        except (OSError, RuntimeError) as exc:
            errors = [str(exc)]
            if nrpt_before:
                try:
                    restore_nrpt(nrpt_before)
                except (RuntimeError, OSError) as restore_exc:
                    errors.append(str(restore_exc))
            try:
                write_hosts(original)
            except OSError as restore_exc:
                errors.append(str(restore_exc))
            report["error"] = "; ".join(errors)
            return report
        _flush_dns()
        return report

    if not allow_frontend:
        report["mode"] = "none"
        report["error"] = (
            f"{tr('ни один DoH-резолвер «Обход геоблока» сейчас не подтвердил подмену. ')}"
            f"{tr('Повторите через минуту или используйте свой SOCKS5-прокси.')}"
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

    original_bytes = read_hosts_bytes()
    try:
        _backup_and_write(hosts_path(), block)
    except OSError as exc:
        report["error"] = f"{tr('не удалось записать hosts: ')}{exc}"
        return report
    nrpt_before = []
    try:
        nrpt_before = nrpt_rules()
        report["nrpt"] = apply_nrpt()
    except (RuntimeError, OSError) as exc:
        errors = [str(exc)]
        # Independent guarded operations: one failure must not skip the other.
        try:
            remove_nrpt()
        except (RuntimeError, OSError) as cleanup_exc:
            errors.append(str(cleanup_exc))
        if nrpt_before:
            try:
                restore_nrpt(nrpt_before)
            except (RuntimeError, OSError) as nrpt_exc:
                errors.append(str(nrpt_exc))
        try:
            write_hosts(original_bytes)
        except OSError as hosts_exc:
            errors.append(str(hosts_exc))
        report["error"] = "; ".join(errors)
        return report
    _flush_dns()
    return report


def write_hosts(text: str | bytes) -> None:
    """Atomically replace hosts in binary mode (no CRLF/LF translation)."""
    hp = hosts_path()
    data_bytes = text if isinstance(text, bytes) else text.encode("utf-8", "replace")
    last_error = None
    for attempt in range(3):
        tmp = hp + ".agpatch.tmp"
        try:
            with open(tmp, "wb") as fh:
                fh.write(data_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, hp)
            return
        except PermissionError as exc:
            last_error = exc
            try:
                os.remove(tmp)
            except OSError:
                pass
            time.sleep(0.4 * (attempt + 1))
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
    if last_error is not None:
        raise last_error


def _restore_hosts(backup: str) -> None:
    hp = hosts_path()
    try:
        with open(backup, "rb") as src, open(hp + ".agpatch.restore", "wb") as dst:
            dst.write(src.read())
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(hp + ".agpatch.restore", hp)
    except OSError as exc:
        raise RuntimeError(f"{tr('не удалось восстановить hosts: ')}{exc}") from exc


def _hosts_matches(current_without_block: bytes, backup: bytes) -> bool:
    """Exact comparison; only the separator we may have appended is ignored."""
    if current_without_block == backup:
        return True
    if backup.endswith((b"\n", b"\r")):
        return False
    return current_without_block in (backup + b"\n", backup + b"\r\n")


def _backup_and_write(hp: str, block: str) -> str:
    """Backup the *unmanaged* hosts and install the new block atomically."""
    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{time.time_ns() % 1_000_000:06d}"
    backup = hp + ".agpatch-backup-" + stamp
    raw = read_hosts_bytes()
    newline = b"\r\n" if b"\r\n" in raw else b"\n"
    pristine = _split_block_bytes(raw) if data.HOSTS_BEGIN.encode() in raw else raw
    block_bytes = block.encode("utf-8").replace(b"\r\n", b"\n").replace(b"\n", newline)
    separator = newline if pristine and not pristine.endswith((b"\n", b"\r")) else b""
    cleaned = pristine + separator + block_bytes
    with open(backup, "wb") as fh:
        fh.write(pristine)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        write_hosts(cleaned)
    except OSError:
        _restore_hosts(backup)
        raise
    return backup


def _flush_dns() -> None:
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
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
        "-Comment 'antigravity-easy-patch' -ErrorAction Stop | Out-Null; Write-Output $ns } "
        "catch { Write-Output ('ERR:' + $ns + ':' + $_.Exception.Message) } "
        "}"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=180,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"{tr('не удалось применить NRPT-правила: ')}{exc}") from exc
    if r.returncode != 0:
        raise RuntimeError(f"{tr('не удалось применить NRPT-правила: ')}"
                           f"{(r.stderr or '').strip() or f'rc={r.returncode}'}")
    lines = [line.strip() for line in (r.stdout or "").splitlines() if line.strip()]
    errors = [line for line in lines if line.startswith("ERR:")]
    if errors or len(lines) != len(names):
        raise RuntimeError(f"{tr('не удалось применить NRPT-правила: ')}"
                           + "; ".join(errors or [f"{len(lines)}/{len(names)}"]))
    return lines


def remove_nrpt() -> int:
    # Remove-DnsClientNrptRule accepts -Name (the rule id), not -NameServers/-Comment.
    ps = (
        "$ours = @(" + ", ".join(
            "'." + d.lstrip('.') + "'" for d in data.STUDIO_DOMAINS) + "); "
        "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'antigravity-easy-patch' -and $ours -contains $_.Namespace } | "
        "ForEach-Object { $ns = $_.Namespace; "
        "try { Remove-DnsClientNrptRule -Name $_.Name -Force -ErrorAction Stop; "
        "Write-Output ('OK:' + $ns) } "
        "catch { Write-Output ('ERR:' + $ns + ':' + $_.Exception.Message) } }"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"{tr('не удалось удалить NRPT-правила: ')}{exc}") from exc
    if r.returncode != 0:
        raise RuntimeError(f"{tr('не удалось удалить NRPT-правила: ')}"
                           f"{(r.stderr or '').strip() or f'rc={r.returncode}'}")
    lines = [line.strip() for line in (r.stdout or "").splitlines() if line.strip()]
    errors = [line for line in lines if line.startswith("ERR:")]
    if errors:
        raise RuntimeError(f"{tr('не удалось удалить NRPT-правила: ')}"
                           + "; ".join(errors))
    return len([line for line in lines if line.startswith("OK:")])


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
    # Every pin is probed, but concurrently with one shared budget: the old
    # sequential loop over 30+ pins added seconds to each launch.
    targets = list(rows)
    budget = max(timeout, 1.0) * 3
    deadline = time.monotonic() + budget
    results = {}

    def probe_one(ip: str, host: str) -> None:
        try:
            results[(ip, host)] = probe_frontend(
                ip, host, timeout=max(0.5, min(timeout, deadline - time.monotonic())))
        except Exception:  # noqa: BLE001 - reported as a failed probe
            results[(ip, host)] = None

    threads = []
    for ip, host in targets:
        thread = threading.Thread(target=probe_one, args=(ip, host), daemon=True)
        thread.start()
        threads.append(thread)
    for thread in threads:
        thread.join(max(0.01, deadline - time.monotonic()))
    bad = [f"{host}@{ip}" for ip, host in targets
           if results.get((ip, host)) is None]
    first_ms = None
    for row in targets:
        value = results.get(row)
        if value is not None and first_ms is None:
            first_ms = value
    ok = not bad
    return {"checked": True, "ok": ok, "ip": rows[0][0], "host": rows[0][1],
            "ms": first_ms, "count": len(rows),
            "hosts_active": bool(ds.get("hosts_active")), "bad": bad}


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



def nrpt_rules() -> "list[tuple[str, str]]":
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'antigravity-easy-patch' } | "
             "ForEach-Object { $_.Namespace + '|' + ($_.NameServers -join ',') }"],
            capture_output=True, text=True, timeout=60,
        )
        if r.returncode != 0:
            raise RuntimeError(f"{tr('не удалось прочитать NRPT-правила: ')}rc={r.returncode}")
        rules = []
        ours = {"." + d.lstrip(".") for d in data.STUDIO_DOMAINS}
        for line in (r.stdout or "").splitlines():
            if "|" not in line:
                continue
            namespace, servers = line.split("|", 1)
            namespace = namespace.strip()
            if namespace not in ours:
                continue
            rules.append((namespace, servers.strip()))
        return rules
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"{tr('не удалось прочитать NRPT-правила: ')}{exc}") from exc


def list_nrpt() -> "list[str]":
    return [namespace for namespace, _servers in nrpt_rules()]


def restore_nrpt(rules) -> None:
    if not rules:
        return
    parts = []
    for namespace, servers in rules:
        if not namespace or not servers:
            continue
        hosts = ",".join("'" + s.strip() + "'" for s in servers.split(",") if s.strip())
        parts.append(f"Add-DnsClientNrptRule -Namespace '{namespace}' -NameServers @({hosts}) "
                     f"-Comment 'antigravity-easy-patch' -Force -ErrorAction Stop | Out-Null")
    if not parts:
        return
    r = subprocess.run(["powershell", "-NoProfile", "-Command", "; ".join(parts)],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"{tr('не удалось восстановить NRPT-правила: ')}{r.stderr or r.returncode}")


def rollback_dns() -> dict:
    report = {"hosts_removed": False, "hosts_restored": False,
              "nrpt_removed": 0, "error": ""}
    hp = hosts_path()
    errors = []

    def read_bytes() -> bytes:
        try:
            return read_hosts_bytes()
        except OSError as exc:
            errors.append(str(exc))
            return b""

    try:
        text = read_bytes()
        if data.HOSTS_BEGIN.encode() in text:
            cleaned = _split_block_bytes(text)
            restored = False
            for name in sorted(
                    (p for p in os.listdir(os.path.dirname(hp))
                     if p.startswith(os.path.basename(hp) + ".agpatch-backup-")),
                    reverse=True):
                try:
                    with open(os.path.join(os.path.dirname(hp), name), "rb") as fh:
                        original = fh.read()
                except OSError:
                    continue
                if _hosts_matches(_split_block_bytes(cleaned),
                                  _split_block_bytes(original)):
                    write_hosts(original)
                    restored = True
                    report["hosts_restored"] = True
                    break
            if not restored:
                write_hosts(cleaned)
            report["hosts_removed"] = data.HOSTS_BEGIN.encode() not in read_bytes()
    except OSError as exc:
        errors.append(str(exc))
    finally:
        try:
            nrpt_before = nrpt_rules()
        except (RuntimeError, OSError) as exc:
            errors.append(str(exc))
            nrpt_before = []
        try:
            report["nrpt_removed"] = remove_nrpt()
            if list_nrpt():
                errors.append(tr(' NRPT-правила после отката ещё есть'))
        except (RuntimeError, OSError) as exc:
            errors.append(str(exc))
            if nrpt_before:
                try:
                    restore_nrpt(nrpt_before)
                except (RuntimeError, OSError) as restore_exc:
                    errors.append(str(restore_exc))
        try:
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            pass
    report["error"] = "; ".join(filter(None, [report["error"]] + errors))
    return report
