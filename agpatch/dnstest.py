"""DNS geo-bypass tester: DoH / DoT / UDP IPv4 / IPv6 / DoQ.

Only the standard library is required for DoH/DoT/UDP; real DNS-over-QUIC
(RFC 9250) additionally uses the optional ``aioquic`` package. Every query is
a raw DNS message so a resolver is tested exactly the way the OS would use it.
A resolver counts as "working for geo-bypass" only if it (a) answers, and
(b) substitutes a geo-blocked Google domain with a live SNI proxy that presents
a valid Google certificate.
"""

import ipaddress
import random
import socket
import ssl
import struct
import threading
import time
import urllib.parse

from . import data
from .i18n import tr

QTYPE = {"A": 1, "AAAA": 28}


def _deadline_timeout(timeout: float, deadline: float | None) -> float:
    """Cap one network call to the remaining global DNS-test budget."""
    if deadline is None:
        return max(0.5, timeout)
    return max(0.5, min(timeout, deadline - time.monotonic()))


def _expired(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


# ---------------------------------------------------------------------------
# Minimal DNS wire format
# ---------------------------------------------------------------------------
def build_query(name: str, qtype: int, qid: int | None = None) -> bytes:
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        qname += bytes([len(raw)]) + raw
    qname += b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _parse_name(data: bytes, off: int):
    labels = []
    jumped = False
    end = off
    hops = 0
    while True:
        if off >= len(data):
            raise ValueError("truncated name")
        length = data[off]
        if length == 0:
            off += 1
            if not jumped:
                end = off
            break
        if length & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                raise ValueError("truncated compression pointer")
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            hops += 1
            if hops > 32:
                raise ValueError("compression loop")
            continue
        if off + 1 + length > len(data):
            raise ValueError("truncated label")
        labels.append(data[off + 1:off + 1 + length].decode("ascii", "replace"))
        off += 1 + length
        if not jumped:
            end = off
    return ".".join(labels), end


def parse_response(data: bytes) -> dict:
    if len(data) < 12:
        raise ValueError("short response")
    _qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    result = {"rcode": flags & 0xF, "answers": [], "raw_len": len(data)}
    off = 12
    for _ in range(qd):
        _, off = _parse_name(data, off)
        off += 4
    for _ in range(an):
        _name, off = _parse_name(data, off)
        if off + 10 > len(data):
            raise ValueError("truncated answer header")
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            raise ValueError("truncated answer data")
        rdata = data[off:off + rdlen]
        if rtype == QTYPE["A"] and rdlen == 4:
            result["answers"].append((rtype, socket.inet_ntoa(rdata)))
        elif rtype == QTYPE["AAAA"] and rdlen == 16:
            result["answers"].append((rtype, socket.inet_ntop(socket.AF_INET6, rdata)))
        off += rdlen
    return result


def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def _resolve_hosts(host: str, timeout: float) -> "list[str]":
    """Resolve a hostname with a hard deadline, returning every A/AAAA address.

    ``socket.getaddrinfo`` has no timeout of its own; on a broken/blocked
    resolver it can block for minutes and freeze the whole DNS report. The
    lookup runs in a daemon thread, so a stuck resolver cannot hold the caller.
    All addresses are returned so a dead first IP does not mask the rest.
    """
    box: dict = {}

    def worker() -> None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
            seen: list[str] = []
            for info in infos:
                ip = info[4][0]
                if ip not in seen:
                    seen.append(ip)
            box["ips"] = seen
        except OSError as exc:
            box["error"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    thread.join(max(0.5, timeout))
    if thread.is_alive():
        raise TimeoutError(f"{tr('не удалось разрешить ')}{host}{tr(' за ')}{timeout:.0f}{tr(' с')}")
    if "error" in box:
        raise box["error"]
    ips = box.get("ips", [])
    if not ips:
        raise OSError(f"{tr('нет адреса для ')}{host}")
    return ips


def _resolve_host(host: str, timeout: float) -> str:
    """Backwards-compatible single-address resolver."""
    return _resolve_hosts(host, timeout)[0]


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------
def query_udp(server: str, name: str, qtype: str, timeout: float = 4.0) -> dict:
    payload = build_query(name, QTYPE[qtype])
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, (server, 53))
        data, _ = sock.recvfrom(4096)
    return parse_response(data)


def query_tcp_tls(host: str, name: str, qtype: str, ip: str = "", timeout: float = 6.0,
                  port: int = 853) -> dict:
    ctx = ssl.create_default_context()
    deadline = time.monotonic() + timeout
    targets = [ip] if ip else _resolve_hosts(host, timeout)
    last_exc: Exception | None = None
    for target in targets:
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            break
        try:
            with socket.create_connection((target, port), timeout=remaining) as raw:
                raw.settimeout(max(0.5, deadline - time.monotonic()))
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    tls.settimeout(max(0.5, deadline - time.monotonic()))
                    payload = build_query(name, QTYPE[qtype])
                    tls.sendall(struct.pack("!H", len(payload)) + payload)
                    length = struct.unpack("!H", _recv_exact(tls, 2))[0]
                    data = _recv_exact(tls, length)
            return parse_response(data)
        except (OSError, ssl.SSLError) as exc:
            last_exc = exc
            continue
    raise last_exc or TimeoutError("DoT timeout")


def _https_post(host: str, path: str, payload: bytes, ip: str = "", timeout: float = 8.0) -> bytes:
    ctx = ssl.create_default_context()
    deadline = time.monotonic() + timeout
    targets = [ip] if ip else _resolve_hosts(host, timeout)
    last_exc: Exception | None = None
    for target in targets:
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            break
        try:
            with socket.create_connection((target, 443), timeout=remaining) as raw:
                raw.settimeout(max(0.5, deadline - time.monotonic()))
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    tls.settimeout(max(0.5, deadline - time.monotonic()))
                    req = (
                        f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
                        "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
                    ).encode("ascii") + payload
                    tls.sendall(req)
                    data = b""
                    while True:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            if not head.startswith(b"HTTP/"):
                raise OSError("not an HTTP response")
            return body
        except (OSError, ssl.SSLError) as exc:
            last_exc = exc
            continue
    raise last_exc or TimeoutError("DoH timeout")


def query_doh(url: str, name: str, qtype: str, ip: str = "", timeout: float = 8.0) -> dict:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path or "/dns-query"
    if parsed.query:
        path += "?" + parsed.query
    payload = build_query(name, QTYPE[qtype])
    body = _https_post(parsed.hostname, path, payload, ip=ip, timeout=timeout)
    return parse_response(body)


def query_doq(url: str, name: str, qtype: str, ip: str = "", timeout: float = 8.0) -> dict:
    """DNS-over-QUIC (RFC 9250), one query per bidirectional stream.

    ``url`` supplies the SNI host and optional port (default 853); ``ip`` is an
    optional bootstrap address so a resolver can be reached even when its
    hostname is not resolvable locally. Without ``aioquic`` a clear
    RuntimeError is raised instead of a traceback.
    """
    try:
        import asyncio
        import logging

        from aioquic.asyncio.client import connect  # type: ignore
        from aioquic.asyncio.protocol import QuicConnectionProtocol  # type: ignore
        from aioquic.quic.configuration import QuicConfiguration  # type: ignore
        from aioquic.quic.events import StreamDataReceived  # type: ignore
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(tr('DoQ требует пакет aioquic (pip install aioquic)')) from exc

    raw_url = (url or "").strip()
    if "://" not in raw_url:
        raw_url = "quic://" + raw_url
    parsed = urllib.parse.urlparse(raw_url)
    host = parsed.hostname or ""
    if not host:
        raise ValueError(tr('DoQ: не указан хост'))
    try:
        port = parsed.port or 853
    except ValueError as exc:
        raise ValueError(tr('DoQ: некорректный порт')) from exc
    target = ip or ""
    if target:
        try:
            ipaddress.ip_address(target)
        except ValueError:
            target = ""  # a hostname in the bootstrap field is not an IP
    if not target:
        target = _resolve_host(host, min(timeout, 5.0))
    payload = build_query(name, QTYPE[qtype])

    class _DoQProtocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.response = b""
            self.stream_id = None
            self.finished = asyncio.Event()

        def quic_event_received(self, event) -> None:
            if not isinstance(event, StreamDataReceived):
                return
            if self.stream_id is None:
                self.stream_id = event.stream_id
            if event.stream_id != self.stream_id:
                return
            self.response += event.data
            if len(self.response) >= 2:
                expected = struct.unpack("!H", self.response[:2])[0]
                if len(self.response) >= 2 + expected:
                    self.finished.set()
            if event.end_stream:
                self.finished.set()

    async def _query() -> bytes:
        config = QuicConfiguration(is_client=True, alpn_protocols=["doq"])
        # connect() dials `target`; server_name drives SNI and certificate
        # validation, so a bootstrap IP never breaks the hostname check.
        config.server_name = host
        config.idle_timeout = max(2.0, min(timeout, 10.0))
        async with connect(target, port, configuration=config,
                           create_protocol=_DoQProtocol, wait_connected=True) as protocol:
            stream_id = protocol._quic.get_next_available_stream_id()
            protocol._quic.send_stream_data(
                stream_id, struct.pack("!H", len(payload)) + payload, end_stream=True
            )
            protocol.transmit()
            await asyncio.wait_for(protocol.finished.wait(), timeout)
            return protocol.response

    # aioquic logs handshake failures to its own logger; keep CLI output clean.
    logging.getLogger("aioquic").setLevel(logging.CRITICAL)
    try:
        raw = asyncio.run(asyncio.wait_for(_query(), timeout + 0.5))
    except (asyncio.TimeoutError, TimeoutError) as exc:
        raise TimeoutError(tr('DoQ: таймаут')) from exc
    except Exception as exc:  # noqa: BLE001 - aioquic raises several error types
        message = str(exc).strip() or type(exc).__name__
        raise OSError(f"DoQ: {message[:180]}") from exc
    if len(raw) < 2:
        raise OSError(tr('DoQ: короткий ответ'))
    length = struct.unpack("!H", raw[:2])[0]
    body = raw[2:2 + length]
    if len(body) != length:
        raise OSError(tr('DoQ: ответ обрезан'))
    return parse_response(body)


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------
def system_answers(host: str, family: int = socket.AF_INET) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({info[4][0] for info in infos})


def tls_ok(ip: str, server_name: str, timeout: float = 6.0) -> bool:
    """Real certificate check against a substituted IP (fail-closed)."""
    try:
        ctx = ssl.create_default_context()
        deadline = time.monotonic() + timeout
        with socket.create_connection((ip, 443), timeout=timeout) as raw:
            raw.settimeout(max(0.5, deadline - time.monotonic()))
            with ctx.wrap_socket(raw, server_hostname=server_name):
                return True
    except (OSError, ssl.SSLError):
        return False


def _https_get(ip: str, host: str, path: str = "/", timeout: float = 8.0) -> tuple[int, bytes]:
    ctx = ssl.create_default_context()
    deadline = time.monotonic() + timeout
    with socket.create_connection((ip, 443), timeout=timeout) as raw:
        raw.settimeout(max(0.5, deadline - time.monotonic()))
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(max(0.5, deadline - time.monotonic()))
            tls.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (agpatch)\r\n"
                "Accept: text/html,application/json\r\nConnection: close\r\n\r\n".encode()
            )
            data = b""
            while True:
                chunk = tls.recv(8192)
                if not chunk:
                    break
                data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/"):
        raise OSError("not an HTTP response")
    status = int(head.split(b" ")[1])
    return status, body


REGION_BLOCK_MARKERS = (
    b"not available in your country",
    b"isn't available in your country",
    b"not available in your region",
    b"unsupported country",
    b"location is not eligible",
    b"detected_location",
    b"not available where you are",
)

REGION_OK_MARKERS = (
    b'"country"',
    b"gemini",
    b"Sign in",
    b"Google",
)


def gemini_web_probe(ip: str, timeout: float = 8.0) -> dict:
    """Ask Gemini web through a substituted IP; report region-block signals."""
    try:
        status, body = _https_get(ip, "gemini.google.com", "/", timeout=timeout)
    except (OSError, ssl.SSLError) as exc:
        return {"ok": False, "status": 0, "blocked": False, "note": f"TLS/HTTP: {exc}"}
    low = body.lower()
    blocked = any(marker.lower() in low for marker in REGION_BLOCK_MARKERS)
    return {
        "ok": status in (200, 301, 302, 303, 307, 308),
        "status": status,
        "blocked": blocked,
        "note": "region blocked" if blocked else ("ok" if status < 400 else f"HTTP {status}"),
    }


def api_region_probe(ip: str, timeout: float = 8.0) -> dict:
    """Hit the public API without a key: geo-block and API-key errors differ."""
    try:
        status, body = _https_get(ip, "generativelanguage.googleapis.com", "/v1beta/models", timeout=timeout)
    except (OSError, ssl.SSLError) as exc:
        return {"ok": False, "status": 0, "blocked": False, "note": f"TLS/HTTP: {exc}"}
    low = body.lower()
    if any(marker.lower() in low for marker in REGION_BLOCK_MARKERS):
        return {"ok": True, "status": status, "blocked": True, "note": "region blocked"}
    if b"api key" in low or b"api_key" in low:
        return {"ok": True, "status": status, "blocked": False, "note": "region ok (auth required)"}
    if status in (400, 401, 403):
        # Google returns the same PERMISSION_DENIED without a key from RU and
        # from a US exit, so this is not a reliable region signal.
        return {"ok": True, "status": status, "blocked": False,
                "note": f"HTTP {status} (auth/access, not a region signal)"}
    return {"ok": True, "status": status, "blocked": False, "note": f"HTTP {status}"}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def test_transport(entry: dict, transport: str, domain: str, qtype: str = "A", timeout: float = 8.0,
                   retries: int = 1, bootstrap: bool = True,
                   deadline: float | None = None) -> dict:
    """Run one (resolver, transport) query; return {'ok', 'answers', 'ms', 'error}'.

    ``deadline`` is an absolute monotonic timestamp for the whole dns-test run;
    every network call is capped to the time still left before it.
    """
    host = entry["host"]
    started = time.perf_counter()
    call_timeout = _deadline_timeout(timeout, deadline)
    try:
        if transport == "udp4":
            answers = []
            errors = []
            for ip in entry.get("ipv4") or []:
                if _expired(deadline):
                    break
                try:
                    answers += parse_response_ips(query_udp(ip, domain, qtype,
                                                           timeout=_deadline_timeout(timeout, deadline)))
                    break
                except (OSError, ValueError) as exc:
                    errors.append(f"{ip}: {exc}")
            if not answers:
                raise OSError(errors[0] if errors else tr('нет IPv4-адресов'))
        elif transport == "udp6":
            answers = []
            errors = []
            for ip in entry.get("ipv6") or []:
                if _expired(deadline):
                    break
                try:
                    answers += parse_response_ips(query_udp(ip, domain, qtype,
                                                           timeout=_deadline_timeout(timeout, deadline)))
                    break
                except (OSError, ValueError) as exc:
                    errors.append(f"{ip}: {exc}")
            if not answers:
                raise OSError(errors[0] if errors else tr('нет IPv6-адресов'))
        elif transport == "dot":
            answers = []
            errors = []
            targets = entry.get("ipv4") or [""]
            for ip in targets:
                if _expired(deadline):
                    break
                try:
                    answers += parse_response_ips(query_tcp_tls(
                        host, domain, qtype, ip=ip,
                        timeout=_deadline_timeout(timeout, deadline)))
                    break
                except (OSError, ssl.SSLError, ValueError) as exc:
                    errors.append(f"{ip or host}: {exc}")
            if not answers:
                raise OSError(errors[0] if errors else tr('нет адреса'))
        elif transport == "doh":
            answers = []
            errors = []
            for attempt in range(max(1, retries)):
                if _expired(deadline):
                    break
                targets = [""] + (
                    list(entry.get("ipv4") or []) if bootstrap and attempt == 0 else []
                )
                for ip in targets:
                    if _expired(deadline):
                        break
                    try:
                        answers = parse_response_ips(
                            query_doh(entry["doh"], domain, qtype, ip=ip,
                                      timeout=_deadline_timeout(timeout, deadline))
                        )
                        break
                    except (OSError, ssl.SSLError, ValueError) as exc:
                        errors.append(f"DoH@{ip or 'host'}: {exc}")
                if answers:
                    break
            if not answers:
                raise OSError(errors[0] if errors else tr('пустой ответ'))
        elif transport == "doq":
            answers = []
            errors = []
            # Bootstrap IPs first: the DoQ endpoint often lives on a different
            # address than the resolver's public DoH hostname. Do not append a
            # host fallback when IPs exist: a blocked system resolver would
            # stall the whole report.
            targets = list(entry.get("ipv4") or []) + list(entry.get("ipv6") or [])
            if not targets:
                targets = [""]
            local_deadline = time.monotonic() + call_timeout
            if deadline is not None:
                local_deadline = min(local_deadline, deadline)
            for ip in targets:
                if _expired(deadline):
                    break
                remaining = local_deadline - time.monotonic()
                if remaining <= 0.5:
                    break
                try:
                    answers = parse_response_ips(
                        query_doq(entry.get("doq") or f"quic://{entry['host']}",
                                  domain, qtype, ip=ip, timeout=remaining)
                    )
                    break
                except (OSError, ValueError) as exc:
                    errors.append(f"{ip or 'host'}: {exc}")
            if not answers:
                raise OSError(errors[0] if errors else tr('нет адреса'))
        else:
            raise ValueError(f"{tr('неизвестный транспорт ')}{transport}")
        ms = int((time.perf_counter() - started) * 1000)
        return {"ok": True, "answers": sorted(set(answers)), "ms": ms, "error": ""}
    except Exception as exc:  # noqa: BLE001 - report every failure uniformly
        ms = int((time.perf_counter() - started) * 1000)
        return {"ok": False, "answers": [], "ms": ms, "error": str(exc)}


def parse_response_ips(result: dict) -> list[str]:
    if result.get("rcode") != 0:
        raise OSError(f"DNS rcode {result.get('rcode')}")
    ips = [ip for _rtype, ip in result["answers"]]
    if not ips:
        raise OSError(tr('пустой ответ (0 записей)'))
    return ips


GOOGLE_NET_PREFIXES = (
    "142.250.", "142.251.", "142.252.", "142.253.", "172.217.", "172.253.",
    "216.58.", "216.239.", "74.125.", "108.177.", "173.194.", "209.85.",
    "64.233.", "66.102.", "66.249.", "72.14.",
    # Google Cloud load balancers (antigravity.google answers 34.111.134.1
    # natively); without these a native answer was counted as a bypass proxy.
    "34.111.",
)


def is_google_ip(ip: str) -> bool:
    """True for Google-owned frontend ranges (no geo-bypass possible there)."""
    return ip.startswith(GOOGLE_NET_PREFIXES)


def _best_transport(out: dict) -> str:
    for name in ("doh", "doq", "udp4", "dot", "udp6"):
        if out["transports"].get(name, {}).get("ok"):
            return name
    return ""


def test_resolver(entry: dict, domains: list[str],
                  timeout: float = 8.0, quick: bool = False,
                  deadline: float | None = None) -> dict:
    """Full test of a single resolver across supported transports."""
    out = {
        "name": entry["name"],
        "host": entry["host"],
        "transports": {},
        "domains": {},
        "live_pairs": [],
        "gemini": {},
        "working": False,
        "note": "",
    }
    if _expired(deadline):
        out["note"] = tr('общий таймаут теста DNS')
        return out
    local_timeout = _deadline_timeout(timeout, deadline)
    if quick:
        # Fast pass: only the most likely transport, one attempt per target.
        if entry.get("doh"):
            transports = ["doh"]
        elif entry.get("doq"):
            transports = ["doq"]
        elif entry.get("ipv4"):
            transports = ["udp4"]
        else:
            transports = []
    else:
        transports = []
        if entry.get("supports_udp", True):
            transports += ["udp4"]
            if entry.get("ipv6"):
                transports += ["udp6"]
        if entry.get("supports_dot", True):
            transports += ["dot"]
        if entry.get("doh"):
            transports += ["doh"]
        if entry.get("doq"):
            transports += ["doq"]
        if not transports:
            transports = ["doh"] if entry.get("doh") else (["doq"] if entry.get("doq") else [])
    for transport in transports:
        # A quick pass retries only the cheap transport probe: the first DoH
        # contact to a Cloudflare frontend is sometimes slower than the timeout,
        # while per-domain queries afterwards are fast.
        if _expired(deadline):
            break
        res = test_transport(entry, transport, domains[0], "A",
                             timeout=_deadline_timeout(timeout, deadline),
                             retries=2 if quick else 1, bootstrap=not quick,
                             deadline=deadline)
        out["transports"][transport] = res

    best = _best_transport(out)
    if not best:
        out["note"] = tr('ни один транспорт не ответил')
        return out

    for domain in domains:
        if _expired(deadline):
            break
        res = test_transport(entry, best, domain, "A",
                             timeout=_deadline_timeout(timeout, deadline),
                             retries=1, bootstrap=not quick, deadline=deadline)
        out["domains"][domain] = res
        if not res["ok"]:
            continue
        for ip in res["answers"]:
            if is_google_ip(ip):
                continue
            if (domain, ip) in out["live_pairs"]:
                continue
            if tls_ok(ip, domain, timeout=_deadline_timeout(timeout, deadline)):
                out["live_pairs"].append((domain, ip))
                out["gemini"][f"{domain}@{ip}"] = {
                    "web": gemini_web_probe(ip, timeout=_deadline_timeout(timeout, deadline)) if domain.startswith("gemini.") else {},
                    "api": api_region_probe(ip, timeout=_deadline_timeout(timeout, deadline)) if domain.startswith("generativelanguage.") else {},
                }

    # Only a substituted geo-blocked domain proves a bypass. antigravity.google
    # resolves natively to a Google Cloud address, so it must not count.
    out["working"] = any(
        domain in data.BYPASS_REQUIRED_DOMAINS for domain, _ip in out["live_pairs"]
    )
    if not out["working"]:
        substituted = [
            f"{d}: {', '.join(r['answers'][:3])}"
            for d, r in out["domains"].items()
            if r.get("ok") and any(not is_google_ip(ip) for ip in r["answers"])
        ]
        out["note"] = (
            tr('подмена есть, но прокси-узлы не отвечают корректным сертификатом: ')
            + "; ".join(substituted)
            if substituted else tr('DNS отвечает нативными Google IP (обхода нет)')
        )
    return out
