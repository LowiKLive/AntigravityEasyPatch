"""Focused check of the zapret.moe DoH resolver (native, without zapret running)."""
import socket
import ssl
import sys

sys.path.insert(0, ".")

from agpatch import dnstest  # noqa: E402

HOST = "dns.zapret.moe"
URL = "https://dns.zapret.moe/dns-query"
DOMAINS = [
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "aistudio.google.com",
]


def resolve(host: str):
    rows = {}
    for family, label in ((socket.AF_INET, "A"), (socket.AF_INET6, "AAAA")):
        try:
            rows[label] = sorted({i[4][0] for i in socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)})
        except OSError as exc:
            rows[label] = [f"FAIL: {exc}"]
    return rows


def tcp(host: str, port: int, timeout: float = 6.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "OK"
    except OSError as exc:
        return f"FAIL: {exc}"


def tls(host: str, port: int, timeout: float = 6.0) -> str:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls_sock:
                return f"OK {tls_sock.version()}"
    except Exception as exc:  # noqa: BLE001
        return f"FAIL: {type(exc).__name__} {exc}"


def main() -> int:
    print("DNS:", resolve(HOST))
    print("TCP 443:", tcp(HOST, 443))
    print("TLS 443:", tls(HOST, 443))
    print("TCP 853:", tcp(HOST, 853))
    print("TLS 853:", tls(HOST, 853))
    print()

    for domain in DOMAINS:
        for qtype in ("A", "AAAA"):
            try:
                res = dnstest.query_doh(URL, domain, qtype, timeout=10)
                ips = [ip for _t, ip in res["answers"]]
                tagged = [f"{ip}{'' if dnstest.is_google_ip(ip) else ' [PROXY]'}" for ip in ips]
                print(f"{domain:38s} {qtype:4s} {', '.join(tagged) or 'empty'} (rcode={res['rcode']})")
            except Exception as exc:  # noqa: BLE001
                print(f"{domain:38s} {qtype:4s} FAIL: {exc}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
