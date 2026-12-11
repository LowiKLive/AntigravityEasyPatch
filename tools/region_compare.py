"""Compare Gemini's region verdict: native RU vs US SOCKS5 vs zapret.moe node."""
import re
import socket
import subprocess
import sys

sys.path.insert(0, ".")

from agpatch import dnstest  # noqa: E402

NODE = "185.4.64.180"
SOCKS = "socks5h://19543657:qwe123456@64.81.39.190:18888"
HOST = "gemini.google.com"
PROXY_IP = "64.81.39.190"


def scan(label: str, status: int, body: bytes) -> None:
    low = body.lower()
    hits = [m.decode() for m in dnstest.REGION_BLOCK_MARKERS if m.lower() in low]
    title = ""
    match = re.search(rb"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    if match:
        title = match.group(1).decode("utf-8", "replace")[:80]
    print(f"{label:14s} HTTP {status:<4d} {len(body):>8d} bytes  blocked={bool(hits)} {hits or ''}")
    print(f"{'':14s} title: {title!r}")


def native() -> None:
    ips = sorted({i[4][0] for i in socket.getaddrinfo(HOST, 443, socket.AF_INET, socket.SOCK_STREAM)})
    ip = ips[0]
    status, body = dnstest._https_get(ip, HOST, "/", timeout=12)
    scan(f"native {ip}", status, body)


def node() -> None:
    status, body = dnstest._https_get(NODE, HOST, "/", timeout=12)
    scan(f"zapret {NODE}", status, body)


def proxy() -> None:
    out = subprocess.run(
        ["curl.exe", "-s", "-L", "--max-time", "30", "-x", SOCKS, HOST],
        capture_output=True,
    )
    body = out.stdout
    status = 0
    if body.startswith(b"HTTP/"):
        status = int(body.split(b" ")[1])
    print(f"proxy raw: {len(body)} bytes, curl rc={out.returncode}")
    scan(f"US {PROXY_IP}", 200 if body else 0, body)


def main() -> int:
    for fn in (native, node, proxy):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            print(f"{fn.__name__:14s} FAIL: {type(exc).__name__} {exc}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
