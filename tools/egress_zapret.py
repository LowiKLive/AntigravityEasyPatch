"""Determine the egress country of the zapret SNI node via echo services."""
import socket
import ssl
import sys

sys.path.insert(0, ".")

NODE = "185.4.64.180"
TARGETS = [
    ("ipinfo.io", "/json"),
    ("ifconfig.co", "/json"),
    ("cloudflare.com", "/cdn-cgi/trace"),
    ("api.ipify.org", "/?format=json"),
    ("www.cloudflare.com", "/cdn-cgi/trace"),
]


def get(ip: str, host: str, path: str, timeout: float = 10.0):
    ctx = ssl.create_default_context()
    with socket.create_connection((ip, 443), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(timeout)
            tls.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agpatch-egress\r\n"
                "Connection: close\r\n\r\n".encode()
            )
            data = b""
            while True:
                chunk = tls.recv(8192)
                if not chunk:
                    break
                data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return status, body


def main() -> int:
    for host, path in TARGETS:
        try:
            status, body = get(NODE, host, path)
            print(f"{host:24s} {status} {body[:400].decode('utf-8', 'replace')!r}")
        except Exception as exc:  # noqa: BLE001
            print(f"{host:24s} FAIL: {type(exc).__name__} {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
