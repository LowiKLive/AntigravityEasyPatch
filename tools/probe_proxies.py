"""Probe every substituted proxy IP with the SNI of each canary domain."""
import ssl
import socket
import sys

sys.path.insert(0, ".")

from agpatch import dnstest  # noqa: E402

PAIRS = [
    ("201.58.191.60", ["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "cloudcode-pa.googleapis.com"]),
    ("191.217.212.16", ["gemini.google.com", "generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "aistudio.google.com"]),
    ("159.194.200.33", ["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "aicode.googleapis.com"]),
    ("193.233.112.67", ["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "aicode.googleapis.com"]),
    ("193.233.112.68", ["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "aicode.googleapis.com"]),
    ("193.233.112.88", ["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "aicode.googleapis.com"]),
]


def tcp_alive(ip: str, port: int = 443, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_detail(ip: str, sni: str, timeout: float = 6.0) -> str:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                return f"OK {tls.version()}"
    except ssl.SSLCertVerificationError as exc:
        return f"BAD CERT: {exc.verify_message[:60]}"
    except Exception as exc:  # noqa: BLE001
        return f"FAIL: {type(exc).__name__} {str(exc)[:60]}"


def main() -> int:
    for ip, snis in PAIRS:
        print(f"== {ip} tcp443={tcp_alive(ip)} ==")
        for sni in snis:
            print(f"  {sni:38s} {tls_detail(ip, sni)}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
