"""Probe the zapret.moe substitute node (185.4.64.180) with every SNI."""
import sys

sys.path.insert(0, ".")

from agpatch import dnstest  # noqa: E402

IP = "185.4.64.180"
DOMAINS = [
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "aistudio.google.com",
]


def main() -> int:
    for domain in DOMAINS:
        print(f"== {domain} ==")
        print("  TLS:", "OK" if dnstest.tls_ok(IP, domain) else "FAIL")
        if domain.startswith("gemini."):
            print("  web:", dnstest.gemini_web_probe(IP))
        if domain.startswith("generativelanguage."):
            print("  api:", dnstest.api_region_probe(IP))
        try:
            status, body = dnstest._https_get(IP, domain, "/", timeout=10)
            print(f"  HTTP GET / -> {status}, {len(body)} bytes")
        except Exception as exc:  # noqa: BLE001
            print(f"  HTTP GET / -> FAIL: {exc}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
