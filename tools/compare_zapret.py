"""Compare the blocked AI endpoints through the zapret node vs natively."""
import json
import socket
import ssl
import sys

sys.path.insert(0, ".")

from agpatch import dnstest  # noqa: E402

NODE = "185.4.64.180"


def request(ip: str, host: str, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
    ctx = ssl.create_default_context()
    with socket.create_connection((ip, 443), timeout=12) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.settimeout(12)
            head = (
                f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: agpatch-probe\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode()
            tls.sendall(head + body)
            data = b""
            while True:
                chunk = tls.recv(8192)
                if not chunk:
                    break
                data += chunk
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head.startswith(b"HTTP/") else 0
    return status, payload


def show(label: str, ip: str, host: str, method: str, path: str, body: bytes = b"") -> None:
    try:
        status, payload = request(ip, host, method, path, body)
        text = payload.decode("utf-8", "replace")
        marker = ""
        for needle in ("detected_location", "LOCATION_NOT_ELIGIBLE", "SUBSCRIPTION_REQUIRED",
                       "API key", "API_KEY", "PERMISSION_DENIED", "UNAUTHENTICATED"):
            if needle.lower() in text.lower():
                marker += f" [{needle}]"
        print(f"{label:34s} {host:36s} {method} {path} -> {status}{marker}")
        print("   ", text.replace("\n", " ")[:220])
    except Exception as exc:  # noqa: BLE001
        print(f"{label:34s} {host:36s} FAIL: {exc}")


def main() -> int:
    try:
        info = json.loads(__import__("urllib.request", fromlist=["request"]).urlopen(
            "https://ipinfo.io/185.4.64.180/json", timeout=10).read())
        print("node ipinfo:", info)
    except Exception as exc:  # noqa: BLE001
        print("node ipinfo failed:", exc)

    print("\n--- through zapret node ---")
    show("zapret aicode", NODE, "aicode.googleapis.com", "POST", "/v1alpha:fetchLicenses", b"{}")
    show("zapret daily-cloudcode", NODE, "daily-cloudcode-pa.googleapis.com", "POST",
         "/v1internal:loadCodeAssist", b"{}")
    show("zapret generativelanguage", NODE, "generativelanguage.googleapis.com", "GET", "/v1beta/models")

    print("\n--- native (RU) ---")
    show("native aicode", "172.217.112.4", "aicode.googleapis.com", "POST", "/v1alpha:fetchLicenses", b"{}")
    show("native daily-cloudcode", "172.217.112.4", "daily-cloudcode-pa.googleapis.com", "POST",
         "/v1internal:loadCodeAssist", b"{}")
    show("native generativelanguage", "172.217.112.4", "generativelanguage.googleapis.com", "GET", "/v1beta/models")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
