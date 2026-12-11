"""Exercise the detached bridge process end-to-end."""
import sys
import time

sys.path.insert(0, ".")

from agpatch import proxies, proxybridge  # noqa: E402


def main() -> int:
    proxy = proxies.all_proxies()[0]
    port = proxybridge.start_detached(proxy)
    print("bridge port:", port)
    local = proxies.Proxy(url=f"socks5://127.0.0.1:{port}", scheme="socks5",
                          host="127.0.0.1", port=port)
    result = proxies.test(local)
    print("through bridge:", result)
    print("status:", proxybridge.status())
    time.sleep(1)
    proxybridge.stop_previous()
    time.sleep(1)
    print("status after stop:", proxybridge.status())
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
