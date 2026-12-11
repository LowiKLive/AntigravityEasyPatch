"""Which domains does zapret.moe substitute, and are all of them servable?"""
import sys

sys.path.insert(0, ".")

from agpatch import data, dnstest  # noqa: E402

URL = "https://dns.zapret.moe/dns-query"
DOMAINS = list(dict.fromkeys(data.AGENT_DOMAINS + data.STUDIO_DOMAINS))


def main() -> int:
    substituted = {}
    for domain in DOMAINS:
        try:
            res = dnstest.query_doh(URL, domain, "A", timeout=10)
            ips = [ip for _t, ip in res["answers"]]
        except Exception as exc:  # noqa: BLE001
            print(f"{domain:44s} FAIL {exc}")
            continue
        tagged = [f"{ip}{'' if dnstest.is_google_ip(ip) else ' [PROXY]'}" for ip in ips]
        print(f"{domain:44s} {', '.join(tagged) or 'empty'}")
        for ip in ips:
            if not dnstest.is_google_ip(ip):
                substituted.setdefault(ip, []).append(domain)

    print("\nTLS check of substituted nodes:")
    for ip, domains in substituted.items():
        print(f"  {ip}:")
        for domain in domains:
            print(f"    {domain:44s} {'OK' if dnstest.tls_ok(ip, domain) else 'FAIL'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
