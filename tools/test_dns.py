"""Run the geo-bypass DNS matrix and print a compact report.

Usage: py -3.13 tools/test_dns.py
"""
import json
import sys

sys.path.insert(0, ".")

from agpatch import data, dnstest  # noqa: E402


def main() -> int:
    domains = data.BYPASS_TEST_DOMAINS
    native = {}
    for domain in domains:
        native[domain] = dnstest.system_answers(domain)
    print("Native answers (system resolver):")
    for domain in domains:
        print(f"  {domain}: {', '.join(native[domain]) or 'none'}")
    print()

    results = []
    for entry in data.BYPASS_RESOLVERS:
        print(f"== {entry['name']} ({entry['host']}) ==")
        result = dnstest.test_resolver(entry, domains, timeout=8.0)
        results.append(result)
        for transport, res in result["transports"].items():
            if res["ok"]:
                print(f"  {transport:5s} OK  {res['ms']:4d} ms  -> {', '.join(res['answers'][:4])}")
            else:
                print(f"  {transport:5s} FAIL {res['ms']:4d} ms  {res['error'][:100]}")
        for domain, ip in result["live_pairs"]:
            print(f"  proxy {domain}@{ip}: ALIVE")
            gem = result["gemini"].get(f"{domain}@{ip}", {})
            if gem.get("web"):
                print(f"    gemini.web: {gem['web']}")
            if gem.get("api"):
                print(f"    gemini.api: {gem['api']}")
        print(f"  WORKING: {result['working']}")
        print()

    with open("tools/dns-report.json", "w", encoding="utf-8") as fh:
        json.dump({"native": native, "results": results}, fh, ensure_ascii=False, indent=2)
    print("saved tools/dns-report.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
