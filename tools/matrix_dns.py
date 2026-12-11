"""Per-domain matrix: what each bypass resolver returns for every canary."""
import json
import sys

sys.path.insert(0, ".")

from agpatch import data, dnstest  # noqa: E402

GOOGLE_PREFIXES = ("142.250.", "142.251.", "172.217.", "172.253.", "216.58.",
                   "74.125.", "108.177.", "173.194.", "209.85.", "64.233.",
                   "66.102.", "66.249.", "72.14.", "216.239.")


def kind(ip: str) -> str:
    return "google" if ip.startswith(GOOGLE_PREFIXES) else "PROXY?"


def main() -> int:
    domains = data.BYPASS_TEST_DOMAINS + ["aicode.googleapis.com"]
    native = {d: dnstest.system_answers(d) for d in domains}
    print("NATIVE:")
    for d in domains:
        print(f"  {d}: {', '.join(native[d]) or 'none'}")
    print()

    report = {}
    for entry in data.BYPASS_RESOLVERS:
        print(f"== {entry['name']} ==")
        per_domain = {}
        for domain in domains:
            res = dnstest.test_transport(entry, "doh" if entry.get("doh") else "udp4", domain, "A")
            if not res["ok"]:
                res = dnstest.test_transport(entry, "udp4", domain, "A")
            if res["ok"]:
                tagged = [f"{ip} [{kind(ip)}]" for ip in res["answers"][:6]]
                per_domain[domain] = res["answers"]
                print(f"  {domain:40s} {', '.join(tagged)}")
            else:
                per_domain[domain] = []
                print(f"  {domain:40s} FAIL {res['error'][:70]}")
        report[entry["name"]] = per_domain
        print()

    with open("tools/dns-matrix.json", "w", encoding="utf-8") as fh:
        json.dump({"native": native, "by_resolver": report}, fh, ensure_ascii=False, indent=2)
    print("saved tools/dns-matrix.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
