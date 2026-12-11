"""Reference data: binary signature constants, geo-bypass endpoints, domain lists.

Endpoint sources (public, MIT): github.com/vezlin1/antigravity-bypass-russia
and the geohide.ru project. Third-party infrastructure can change without
notice - the patcher verifies every endpoint with a real TLS handshake before
using it, and never trusts a stale list blindly.
"""

# Binary gate signature (see core.py for disassembly notes)
SIG_PROLOGUE = b"\x48\x85\xDB\x75"
SIG_TAIL = b"\x48\x8B\x54\x24\x70"

# Cloud Code API hosts used by Antigravity IDE / CLI (eligibility + model calls)
AGENT_DOMAINS = [
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "aicode.googleapis.com",
]

# Browser AI surfaces that are geo-blocked in RF (Gemini web, AI Studio, ...)
STUDIO_DOMAINS = [
    "generativelanguage.googleapis.com",
    "gemini.google.com",
    "gemini.google",
    "gemini.gstatic.com",
    "bard.google.com",
    "generativeai.google",
    "aistudio.google.com",
    "ai.studio",
    "ai.google.dev",
    "makersuite.google.com",
    "alkalicore-pa.clients6.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "webchannel-alkalimakersuite-pa.clients6.google.com",
    "alkalimakersuite-pa.googleapis.com",
    "alkalimakersuiteapplets.pa.googleapis.com",
    "notebooklm-pa.googleapis.com",
    "notebooklm.googleapis.com",
    "notebooklm.google",
    "notebooklm.google.com",
    "jules.google",
    "jules.google.com",
    "aisandbox-pa.googleapis.com",
    "deepmind.com",
    "deepmind.google",
    "aiplatform.googleapis.com",
    "s-aiplatform.googleapis.com",
    "antigravity.google",
    "www.antigravity.google",
]

# SNI frontends: TLS endpoints that accept any of the domains above as SNI.
# Historical/public list; always re-verify before pinning.
FRONTEND_V4 = [
    "193.233.112.68",
    "193.233.112.88",
    "5.175.161.40",
    "5.175.161.3",
    "45.13.237.213",
    "159.194.200.33",
    "193.233.112.67",
]

# Substituting UDP DNS servers (return proxy IPs instead of native Google IPs)
DNS_SUBSTITUTORS = ["37.230.192.51", "45.155.204.190"]

# DoH substituting resolver
DOH_URL = "https://dns.dns-ai.ru/dns-query"
DOH_BOOTSTRAP = ["45.151.102.219", "194.87.196.13"]

# ---------------------------------------------------------------------------
# Geo-bypass resolvers, scraped from https://dns.quic.best/ (category
# "Обход геоблока", data.js v=20261114d). A SmartDNS resolver substitutes the
# IPs of geo-blocked Google AI domains with its own SNI-proxy nodes, so the
# request reaches Google from a non-RU network. Every entry is re-tested live
# before use - the list is a starting point, not a promise.
# Last full re-check: 2026-12-02 (see docs/DNS_REFERENCE.md).
# ---------------------------------------------------------------------------
BYPASS_RESOLVERS_CHECKED = "2026-12-02"

BYPASS_RESOLVERS = [
    {
        # Checked 2026-11-26: UDP/53, DoT/853 and DoH all answer; substitutes
        # every required Google AI domain (including cloudcode-pa and
        # daily-cloudcode-pa) with 162.35.51.217. TLS is valid and Gemini web
        # returns 200, so this is the current known-good primary.
        "name": "pereval.top",
        "host": "free.pereval.top",
        "ipv4": ["153.80.200.170"],
        "ipv6": [],
        "doh": "https://free.pereval.top/dns-query",
        "doq": "",
        "supports_udp": True,
        "supports_dot": True,
        "last_checked": "2026-11-26",
    },
    {
        # Re-checked 2026-11-26: the resolver still answers DoH, but its pinned
        # node 185.4.64.180 accepts TCP and fails TLS (dns.zapret.moe itself is
        # migrating). Pins from this node break loadCodeAssist with EOF, so the
        # live TLS probe is mandatory and check-run falls back to a proxy.
        "name": "zapret.moe",
        "host": "dns.zapret.moe",
        "ipv4": ["188.114.96.1", "188.114.97.1"],
        "ipv6": [],
        "doh": "https://dns.zapret.moe/dns-query",
        "doq": "",
        "supports_udp": False,
        "supports_dot": False,
        "last_checked": "2026-11-26",
    },
    {
        # Added 2026-12-02 by user request (position 3). Verified with VPN off:
        # DoH substitutes every required Google AI domain with 147.45.157.50;
        # the node passes the live TLS check. Bootstrap IPs resolved from the
        # hostname itself; port 53 / DoT were not probed.
        "name": "fuckingspeedtest",
        "host": "doh.fuckingspeedtest.com",
        "ipv4": ["147.45.157.50", "161.104.89.59"],
        "ipv6": [],
        "doh": "https://doh.fuckingspeedtest.com/dns-query",
        "doq": "",
        "supports_udp": False,
        "supports_dot": False,
        "last_checked": "2026-12-02",
    },
    {
        # Moved from position 11 to 4 by user request, re-verified 2026-12-02:
        # substitutes gemini/aistudio with 217.60.179.6 and TLS now passes on
        # that node, but cloudcode-pa stays native, so find_bypass_pins still
        # rejects it (fail closed: ALL required domains must be substituted).
        # DoH-only; UDP/DoT/DoQ closed.
        "name": "commonnet.work",
        "host": "dns.commonnet.work",
        "ipv4": [],
        "ipv6": [],
        "doh": "https://dns.commonnet.work/dns-query",
        "doq": "",
        "supports_udp": False,
        "supports_dot": False,
        "last_checked": "2026-12-02",
    },
    {
        "name": "w.quic.best",
        "host": "w.quic.best",
        "ipv4": ["192.166.219.30"],
        "ipv6": [],
        "doh": "https://w.quic.best/dns-query",
        "doq": "quic://w.quic.best",
        "last_checked": "2026-11-26",
    },
    {
        "name": "Geodema DNS",
        "host": "dns.geodema.love",
        "ipv4": ["179.236.130.10", "179.236.130.11"],
        "ipv6": [],
        "doh": "https://dns.geodema.love/dns-query",
        "last_checked": "2026-11-26",
    },
    {
        "name": "Semqka DNS",
        "host": "dns.semqka.xyz",
        "ipv4": ["31.77.59.46"],
        "ipv6": [],
        "doh": "https://dns.semqka.xyz/dns-query",
        "doq": "quic://dns.semqka.xyz",
        "last_checked": "2026-11-26",
    },
    {
        "name": "Wlrus DNS",
        "host": "dns.wlrus.cfd",
        "ipv4": ["95.85.240.254", "138.124.254.134"],
        "ipv6": [],
        "doh": "https://dns.wlrus.cfd/dns-query",
        "last_checked": "2026-11-26",
    },
    {
        "name": "Malw.link",
        "host": "dns.malw.link",
        "ipv4": [],
        "ipv6": [],
        "doh": "https://dns.malw.link/dns-query",
        "last_checked": "2026-11-26",
    },
    {
        "name": "DNS AI",
        "host": "dns.dns-ai.ru",
        "ipv4": ["192.144.59.14", "186.246.49.127"],
        "ipv6": ["2a0d:8480:0:67c::14", "2a0a:2b41:0:500d::53"],
        "doh": "https://dns.dns-ai.ru/dns-query",
        "doq": "quic://dns.dns-ai.ru",
        "last_checked": "2026-11-26",
    },
    {
        # Added 2026-12-02 after a live probe with VPN off. The screenshot IPs
        # (217.144.196.216 / 189.120.187.249) time out; the addresses published
        # by DNS for dns.magicdns.ru (217.144.190.216 / 109.120.187.249) answer
        # on both DoH and DoT and substitute every required domain with a
        # certificate-valid SNI node. Backup DoH URL: https://api.magicinfo.art/dns-query
        "name": "MagicDNS",
        "host": "dns.magicdns.ru",
        "ipv4": ["217.144.190.216", "109.120.187.249"],
        "ipv6": [],
        "doh": "https://dns.magicdns.ru/dns-query",
        "doq": "",
        "supports_udp": False,
        "supports_dot": True,
        "last_checked": "2026-12-02",
    },
]

# Domains checked by the resolver test (geo-gate canaries).
BYPASS_TEST_DOMAINS = [
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aistudio.google.com",
    "antigravity.google",
]

# Every domain the hosts-pinning path tries to substitute. Best effort: domains
# the resolver does not substitute are simply left alone (native DNS).
BYPASS_PIN_DOMAINS = list(dict.fromkeys(AGENT_DOMAINS + STUDIO_DOMAINS))

# A resolver is only used for hosts pinning when it substitutes all of these
# with a live, certificate-valid SNI proxy. Fail closed otherwise.
# cloudcode-pa is the minimum required for Antigravity itself: a resolver that
# bypasses Gemini web but leaves cloudcode-pa native is NOT usable here
# (this is why Semqka/Geohide can look "3/4 working" and still be rejected).
BYPASS_REQUIRED_DOMAINS = ["gemini.google.com", "aistudio.google.com"] + AGENT_DOMAINS

# ---------------------------------------------------------------------------
# Built-in fallback SOCKS5 proxies. Used when DNS bypass has no live resolver
# and the native exit is a blocked region. "#Name" is a display label.
# Custom proxies added by the user are stored separately (proxies.py).
# ---------------------------------------------------------------------------
BUILTIN_PROXIES = [
    {
        "name": "LowiK (US, LA)",
        "url": "socks5://19543657:qwe123456@64.81.39.190:18888",
    },
    {
        "name": "LowiKLive (SG)",
        "url": "socks5://vpn:unlimited@159.89.206.161:2434",
    },
    {
        "name": "LowiK (NL)",
        "url": "socks5://vpn:unlimited@82.196.7.200:2434",
    },
]

PROBE_TIMEOUT = 4.0
HOSTS_BEGIN = "# >>> antigravity-easy-patch BEGIN >>>"
HOSTS_END = "# <<< antigravity-easy-patch END <<<"
