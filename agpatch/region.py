# antigravity-easy-patch: exit-region check.
"""Shows which country Google sees for this connection (server-side eligibility)."""

import json
import urllib.request

SERVICES = [
    ("https://ipinfo.io/json", ("country",)),
    ("https://ifconfig.co/json", ("country_iso", "country")),
]


def check_region(timeout: float = 4.0) -> dict:
    """Return {'country': 'RU', 'ip': '...', 'source': url} or '?' on failure."""
    for url, keys in SERVICES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "agpatch-region-check"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
            country = ""
            for key in keys:
                country = payload.get(key) or country
            if country:
                return {"country": str(country).upper(), "ip": payload.get("ip", "?"), "source": url}
        except Exception:  # noqa: BLE001 - try the next service
            continue
    return {"country": "?", "ip": "?", "source": ""}


def is_ru(info: dict) -> bool:
    country = (info.get("country") or "").upper()
    return country == "RU" or country.startswith("RUSSIA") or "RUSSIAN" in country
