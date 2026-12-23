"""Fetches data about an IP address from Shodan InternetDB."""
import ipaddress
import logging
import re

import requests

log = logging.getLogger(__name__)
# no spaces allowed, so free text in e.g. hostnames gets dropped
SAFE = re.compile(r"[A-Za-z0-9._~%+:/\-]{1,200}")


def validate_ip(text: str) -> str:
    """Accept only public IPv4 addresses, otherwise raise ValueError."""
    ip = ipaddress.IPv4Address(text.strip())
    if not ip.is_global or ip.is_multicast:
        raise ValueError(f"{ip} is not a public address")
    return str(ip)


def clean(data: dict) -> dict:
    """Keep only the fields we know about. External data is untrusted."""
    if not isinstance(data, dict):
        raise ValueError("Unexpected response from InternetDB")
    result = {
        "ports": [p for p in data.get("ports") or []
                  if type(p) is int and 0 < p <= 65535][:100]
    }
    for key in ("hostnames", "cpes", "tags", "vulns"):
        result[key] = [v for v in data.get(key) or []
                       if isinstance(v, str) and SAFE.fullmatch(v)][:50]
    return result


def fetch(ip: str) -> dict | None:
    """Return None if Shodan has no data for the address."""
    ip = validate_ip(ip)
    log.info("Fetching data for %s", ip)
    response = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=10)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return clean(response.json())
