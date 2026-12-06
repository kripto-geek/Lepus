"""CertSpotter collector: JSON parsing, pagination and rate-limit handling."""

import json
import re
import time

import requests
from termcolor import colored

BASE_URL = "https://api.certspotter.com"
HEADERS = {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:88.0) Gecko/20100101 Firefox/88.0"}
MAX_ATTEMPTS = 3


def parseResponse(payload, domain):
    """Return DNS names from CertSpotter's JSON (no regex over raw JSON)."""
    if isinstance(payload, (str, bytes)):
        try:
            payload = json.loads(payload)
        except (ValueError, TypeError):
            return []
    if not isinstance(payload, list):
        return []

    hosts = set()
    suffix = "." + domain.lower().rstrip(".")
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        for name in entry.get("dns_names") or []:
            host = str(name).strip().lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if host and (host == domain or host.endswith(suffix)) and " " not in host:
                hosts.add(host)
    return sorted(hosts)


def _next_link(header):
    match = re.search(r"<([^>]+)>\s*;\s*rel=\"?next\"?", header or "", re.IGNORECASE)
    return match.group(1) if match else None


def init(domain):
    print(colored("[*]-Searching CertSpotter...", "yellow"))
    hosts = set()
    next_url = (
        f"{BASE_URL}/v1/issuances?domain={domain}"
        "&include_subdomains=true&expand=dns_names"
    )
    seen = set()

    while next_url and next_url not in seen:
        seen.add(next_url)
        response = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                response = requests.get(next_url, headers=HEADERS, timeout=15)
            except requests.exceptions.RequestException as exc:
                print(colored(f"  \\__ Request failed ({type(exc).__name__})", "red"))
                return sorted(hosts)

            if response.status_code == 200:
                break
            if response.status_code == 429:
                if attempt < MAX_ATTEMPTS:
                    time.sleep(2 ** attempt)
                    continue
                print(colored(
                    f"  \\__ Rate limited after {len(hosts)} names; use a CertSpotter API key.",
                    "red",
                ))
                return sorted(hosts)
            if response.status_code == 404:
                if hosts:
                    print(colored(
                        f"  \\__ Pagination stopped at HTTP 404 after {len(hosts)} names.", "yellow"
                    ))
                    return sorted(hosts)
                print(colored("  \\__ CertSpotter API returned 404 (endpoint changed or domain not indexed).", "red"))
                return sorted(hosts)
            print(colored(f"  \\__ Error: HTTP {response.status_code}", "red"))
            return sorted(hosts)

        if response is None or response.status_code != 200:
            return sorted(hosts)

        try:
            hosts.update(parseResponse(response.json(), domain))
        except ValueError:
            print(colored("  \\__ Error: invalid API response", "red"))
            return sorted(hosts)

        next_url = _next_link(response.headers.get("Link", ""))

    print(colored(f"  \\__ Subdomains found: {len(hosts)}", "cyan"))
    return sorted(hosts)
