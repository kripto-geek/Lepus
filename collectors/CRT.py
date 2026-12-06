"""crt.sh collector with retries — the public endpoint intermittently 502s."""

import time

import requests
from termcolor import colored

URL = "https://crt.sh/"
HEADERS = {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:88.0) Gecko/20100101 Firefox/88.0"}
ATTEMPTS = 3


def parse_entries(entries, domain):
    hosts = set()
    suffix = "." + domain.lower().rstrip(".")
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value") or "").splitlines():
            host = name.strip().lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if host and (host == domain or host.endswith(suffix)) and " " not in host:
                hosts.add(host)
    return hosts


def init(domain):
    print(colored("[*]-Searching CRT...", "yellow"))
    params = {"q": "%.{0}".format(domain), "output": "json"}
    last_status = None

    for attempt in range(1, ATTEMPTS + 1):
        try:
            response = requests.get(URL, params=params, headers=HEADERS, timeout=25)
            last_status = response.status_code
            if response.status_code == 200:
                try:
                    hosts = parse_entries(response.json(), domain)
                except ValueError:
                    print(colored("  \\__ Error: invalid API response", "red"))
                    return []
                print(colored(f"  \\__ Subdomains found: {len(hosts)}", "cyan"))
                return sorted(hosts)
            if response.status_code not in (429, 500, 502, 503, 504):
                break
        except requests.exceptions.RequestException:
            last_status = "network error"
        if attempt < ATTEMPTS:
            time.sleep(attempt)

    print(colored(f"  \\__ CRT unavailable after {ATTEMPTS} attempts (HTTP {last_status})", "red"))
    return []
