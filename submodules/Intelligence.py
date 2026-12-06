"""Correlation engine: turn DB findings into a prioritized threat report.

The 3.6.x version read CSV files written by other modules, which silently
skipped data whenever a module wasn't run. This version reads only SQLite.
"""

import json
import os
from datetime import datetime, timedelta
from urllib.parse import urlparse

import requests
from termcolor import colored

import utilities.DatabaseHelpers
from submodules.InterestingSubdomainDetector import INTERESTING_KEYWORDS

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE_FILE = "kev_cache.json"
CACHE_DURATION_HOURS = 24

RISKY_TECHNOLOGIES = ("Jenkins", "phpMyAdmin", "Grafana", "Kibana", "Confluence")


def get_kev_data():
    """Fetch the CISA KEV catalog, caching it for 24 hours."""
    try:
        if os.path.exists(KEV_CACHE_FILE):
            age = datetime.now() - datetime.fromtimestamp(os.path.getmtime(KEV_CACHE_FILE))
            if age < timedelta(hours=CACHE_DURATION_HOURS):
                with open(KEV_CACHE_FILE, "r", encoding="utf-8") as handle:
                    return json.load(handle)
        print(colored("  \\__ Fetching latest CISA KEV catalog...", "blue"))
        response = requests.get(KEV_URL, timeout=15)
        response.raise_for_status()
        data = response.json()
        with open(KEV_CACHE_FILE, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return data
    except (requests.RequestException, ValueError, OSError) as exc:
        print(colored(f"  \\__ Could not refresh CISA KEV catalog ({type(exc).__name__}).", "yellow"))
        if os.path.exists(KEV_CACHE_FILE):
            print(colored("  \\__ Falling back to the cached catalog.", "yellow"))
            try:
                with open(KEV_CACHE_FILE, "r", encoding="utf-8") as handle:
                    return json.load(handle)
            except (ValueError, OSError):
                pass
        return None


def _cve_ids(value):
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(item) for item in value)
    return {part.strip().upper() for part in str(value or "").split(",") if part.strip()}


def _host_of(url):
    if "://" in (url or ""):
        return urlparse(url).hostname or ""
    return urlparse(f"https://{url}").hostname or ""


def generate_report(domain, findings, kev_cves):
    """Correlate DB findings into a Markdown threat report."""
    vulnerabilities = findings.get("vulnerabilities", [])
    resolved = [item["subdomain"] for item in findings.get("resolved_subdomains", [])]
    technologies = {}
    for item in findings.get("technologies", []):
        technologies.setdefault(item["subdomain"], []).append(item["technology"])
    sensitive = {}
    for item in findings.get("sensitive_files", []):
        sensitive.setdefault(item["subdomain"], []).append(item["url"])
    interesting = {
        host for host in resolved
        if any(keyword in host.lower() for keyword in INTERESTING_KEYWORDS)
    }
    interesting.update(item["subdomain"] for item in findings.get("interesting_subdomains", []))
    takeovers = {item["subdomain"]: item for item in findings.get("takeovers", [])}

    hosts = set(resolved) | set(technologies) | set(sensitive) | set(takeovers)
    for vuln in vulnerabilities:
        host = vuln.get("subdomain") or _host_of(vuln.get("url"))
        if host:
            hosts.add(host)

    buckets = {"critical": [], "high": [], "medium": []}
    kev_hits = 0
    for host in sorted(hosts):
        score = 0
        reasons = []
        host_lower = host.lower()

        if host in interesting or any(k in host_lower for k in INTERESTING_KEYWORDS):
            score += 10
            reasons.append("Name matches an interesting-host keyword (admin, api, staging, ...).")

        for vuln in vulnerabilities:
            vuln_host = vuln.get("subdomain") or _host_of(vuln.get("url"))
            if host and vuln_host != host:
                continue
            severity = (vuln.get("severity") or "unknown").lower()
            cves = _cve_ids(vuln.get("cve"))
            title = vuln.get("template_id") or "Unnamed template"
            location = vuln.get("url") or "n/a"
            exploited = bool(cves & set(kev_cves))
            if exploited:
                kev_hits += 1
                score += 100
                reasons.append(
                    f"**ACTIVELY EXPLOITED (CISA KEV):** {title} "
                    f"({', '.join(sorted(cves & set(kev_cves)))}) at {location}"
                )
            elif severity == "critical":
                score += 50
                reasons.append(f"**Critical vulnerability:** {title} at {location}")
            elif severity == "high":
                score += 30
                reasons.append(f"**High vulnerability:** {title} at {location}")
            elif severity == "medium":
                score += 10
                reasons.append(f"Medium vulnerability: {title} at {location}")

        if host in takeovers:
            score += 80
            reasons.append(
                f"**Potential subdomain takeover:** provider {takeovers[host]['provider']}, "
                f"signature {takeovers[host]['signature']}"
            )

        if host in sensitive:
            score += 25
            reasons.append(f"Exposes sensitive files: {', '.join(sensitive[host][:5])}")

        host_techs = technologies.get(host, [])
        if any(any(risky in tech for risky in RISKY_TECHNOLOGIES) for tech in host_techs):
            score += 15
            reasons.append(f"Runs high-interest technology: {', '.join(host_techs[:5])}")

        if score >= 100:
            buckets["critical"].append((host, score, reasons))
        elif score >= 40:
            buckets["high"].append((host, score, reasons))
        elif score >= 10:
            buckets["medium"].append((host, score, reasons))

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report = [f"# Lepus Threat Report — {domain}", "", f"Generated: {generated}", ""]
    report.append("## Posture")
    report.append("")
    report.append(f"- Resolved hosts analysed: {len(resolved)}")
    report.append(f"- Vulnerabilities: {len(vulnerabilities)} (CISA KEV hits: {kev_hits})")
    report.append(f"- Potential takeovers: {len(takeovers)}")
    report.append(f"- Critical / high / medium hosts: "
                  f"{len(buckets['critical'])} / {len(buckets['high'])} / {len(buckets['medium'])}")
    report.append("")

    titles = {
        "critical": "CRITICAL FINDINGS",
        "high": "HIGH-PRIORITY FINDINGS",
        "medium": "MEDIUM-PRIORITY FINDINGS",
    }
    for level in ("critical", "high", "medium"):
        if not buckets[level]:
            continue
        report.append(f"## {titles[level]}")
        report.append("")
        for host, score, reasons in buckets[level]:
            report.append(f"### {host} — score {score}")
            report.extend(f"- {reason}" for reason in reasons)
            report.append("")

    if not any(buckets.values()):
        report.append("## No High-Impact Findings")
        report.append("")
        report.append("No significant correlations were found with the available data.")
        report.append("")

    report.append("## Module coverage")
    report.append("")
    coverage = {
        "Resolved hosts": len(resolved),
        "Technologies": len(technologies),
        "Vulnerabilities": len(vulnerabilities),
        "Sensitive files": len(sensitive),
        "Takeovers": len(takeovers),
        "Interesting hosts": len(interesting),
    }
    report.extend(f"- {name}: {count}" for name, count in coverage.items())
    report.append("")
    report.append("_A zero means that module was not run or found nothing; "
                  "the report never silently skipped a data source._")
    return "\n".join(report) + "\n"


def init(db, domain):
    print(colored("\n[*]-Correlating findings into a threat report...", "yellow"))
    findings = utilities.DatabaseHelpers.getAllFindings(db, domain)
    kev_data = get_kev_data()
    cves = {
        item.get("cveID", "").upper()
        for item in (kev_data or {}).get("vulnerabilities", [])
        if item.get("cveID")
    }
    report = generate_report(domain, findings, cves)

    findings_dir = os.path.join("findings", domain)
    os.makedirs(findings_dir, exist_ok=True)
    report_path = os.path.join(findings_dir, f"{domain}_Threat_Report.md")
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write(report)

    # Keep the console output honest and compact.
    flagged = sum(1 for line in report.splitlines() if line.startswith("### "))
    print(colored(f"  \\__ Threat report: {report_path}", "green"))
    print(colored(f"  \\__ Prioritized hosts: {flagged}", "cyan"))
    return report_path
