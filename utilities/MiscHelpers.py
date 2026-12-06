from datetime import datetime
from termcolor import colored
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import FlushError
from ipaddress import ip_address, ip_network
from os import makedirs, listdir, stat, remove, environ
from utilities.DatabaseHelpers import (
    Record, Wildcard, Resolution, Unresolved, ASN, Network, OpenPort, URL,
    Takeover, Technology, SensitiveFile, Vulnerability, ScanSnapshot,
    ScanFinding, full_hostname,
)
from collections import defaultdict
from sqlalchemy import exists, text, func
import re
import shutil
import requests

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.IGNORECASE,
)

DIFF_KINDS = ("resolved", "unresolved", "port", "takeover", "vulnerability")

DIFF_LABELS = {
    "resolved": "resolved subdomains",
    "unresolved": "unresolved subdomains",
    "port": "open ports",
    "takeover": "potential takeovers",
    "vulnerability": "vulnerabilities",
}

TOOL_FEATURES = {
    "nuclei": "--vuln-scan",
    "ffuf": "--dir-brute",
    "subfinder": "passive collectors",
    "amass": "passive collectors",
    "httpx": "--tech-profile",
}


def _arg_error(parser, message):
    parser.print_usage()
    print("lepus.py: error: {0}".format(message))
    return False


def checkArgumentValidity(parser, args):
    if args.permutation_wordlist and not args.permutate and args.permutation_wordlist.name != "lists/words.txt":
        return _arg_error(parser, "argument -pw/--permutation-wordlist: missing required argument '--permutate'")

    if args.ranges and not args.reverse:
        return _arg_error(parser, "argument -r/--ranges: missing required argument '--reverse'")

    if args.ranges:
        cidr = ""
        try:
            for cidr in args.ranges.split(","):
                ip_network(str(cidr))
        except Exception:
            return _arg_error(parser, "argument -r/--ranges: invalid ip range: '{0}'".format(cidr))

    if args.ports and not args.portscan:
        return _arg_error(parser, "argument -p/--ports: missing required argument '--portscan'")

    if args.ports:
        if args.ports not in ["small", "medium", "large", "huge"]:
            try:
                ports = [int(port.strip()) for port in args.ports.split(",")]
                for port in ports:
                    if port < 0 or port > 65535:
                        return _arg_error(parser, "argument -p/--ports: invalid port: '{0}'".format(port))
            except Exception:
                return _arg_error(parser, "argument -p/--ports: invalid set of ports: '{0}'".format(args.ports))

    if args.threads < 1:
        return _arg_error(parser, "argument -t/--threads: must be at least 1")
    if args.collector_timeout < 1:
        return _arg_error(parser, "argument --collector-timeout: must be at least 1 second")
    if getattr(args, "nuclei_timeout", 600) < 1:
        return _arg_error(parser, "argument --nuclei-timeout: must be at least 1 second")
    if min(args.markov_state, args.markov_length, args.markov_quantity) < 1:
        return _arg_error(parser, "Markov parameters (-ms, -ml, -mq) must be at least 1")

    domain = (args.domain or "").strip().rstrip(".")
    if not DOMAIN_RE.match(domain):
        return _arg_error(parser, "domain: expected a bare domain such as 'example.com'")
    args.domain = domain.lower()

    if bool(args.slack_token) != bool(args.slack_channel):
        return _arg_error(parser, "--slack-token and --slack-channel must be provided together")
    if bool(args.telegram_token) != bool(args.telegram_chat_id):
        return _arg_error(parser, "--telegram-token and --telegram-chat must be provided together")

    return True

def loadOldFindings(db, domain):
    old_resolved = set()
    old_unresolved = set()
    old_takeovers = set()

    print(colored("\n[*]-Loading Old Findings...", "yellow"))

    for row in db.query(Resolution).filter(Resolution.domain == domain):
        old_resolved.add((row.subdomain, row.source))

    for row in db.query(Unresolved).filter(Unresolved.domain == domain):
        old_unresolved.add(row.subdomain)

    for row in db.query(Takeover).filter(Takeover.domain == domain):
        old_takeovers.add(".".join([row.subdomain, domain]))

    print("  \\__ {0}: {1}".format(colored("Subdomains loaded", "cyan"), colored(len(old_resolved) + len(old_unresolved), "yellow")))
    return old_resolved, old_unresolved, old_takeovers


def purgeOldFindings(db, domain):
    db.query(Wildcard).filter(Wildcard.domain == domain).delete()
    db.commit()

    db.query(Resolution).filter(Resolution.domain == domain).delete()
    db.commit()

    db.query(Unresolved).filter(Unresolved.domain == domain).delete()
    db.commit()

    db.query(ASN).filter(ASN.domain == domain).delete()
    db.commit()

    db.query(Network).filter(Network.domain == domain).delete()
    db.commit()

    db.query(OpenPort).filter(OpenPort.domain == domain).delete()
    db.commit()

    db.query(URL).filter(URL.domain == domain).delete()
    db.commit()

    db.query(Takeover).filter(Takeover.domain == domain).delete()
    db.commit()

    db.query(Record).filter(Record.domain == domain).delete()
    db.commit()

    db.query(Technology).filter(Technology.domain == domain).delete()
    db.commit()

    db.query(SensitiveFile).filter(SensitiveFile.domain == domain).delete()
    db.commit()

    db.query(Vulnerability).filter(Vulnerability.domain == domain).delete()
    db.commit()

    db.execute(text("VACUUM;"))


def loadWordlist(domain, wordlist):
    print(colored("\n[*]-Loading Wordlist...", "yellow"))

    WL = set([subdomain.strip().lower() for subdomain in wordlist.readlines()])
    wordlist.close()

    print("  \\__ {0}: {1}".format(colored("Subdomains loaded", "cyan"), colored(len(WL), "yellow")))
    return WL


def cleanupFindings(domain, old_resolved, old_unresolved, zt, collectors, wordlist):
    unique_subdomains = {"",}
    findings = [("", "Collectors")]

    if zt:
        for subdomain in set(zt):
            subdomain = subdomain.lower()
            if subdomain not in unique_subdomains:
                unique_subdomains.add(subdomain)
                findings.append((subdomain, "Zone Transfer"))

    if collectors:
        collectors = filterDomain(domain, collectors)
        for subdomain in set(collectors):
            subdomain = subdomain.lower()
            if subdomain not in unique_subdomains:
                unique_subdomains.add(subdomain)
                findings.append((subdomain, "Collectors"))

    if wordlist:
        for subdomain in wordlist:
            subdomain = subdomain.lower()
            if subdomain not in unique_subdomains:
                unique_subdomains.add(subdomain)
                findings.append((subdomain, "Wordlist"))

    if old_resolved:
        for item in old_resolved:
            subdomain = item[0].lower()
            if subdomain not in unique_subdomains:
                unique_subdomains.add(subdomain)
                findings.append((subdomain, item[1]))

    if old_unresolved:
        for subdomain in old_unresolved:
            subdomain = subdomain.lower()
            if subdomain not in unique_subdomains:
                unique_subdomains.add(subdomain)
                findings.append((subdomain, "Collectors"))

    return findings


def uniqueSubdomainLevels(subdomains):
    unique_subs = set()
    unique_subs.add("")

    for subdomain in subdomains:
        subdomain_parts = subdomain[0].split(".")
        for i in range(len(subdomain_parts) - 1):
            unique_subs.add(".".join(sub for sub in subdomain[0].split(".")[i + 1:]))

    return list(unique_subs)


def filterDomain(domain, subdomains):
    domain_parts = domain.split(".")
    filtered = []

    for subdomain in subdomains:
        subdomain_parts = subdomain.split(".")
        if domain_parts == subdomain_parts[-1 * len(domain_parts):]:
            filtered_subdomain = ".".join(subdomain_parts[:-1 * len(domain_parts)])
            if filtered_subdomain:
                filtered.append(filtered_subdomain)

    return filtered


def chunkify(original, numberOfItemsInChunk):
    for i in range(0, len(original), numberOfItemsInChunk):
        yield original[i:i + numberOfItemsInChunk]


def generateURLs(db, domain, portscan, timestamp):
    print(colored(f"\n[*] Starting URL generation for {len(portscan)} addresses...", "yellow"))

    res_by_address = defaultdict(list)
    for row in db.query(Resolution).filter(Resolution.domain == domain).all():
        res_by_address[row.address].append(row)

    counter = 0
    commit_batch = 1000

    for address, ports in portscan.items():
        if address not in res_by_address:
            continue

        for row in res_by_address[address]:
            hostname = f"{row.subdomain}.{domain}" if row.subdomain else domain

            for port in ports:
                if port[0] == 80:
                    url = f"http://{hostname}/"
                elif port[0] == 443:
                    url = f"https://{hostname}/"
                else:
                    scheme = "https" if port[1] else "http"
                    url = f"{scheme}://{hostname}:{port[0]}/"

                if not db.query(exists().where(URL.url == url)).scalar():
                    db.add(URL(url=url, domain=domain, timestamp=timestamp))
                    counter += 1

                    if counter % commit_batch == 0:
                        try:
                            db.commit()
                            print(colored(f"[+] Committed {commit_batch} URLs (Total: {counter})", "cyan"))
                        except (IntegrityError, FlushError) as e:
                            db.rollback()

    try:
        db.commit()
        print(colored(f"[+] Final commit of remaining URLs. Total: {counter}", "green"))
    except (IntegrityError, FlushError) as e:
        db.rollback()


def get_notification_credentials(args):
    """CLI arguments win; environment variables are the secret-safe fallback."""
    return {
        "slack_token": args.slack_token or environ.get("LEPUS_SLACK_TOKEN"),
        "slack_channel": args.slack_channel or environ.get("LEPUS_SLACK_CHANNEL"),
        "telegram_token": args.telegram_token or environ.get("LEPUS_TELEGRAM_TOKEN"),
        "telegram_chat_id": args.telegram_chat_id or environ.get("LEPUS_TELEGRAM_CHAT"),
    }


def slack_notification(token, channel, text):
    try:
        from slack_sdk import WebClient
        WebClient(token=token).chat_postMessage(
            channel=channel, text=text, username="Lepus", icon_emoji=":rabbit2:"
        )
        print(colored("  \\__ Slack notification sent", "green"))
    except Exception as exc:
        # Never echo the exception: Slack SDK errors can contain the token.
        print(colored(f"  \\__ Slack notification failed ({type(exc).__name__})", "red"))


def telegram_notification(token, chat_id, text):
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        response = requests.post(
            url, json={"chat_id": chat_id, "text": text}, timeout=10
        )
        response.raise_for_status()
        print(colored("  \\__ Telegram notification sent", "green"))
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", type(exc).__name__)
        print(colored(f"  \\__ Telegram notification failed ({status})", "red"))


def send_notification(args, text):
    """Send a message through every configured transport. Returns the count sent."""
    creds = get_notification_credentials(args)
    sent = 0
    if creds["slack_token"] and creds["slack_channel"]:
        slack_notification(creds["slack_token"], creds["slack_channel"], text)
        sent += 1
    if creds["telegram_token"] and creds["telegram_chat_id"]:
        telegram_notification(creds["telegram_token"], creds["telegram_chat_id"], text)
        sent += 1
    return sent


def tool_preflight():
    """Report external tools and the Lepus features they enable."""
    return [
        {"tool": tool, "feature": feature, "available": shutil.which(tool) is not None}
        for tool, feature in TOOL_FEATURES.items()
    ]


def _current_finding_sets(db, domain, scan_start):
    """Collect the findings written during this scan (timestamp >= start)."""
    sets = {kind: set() for kind in DIFF_KINDS}

    for row in db.query(Resolution).filter(
        Resolution.domain == domain, Resolution.timestamp >= scan_start
    ):
        sets["resolved"].add(full_hostname(row.subdomain, domain))
    for row in db.query(Unresolved).filter(
        Unresolved.domain == domain, Unresolved.timestamp >= scan_start
    ):
        sets["unresolved"].add(full_hostname(row.subdomain, domain))
    for row in db.query(OpenPort).filter(
        OpenPort.domain == domain, OpenPort.timestamp >= scan_start
    ):
        sets["port"].add(f"{row.address}:{row.port}")
    for row in db.query(Takeover).filter(
        Takeover.domain == domain, Takeover.timestamp >= scan_start
    ):
        sets["takeover"].add(full_hostname(row.subdomain, domain))
    for row in db.query(Vulnerability).filter(
        Vulnerability.domain == domain, Vulnerability.timestamp >= scan_start
    ):
        sets["vulnerability"].add(row.url)
    return sets


def _previous_finding_sets(db, domain, previous_timestamp):
    sets = {kind: set() for kind in DIFF_KINDS}
    for row in db.query(ScanFinding).filter(
        ScanFinding.domain == domain,
        ScanFinding.scan_timestamp == previous_timestamp,
    ):
        if row.kind in sets:
            sets[row.kind].add(row.value)
    return sets


def _format_delta(kind, added, removed, limit=6):
    lines = []
    label = DIFF_LABELS[kind]
    for items, verb, sign in ((added, "new", "+"), (removed, "no longer seen", "-")):
        if not items:
            continue
        shown = ", ".join(items[:limit])
        if len(items) > limit:
            shown += f", ... (+{len(items) - limit} more)"
        lines.append(f"  {sign} {len(items)} {verb} {label}: {shown}")
    return lines


def compute_scan_diff(db, domain, scan_start):
    """Compare this scan's finding sets with the previous scan's sets.

    Returns a dict with `added`, `removed`, `lines`, `new_takeovers`,
    `new_vulnerabilities`, `has_baseline` and `has_changes`.
    """
    current = _current_finding_sets(db, domain, scan_start)
    previous_timestamp = db.query(func.max(ScanFinding.scan_timestamp)).filter(
        ScanFinding.domain == domain,
        ScanFinding.scan_timestamp < scan_start,
    ).scalar()
    previous = (
        _previous_finding_sets(db, domain, previous_timestamp)
        if previous_timestamp is not None else None
    )

    added = {k: sorted(current[k] - previous[k]) if previous else [] for k in DIFF_KINDS}
    removed = {k: sorted(previous[k] - current[k]) if previous else [] for k in DIFF_KINDS}

    existing = {
        (row.kind, row.value)
        for row in db.query(ScanFinding).filter(
            ScanFinding.domain == domain, ScanFinding.scan_timestamp == scan_start
        )
    }
    for kind in DIFF_KINDS:
        for value in current[kind]:
            if (kind, value) not in existing:
                db.add(ScanFinding(
                    domain=domain, scan_timestamp=scan_start, kind=kind, value=value
                ))
    try:
        db.add(ScanSnapshot(
            domain=domain,
            scan_timestamp=scan_start,
            resolved_count=len(current["resolved"]),
            unresolved_count=len(current["unresolved"]),
            open_port_count=len(current["port"]),
            takeover_count=len(current["takeover"]),
        ))
        db.commit()
    except (IntegrityError, FlushError):
        db.rollback()

    lines = []
    for kind in DIFF_KINDS:
        lines.extend(_format_delta(kind, added[kind], removed[kind]))
    if previous is None:
        lines = ["  Baseline saved — no previous scan to compare against."]

    return {
        "added": added,
        "removed": removed,
        "lines": lines,
        "new_takeovers": added["takeover"],
        "new_vulnerabilities": added["vulnerability"],
        "has_baseline": previous is not None,
        "has_changes": any(added[k] or removed[k] for k in DIFF_KINDS),
    }


def build_scan_summary(db, domain, scan_start, diff):
    """Plain-text summary suitable for Slack/Telegram notifications."""
    counts = {
        "resolved": db.query(Resolution).filter(
            Resolution.domain == domain, Resolution.timestamp >= scan_start
        ).count(),
        "ports": db.query(OpenPort).filter(
            OpenPort.domain == domain, OpenPort.timestamp >= scan_start
        ).count(),
        "takeovers": db.query(Takeover).filter(
            Takeover.domain == domain, Takeover.timestamp >= scan_start
        ).count(),
        "vulnerabilities": db.query(Vulnerability).filter(
            Vulnerability.domain == domain, Vulnerability.timestamp >= scan_start
        ).count(),
    }
    text = [
        f"Lepus scan complete — {domain}",
        datetime.fromtimestamp(scan_start).strftime("%Y-%m-%d %H:%M:%S"),
        f"Resolved: {counts['resolved']} | Open ports: {counts['ports']} | "
        f"Takeovers: {counts['takeovers']} | Vulnerabilities: {counts['vulnerabilities']}",
        "",
        "Changes since last scan:",
    ]
    text.extend(diff["lines"] if diff["lines"] else ["  No changes detected."])
    return "\n".join(text)


def exportFindings(db, domain, old_resolved, interrupt):
    if interrupt:
        print(colored("\n[*]-Exporting what has been found so far...", "red"))
    else:
        print(colored("\n[*]-Exporting findings...", "yellow"))

    old_hostnames = [items[0] for items in old_resolved]
    path = "findings/{0}".format(domain)
    makedirs(path, exist_ok=True)

    with open("{0}/{1}".format(path, "records.csv"), "w") as records:
        for row in db.query(Record).filter(Record.domain == domain).order_by(Record.type):
            records.write("{0}|{1}\n".format(row.type, row.value))

    with open("{0}/{1}".format(path, "resolved_public.csv"), "w") as resolved_public:
        with open("{0}/{1}".format(path, "resolved_private.csv"), "w") as resolved_private:
            with open("{0}/{1}".format(path, "resolved_ipv6.csv"), "w") as resolved_ipv6:
                with open("{0}/{1}".format(path, "diff.log"), "a") as diff:
                    new = True

                    for row1 in db.query(Resolution.subdomain).filter(Resolution.domain == domain).order_by(Resolution.subdomain).distinct():
                        diff_list = []
                        public = []
                        private = []
                        ipv6 = []

                        for row2 in db.query(Resolution.address).filter(Resolution.domain == domain, Resolution.subdomain == row1.subdomain).order_by(Resolution.address):
                            if old_hostnames:
                                if row1.subdomain not in old_hostnames:
                                    diff_list.append(row2.address)

                            if ":" in row2.address:
                                ipv6.append(row2.address)
                            else:
                                if ip_address(row2.address).is_private:
                                    private.append(row2.address)
                                elif ip_address(row2.address).is_global:
                                    public.append(row2.address)

                        if diff_list:
                            if new:
                                diff.write("\n[!] {0}\n".format(datetime.now()))
                                new = False

                            if row1.subdomain == "":
                                diff.write("  \\__ {0}: {1}\n".format(domain, ", ".join(diff_list)))
                            else:
                                diff.write("  \\__ {0}.{1}: {2}\n".format(row1.subdomain, domain, ", ".join(diff_list)))

                        if ipv6:
                            if row1.subdomain == "":
                                resolved_ipv6.write("{0}|{1}\n".format(domain, ",".join(ipv6)))
                            else:
                                resolved_ipv6.write("{0}.{1}|{2}\n".format(row1.subdomain, domain, ",".join(ipv6)))

                        if private:
                            if row1.subdomain == "":
                                resolved_private.write("{0}|{1}\n".format(domain, ",".join(private)))
                            else:
                                resolved_private.write("{0}.{1}|{2}\n".format(row1.subdomain, domain, ",".join(private)))

                        if public:
                            if row1.subdomain == "":
                                resolved_public.write("{0}|{1}\n".format(domain, ",".join(public)))
                            else:
                                resolved_public.write("{0}.{1}|{2}\n".format(row1.subdomain, domain, ",".join(public)))

    with open("{0}/{1}".format(path, "unresolved.csv"), "w") as unresolved:
        for row in db.query(Unresolved.subdomain).filter(Unresolved.domain == domain).order_by(Unresolved.subdomain):
            unresolved.write("{0}.{1}\n".format(row.subdomain, domain))

    with open("{0}/{1}".format(path, "wildcards.csv"), "w") as wildcards:
        for row in db.query(Wildcard).filter(Wildcard.domain == domain).order_by(Wildcard.subdomain):
            wildcards.write("{0}.{1}|{2}\n".format(row.subdomain, domain, row.address))

    with open("{0}/{1}".format(path, "asn.csv"), "w") as asn:
        for row in db.query(ASN).filter(ASN.domain == domain).order_by(ASN.id):
            asn.write("{0}|{1}|{2}\n".format(row.id, row.prefix, row.description))

    with open("{0}/{1}".format(path, "networks.csv"), "w") as networks:
        for row in db.query(Network).filter(Network.domain == domain).order_by(Network.cidr):
            networks.write("{0}|{1}|{2}\n".format(row.cidr, row.identifier, row.country))

    with open("{0}/{1}".format(path, "open_ports.csv"), "w") as open_ports:
        for row1 in db.query(OpenPort.address).filter(OpenPort.domain == domain).order_by(OpenPort.address).distinct():
            addresses = db.query(OpenPort.port).filter(OpenPort.domain == domain, OpenPort.address == row1.address).order_by(OpenPort.port).all()
            open_ports.write("{0}|{1}\n".format(row1.address, ",".join([str(row2.port) for row2 in addresses])))

    with open("{0}/{1}".format(path, "urls.csv"), "w") as urls:
        for row in db.query(URL.url).filter(URL.domain == domain):
            urls.write("{0}\n".format(row.url))

    with open("{0}/{1}".format(path, "takeovers.csv"), "w") as takeovers:
        for row in db.query(Takeover).filter(Takeover.domain == domain).order_by(Takeover.subdomain):
            takeovers.write("{0}.{1}|{2}|{3}\n".format(row.subdomain, domain, row.provider, row.signature))

    for exported_file in listdir(path):
        if stat("{0}/{1}".format(path, exported_file)).st_size == 0:
            remove("{0}/{1}".format(path, exported_file))

    print("  \\__ {0}!\n".format(colored("Done", "cyan")))