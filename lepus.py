#!/usr/bin/env python3
"""Lepus - infrastructure reconnaissance, one database, no CSV plumbing."""

import asyncio
import importlib
import io
import pkgutil
import queue
import sys
import threading
from argparse import ArgumentParser, FileType
from time import time

from termcolor import colored

import collectors
import submodules.DirectoryBruteforcer
import submodules.Intelligence
import submodules.InterestingSubdomainDetector
import submodules.Markov
import submodules.Permutations
import submodules.PortScan
import submodules.ReverseLookups
import submodules.SensitiveFileScanner
import submodules.TakeOver
import submodules.TechnologyProfiler
import submodules.VulnerabilityScanner
import utilities.DatabaseHelpers
import utilities.MiscHelpers
import utilities.Reporting
import utilities.ScanHelpers

__version__ = version = "3.7.0"


class _ThreadLocalStdout:
    """Serialize concurrent collector output and prefix it with its source."""

    def __init__(self, original):
        self._original = original
        self._lock = threading.Lock()
        self._local = threading.local()

    def set_label(self, label):
        self._local.label = label
        self._local.at_line_start = True
        self._local.capture = io.StringIO()

    def clear_label(self):
        self._local.label = None
        self._local.capture = None

    def captured(self):
        capture = getattr(self._local, "capture", None)
        return capture.getvalue() if capture else ""

    def write(self, data):
        label = getattr(self._local, "label", None)
        capture = getattr(self._local, "capture", None)
        if capture is not None:
            capture.write(data)
        with self._lock:
            if not label:
                return self._original.write(data)
            for part in data.splitlines(keepends=True):
                if self._local.at_line_start and part and part != "\n":
                    self._original.write(colored(f"[{label}] ", "cyan"))
                self._original.write(part)
                self._local.at_line_start = part.endswith("\n") or part == ""
            self._original.flush()

    def flush(self):
        self._original.flush()

    def fileno(self):
        return self._original.fileno()

    def isatty(self):
        return self._original.isatty()


def _set_label(label):
    if isinstance(sys.stdout, _ThreadLocalStdout):
        sys.stdout.set_label(label)


def _clear_label():
    if isinstance(sys.stdout, _ThreadLocalStdout):
        sys.stdout.clear_label()


def printBanner():
    print(colored("         ______  _____           ______", "yellow"))
    print(colored(" |      |______ |_____) |     | (_____ ", "yellow"))
    print(colored(" |_____ |______ |       |_____| ______)", "yellow"))
    print(colored(f"                                v{version}", "cyan"))


def discover_collectors():
    modules = []
    for _, modname, ispkg in pkgutil.iter_modules(collectors.__path__):
        if modname.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"collectors.{modname}")
            if hasattr(module, "init"):
                modules.append(module)
        except Exception as exc:
            print(colored(f"  \\__ Failed to load collector {modname}: {exc}", "red"))
    return modules


_collector_stats = {}
_collector_lock = threading.Lock()


def _collector_status(count, error, output):
    """Turn a collector's own output into a summary status and short reason."""
    text = (output or "").lower()
    if error is not None:
        return "ERROR", str(error)
    if any(word in text for word in ("rate limit", "rate_limited", "429")):
        return "RATE", "rate limited"
    if any(word in text for word in (
        "no api key", "api key configured", "credentials configured", "not configured",
    )):
        return "SKIP", "credentials missing"
    if "timed out" in text:
        return "TIME", "timed out"
    if count:
        if any(word in text for word in ("stopped at", "error", "failed", "http 4", "http 5")):
            return "PARTIAL", "partial results"
        return "OK", ""
    if any(word in text for word in (
        "error", "failed", "http 4", "http 5", "invalid", "unavailable",
    )):
        lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
        return "ERROR", (lines[-1] if lines else "failed")[:60]
    return "EMPTY", "no results"


def _collector_worker(collector_mod, domain, result_queue):
    """Run one collector in a daemon thread; results go to a thread-safe queue."""
    name = collector_mod.__name__.split(".")[-1]
    _set_label(name)
    output = ""
    try:
        results = collector_mod.init(domain)
        values = list(results) if isinstance(results, (list, set, tuple)) else []
        if isinstance(sys.stdout, _ThreadLocalStdout):
            output = sys.stdout.captured()
        result_queue.put((name, values, None, output))
    except Exception as exc:
        print(colored(f"  \\__ error: {type(exc).__name__}", "red"))
        if isinstance(sys.stdout, _ThreadLocalStdout):
            output = sys.stdout.captured()
        result_queue.put((name, [], exc, output))
    finally:
        _clear_label()


def run_collectors_concurrent(domain, timeout, collector_modules=None):
    """Run collectors in parallel and stop waiting after `timeout` seconds.

    Threads are daemons: a hung collector can no longer keep the process alive
    after the deadline, which `Future.cancel()` on a thread pool never did.
    """
    global _collector_stats
    _collector_stats = {}

    modules = collector_modules if collector_modules is not None else discover_collectors()
    print(colored(
        f"  \\__ Running {len(modules)} collectors concurrently (timeout: {timeout}s)...",
        "cyan",
    ))

    result_queue = queue.Queue()
    threads = {}
    for module in modules:
        name = module.__name__.split(".")[-1]
        thread = threading.Thread(
            target=_collector_worker,
            args=(module, domain, result_queue),
            name=f"collector-{name}",
            daemon=True,
        )
        thread.start()
        threads[name] = thread

    deadline = time() + timeout
    all_subdomains = []
    while threads and time() < deadline:
        try:
            name, values, error, output = result_queue.get(timeout=max(0.01, deadline - time()))
        except queue.Empty:
            break
        if name not in threads:
            continue
        del threads[name]
        status, reason = _collector_status(len(values), error, output)
        with _collector_lock:
            _collector_stats[name] = {
                "count": len(values), "error": error,
                "status": status, "reason": reason,
            }
        if values:
            all_subdomains.extend(values)
        print(colored(f"    \\__ {name}: {status} ({len(threads)} remaining)", "cyan"))

    for name in threads:
        with _collector_lock:
            _collector_stats[name] = {
                "count": 0, "error": "timed out",
                "status": "TIME", "reason": f">{timeout}s",
            }

    print()
    if _collector_stats:
        print(colored("  \\__ Collector Summary:", "cyan"))
        tones = {
            "OK": "green", "PARTIAL": "yellow", "SKIP": "yellow", "EMPTY": "cyan",
            "RATE": "magenta", "TIME": "red", "ERROR": "red",
        }
        for name in sorted(_collector_stats):
            stats = _collector_stats[name]
            status = stats.get("status", "ERROR")
            detail = stats.get("reason") or str(stats.get("error") or "")
            status_text = colored(f"{status:<5}", tones[status])
            count_text = colored(f"{stats['count']:>5}", "yellow" if stats["count"] else "red")
            reason_text = colored(detail, tones[status]) if detail else ""
            print(f"      {status_text}  {name:<20} {count_text} subdomains  {reason_text}")
        print(colored(
            "  SKIP = needs credentials (config.ini) · RATE = API rate limit · "
            "TIME = exceeded --collector-timeout", "cyan",
        ))

    return all_subdomains


def print_tool_preflight():
    print(colored("\n[*]-External tool preflight:", "yellow"))
    for entry in utilities.MiscHelpers.tool_preflight():
        state = colored("available", "green") if entry["available"] else colored("missing", "red")
        print(f"  \\__ {entry['tool']:<10} {state:<10} enables {entry['feature']}")
    print(colored("  Built-in modules need no external tools.", "cyan"))


def print_dashboard(db, domain, scan_start, diff):
    """Compact end-of-run dashboard - the CLI counterpart of the HTML report."""
    counts = {
        "resolved": db.query(utilities.DatabaseHelpers.Resolution).filter(
            utilities.DatabaseHelpers.Resolution.domain == domain,
            utilities.DatabaseHelpers.Resolution.timestamp >= scan_start,
        ).count(),
        "ports": db.query(utilities.DatabaseHelpers.OpenPort).filter(
            utilities.DatabaseHelpers.OpenPort.domain == domain,
            utilities.DatabaseHelpers.OpenPort.timestamp >= scan_start,
        ).count(),
        "takeovers": db.query(utilities.DatabaseHelpers.Takeover).filter(
            utilities.DatabaseHelpers.Takeover.domain == domain,
            utilities.DatabaseHelpers.Takeover.timestamp >= scan_start,
        ).count(),
        "vulnerabilities": db.query(utilities.DatabaseHelpers.Vulnerability).filter(
            utilities.DatabaseHelpers.Vulnerability.domain == domain,
            utilities.DatabaseHelpers.Vulnerability.timestamp >= scan_start,
        ).count(),
    }
    risk = "CRITICAL" if counts["takeovers"] or counts["vulnerabilities"] else (
        "ELEVATED" if counts["ports"] else "LOW"
    )
    risk_color = "red" if risk == "CRITICAL" else ("yellow" if risk == "ELEVATED" else "green")
    print(colored(f"\n┌─ Scan summary — {domain}", "yellow"))
    print(colored(f"│ Risk posture: {risk}", risk_color))
    print(colored(
        f"│ Resolved {counts['resolved']}   Ports {counts['ports']}   "
        f"Takeovers {counts['takeovers']}   Vulns {counts['vulnerabilities']}",
        "cyan",
    ))
    print(colored(f"│ Changes: {len(diff['lines'])}   Reports: findings/{domain}/", "cyan"))
    print(colored("└────────────────────────────────────────", "yellow"))


def build_parser():
    parser = ArgumentParser(prog="lepus.py", description="Infrastructure OSINT")
    parser.add_argument("domain", help="domain to search (bare domain, e.g. example.com)")
    parser.add_argument("-w", "--wordlist", dest="wordlist", type=FileType("r"), help="wordlist with subdomains")
    parser.add_argument("-hw", "--hide-wildcards", action="store_true", dest="hideWildcards", help="hide wildcard resolutions", default=False)
    parser.add_argument("-t", "--threads", dest="threads", type=int, help="number of threads [default: 200]", default=200)
    parser.add_argument("-nc", "--no-collectors", action="store_true", dest="noCollectors", help="skip passive subdomain enumeration", default=False)
    parser.add_argument("--collector-timeout", dest="collector_timeout", type=int, help="max seconds to wait for collectors [default: 300]", default=300)
    parser.add_argument("-zt", "--zone-transfer", action="store_true", dest="zoneTransfer", help="attempt a zone transfer", default=False)
    parser.add_argument("--permutate", action="store_true", dest="permutate", help="generate permutations of known subdomains", default=False)
    parser.add_argument("-pw", "--permutation-wordlist", dest="permutation_wordlist", type=FileType("r"), default=None, help="wordlist for permutations [default: lists/words.txt]")
    parser.add_argument("--reverse", action="store_true", dest="reverse", help="reverse DNS on resolved public IPs", default=False)
    parser.add_argument("-ripe", "--ripe", action="store_true", dest="ripe", help="query RIPE for network ranges", default=False)
    parser.add_argument("-r", "--ranges", dest="ranges", help="comma-separated CIDRs for reverse lookups", default=None)
    parser.add_argument("-or", "--only-ranges", action="store_true", dest="only_ranges", help="use only -r/-ripe ranges", default=False)
    parser.add_argument("--portscan", action="store_true", dest="portscan", help="scan resolved IPs for open ports", default=False)
    parser.add_argument("-p", "--ports", dest="ports", help="ports set (small|medium|large|huge|comma list)")
    parser.add_argument("--takeover", action="store_true", dest="takeover", help="check for subdomain takeovers", default=False)
    parser.add_argument("--tech-profile", action="store_true", dest="tech_profile", help="fingerprint technologies", default=False)
    parser.add_argument("--vuln-scan", action="store_true", dest="vuln_scan", help="run Nuclei against resolved hosts", default=False)
    parser.add_argument("--nuclei-timeout", dest="nuclei_timeout", type=int, help="Nuclei timeout in seconds [default: 600]", default=600)
    parser.add_argument("--interesting", action="store_true", dest="interesting", help="flag interesting subdomains", default=False)
    parser.add_argument("--sensitive-scan", action="store_true", dest="sensitive_scan", help="scan for exposed sensitive files", default=False)
    parser.add_argument("--dir-brute", action="store_true", dest="dir_brute", help="content discovery with ffuf", default=False)
    parser.add_argument("--intelligence", action="store_true", dest="intelligence", help="correlate findings with CISA KEV", default=False)
    parser.add_argument("--markovify", action="store_true", dest="markovify", help="generate candidates with Markov chains", default=False)
    parser.add_argument("-ms", "--markov-state", dest="markov_state", type=int, default=3, help="Markov state size [default: 3]")
    parser.add_argument("-ml", "--markov-length", dest="markov_length", type=int, default=5, help="max Markov substitution length [default: 5]")
    parser.add_argument("-mq", "--markov-quantity", dest="markov_quantity", type=int, default=5, help="max candidates per length [default: 5]")
    parser.add_argument("-f", "--flush", action="store_true", dest="doFlush", help="purge this domain from the database and exit", default=False)
    parser.add_argument("--json-report", action="store_true", dest="json_report", help="write a JSON report", default=False)
    parser.add_argument("--html-report", action="store_true", dest="html_report", help="write an HTML report", default=False)
    parser.add_argument("--diff", action="store_true", dest="diff", help="show changes since the previous scan", default=False)
    parser.add_argument("--tools-check", action="store_true", dest="tools_check", help="list external tools and exit", default=False)
    parser.add_argument("--telegram-token", dest="telegram_token", help="Telegram bot token (or LEPUS_TELEGRAM_TOKEN)")
    parser.add_argument("--telegram-chat", dest="telegram_chat_id", help="Telegram chat ID (or LEPUS_TELEGRAM_CHAT)")
    parser.add_argument("--slack-token", dest="slack_token", help="Slack bot token (or LEPUS_SLACK_TOKEN)")
    parser.add_argument("--slack-channel", dest="slack_channel", help="Slack channel (or LEPUS_SLACK_CHANNEL)")
    parser.add_argument("--no-notify", action="store_true", dest="no_notify", help="suppress end-of-scan notifications", default=False)
    parser.add_argument("-v", "--version", action="version", version=f"Lepus v{version}")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not utilities.MiscHelpers.checkArgumentValidity(parser, args):
        return 1

    printBanner()
    if args.tools_check:
        print_tool_preflight()
        return 0

    original_stdout = sys.stdout
    sys.stdout = _ThreadLocalStdout(original_stdout)
    old_resolved = []
    db = utilities.DatabaseHelpers.init()

    try:
        if args.doFlush:
            utilities.MiscHelpers.purgeOldFindings(db, args.domain)
            print(colored(f"\n[*]-Flushed {args.domain} from the database", "yellow"))
            return 0

        print(colored(f"\n[*]-Running against: {args.domain}", "yellow"))
        old_resolved, old_unresolved, old_takeovers = utilities.MiscHelpers.loadOldFindings(db, args.domain)
        utilities.MiscHelpers.purgeOldFindings(db, args.domain)
        scan_start = int(time())

        utilities.ScanHelpers.retrieveDNSRecords(db, args.domain)

        zt_subdomains = (
            utilities.ScanHelpers.zoneTransfer(db, args.domain) if args.zoneTransfer else None
        )
        collector_subdomains = None
        if not args.noCollectors:
            print()
            collector_subdomains = run_collectors_concurrent(
                args.domain, args.collector_timeout
            )
            print(colored(
                f"  \\__ Total unique subdomains from collectors: {len(set(collector_subdomains))}",
                "green",
            ))

        wordlist_subdomains = (
            utilities.MiscHelpers.loadWordlist(args.domain, args.wordlist)
            if args.wordlist else None
        )
        findings = utilities.MiscHelpers.cleanupFindings(
            args.domain, old_resolved, old_unresolved,
            zt_subdomains, collector_subdomains, wordlist_subdomains,
        )
        del zt_subdomains, collector_subdomains, wordlist_subdomains

        if findings:
            if len(findings) > 20000:
                print(colored(f"\n[!] WARNING: {len(findings)} candidate hostnames collected. This run will take a long time.", "red"))
                print(colored("    Diagnose a noisy source by re-running with -nc / --no-collectors.", "red"))

            utilities.ScanHelpers.identifyWildcards(db, findings, args.domain, args.threads)
            utilities.ScanHelpers.massResolve(db, findings, args.domain, args.hideWildcards, args.threads)
            del findings

            if args.permutate:
                submodules.Permutations.init(db, args.domain, args.permutation_wordlist or "lists/words.txt", args.hideWildcards, args.threads)
            if args.reverse:
                submodules.ReverseLookups.init(db, args.domain, args.ripe, args.ranges, args.only_ranges, args.threads)
            if args.markovify:
                submodules.Markov.init(db, args.domain, args.markov_state, args.markov_length, args.markov_quantity, args.hideWildcards, args.threads)

            utilities.ScanHelpers.massRDAP(db, args.domain, args.threads)

            if args.portscan:
                submodules.PortScan.init(db, args.domain, args.ports, args.threads)
            if args.takeover:
                submodules.TakeOver.init(db, args.domain, old_takeovers, args.threads)
            if args.tech_profile:
                submodules.TechnologyProfiler.init(db, args.domain, args.threads)
            if args.vuln_scan:
                submodules.VulnerabilityScanner.init(db, args.domain, args.nuclei_timeout)
            if args.interesting:
                submodules.InterestingSubdomainDetector.init(db, args.domain)
            if args.sensitive_scan:
                asyncio.run(submodules.SensitiveFileScanner.init(db, args.domain))
            if args.dir_brute:
                submodules.DirectoryBruteforcer.init(db, args.domain)
            if args.intelligence:
                submodules.Intelligence.init(db, args.domain)

            if args.json_report:
                utilities.Reporting.generate_json_report(db, args.domain)
            if args.html_report:
                utilities.Reporting.generate_html_report(db, args.domain)

        utilities.MiscHelpers.exportFindings(db, args.domain, old_resolved, False)

        diff = utilities.MiscHelpers.compute_scan_diff(db, args.domain, scan_start)
        print_dashboard(db, args.domain, scan_start, diff)

        if args.diff:
            print(colored("\n[*]-Scan Changes Since Last Run:", "yellow"))
            for line in diff["lines"]:
                color = "green" if line.strip().startswith("+") else (
                    "red" if line.strip().startswith("-") else "cyan"
                )
                print(colored(line, color))

        credentials = utilities.MiscHelpers.get_notification_credentials(args)
        configured = any(credentials.values())
        if configured and not args.no_notify:
            if diff["new_takeovers"]:
                alert = f"Lepus alert: new potential takeovers for {args.domain}\n" + "\n".join(diff["new_takeovers"])
                utilities.MiscHelpers.send_notification(args, alert)
            summary = utilities.MiscHelpers.build_scan_summary(db, args.domain, scan_start, diff)
            utilities.MiscHelpers.send_notification(args, summary)
        return 0

    except KeyboardInterrupt:
        print(colored("\n[*]-Interrupted! Exporting what has been found so far...", "red"))
        utilities.MiscHelpers.exportFindings(db, args.domain, old_resolved, True)
        return 130
    except Exception as exc:
        print(colored(f"\n[!]-Scan failed: {type(exc).__name__}: {exc}", "red"))
        return 1
    finally:
        sys.stdout = original_stdout


if __name__ == "__main__":
    sys.exit(main())
