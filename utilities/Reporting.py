"""Reports: versioned JSON and a self-contained, interactive HTML dashboard.

Everything interpolated into HTML is escaped. The HTML has no external assets,
so it works offline and can be shared as a single file.
"""

import html
import json
import os
from collections import Counter
from datetime import datetime, timezone

from termcolor import colored

import utilities.DatabaseHelpers

SCHEMA_VERSION = "1.0"
TOOL_VERSION = "3.7.0"


def _esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def _link(url, label=None):
    text = _esc(label if label is not None else url)
    safe = _esc(url)
    if str(url).startswith(("http://", "https://")):
        return f'<a href="{safe}" target="_blank" rel="noopener noreferrer">{text}</a>'
    return text


def _chip(text, tone="neutral"):
    return f'<span class="chip chip-{tone}">{_esc(text)}</span>'


def _table(headers, rows, searchable=True):
    if not rows:
        return '<p class="empty">Nothing recorded for this section.</p>'
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    body = "".join(
        '<tr data-search="{}">{}</tr>'.format(
            _esc(" ".join(str(cell) for cell in row)).lower().replace('"', "&quot;"),
            "".join(f"<td>{cell}</td>" for cell in row),
        )
        for row in rows
    )
    attr = ' data-table' if searchable else ""
    return f'<div class="table-wrap"><table{attr}><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _section(identifier, title, subtitle, body, count=None):
    badge = f'<span class="section-count">{_esc(count)}</span>' if count is not None else ""
    return (
        f'<section class="panel" id="{identifier}">'
        f'<div class="panel-head"><div><h2>{_esc(title)}</h2>'
        f'<p class="subtitle">{_esc(subtitle)}</p></div>{badge}</div>{body}</section>'
    )


def _risk_assessment(findings):
    vulns = findings.get("vulnerabilities", [])
    critical = sum(1 for v in vulns if (v.get("severity") or "").lower() == "critical")
    high = sum(1 for v in vulns if (v.get("severity") or "").lower() == "high")
    kev = sum(1 for v in vulns if v.get("cve"))
    takeovers = len(findings.get("takeovers", []))
    score = min(100, critical * 25 + high * 12 + kev * 30 + takeovers * 30)
    if score >= 70 or critical or kev or takeovers:
        label, tone, advice = "CRITICAL", "red", "Escalate actively exploited and takeover findings first."
    elif score >= 35 or high:
        label, tone, advice = "ELEVATED", "amber", "Review high-severity vulnerabilities and exposed services."
    elif score > 0:
        label, tone, advice = "WATCH", "blue", "No high-impact correlations; keep monitoring for drift."
    else:
        label, tone, advice = "LOW", "green", "No high-impact findings in the data collected."
    return score, label, tone, advice


STYLE = """
:root {
  --bg:#0a0e17; --panel:#111827; --panel-2:#0f1626; --line:#22304a;
  --text:#e6edf7; --muted:#93a4bf; --cyan:#5eead4; --blue:#60a5fa;
  --amber:#fbbf24; --red:#fb7185; --green:#34d399; --violet:#a78bfa;
  --radius:14px; --shadow:0 16px 40px rgba(0,0,0,.35);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth; scroll-padding-top:88px}
body{margin:0; background:
  radial-gradient(1100px 600px at 85% -10%,rgba(96,165,250,.10),transparent 60%),
  radial-gradient(800px 500px at -10% 20%,rgba(94,234,212,.07),transparent 55%),
  var(--bg); color:var(--text);
  font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Inter,sans-serif;
}
a{color:var(--blue);text-decoration:none}
a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}
.skip{position:absolute;left:-9999px}.skip:focus{left:12px;top:12px;background:var(--panel);padding:8px 12px;z-index:99}
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:18px;
  padding:14px 28px;background:rgba(10,14,23,.86);backdrop-filter:blur(14px);
  border-bottom:1px solid var(--line)}
.brand{font-weight:800;letter-spacing:.14em;color:var(--cyan);font-size:13px}
.brand small{color:var(--muted);font-weight:500;letter-spacing:0;margin-left:8px}
.topbar .spacer{flex:1}
.topbar nav a{margin-left:18px;color:var(--muted);font-size:13px}
.topbar nav a:hover{color:var(--cyan);text-decoration:none}
.wrap{max-width:1380px;margin:0 auto;padding:28px;display:grid;grid-template-columns:212px minmax(0,1fr);gap:28px}
aside{position:sticky;top:88px;align-self:start;background:var(--panel-2);border:1px solid var(--line);
  border-radius:var(--radius);padding:18px}
aside h3{margin:0 0 12px;font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--muted)}
aside a{display:flex;justify-content:space-between;gap:10px;padding:7px 9px;border-radius:8px;
  color:var(--muted);font-size:13px}
aside a:hover,aside a.active{background:rgba(94,234,212,.09);color:var(--cyan);text-decoration:none}
aside .dot{color:var(--muted);font-variant-numeric:tabular-nums}
main{min-width:0}
.hero{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:var(--radius);
  padding:28px;background:linear-gradient(135deg,rgba(96,165,250,.13),rgba(94,234,212,.05) 55%,transparent),var(--panel);
  box-shadow:var(--shadow)}
.hero:after{content:"";position:absolute;width:260px;height:260px;right:-80px;top:-120px;border-radius:50%;
  background:radial-gradient(circle,rgba(94,234,212,.16),transparent 70%);pointer-events:none}
.eyebrow{font-size:11px;letter-spacing:.2em;text-transform:uppercase;color:var(--muted)}
h1{margin:8px 0 4px;font-size:30px;line-height:1.2;word-break:break-word}
.hero p{margin:4px 0 0;color:var(--muted)}
.riskline{display:flex;align-items:center;gap:16px;margin-top:22px;flex-wrap:wrap}
.risk-badge{font-size:13px;font-weight:800;letter-spacing:.1em;padding:8px 14px;border-radius:999px;border:1px solid currentColor}
.risk-meter{height:8px;width:260px;max-width:100%;border-radius:99px;background:#1c2740;overflow:hidden}
.risk-meter i{display:block;height:100%;border-radius:99px;transition:width .6s ease}
.risk-advice{color:var(--muted);font-size:13px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:14px;margin:22px 0}
.stat{background:var(--panel-2);border:1px solid var(--line);border-radius:12px;padding:16px;position:relative;overflow:hidden}
.stat:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--accent,var(--blue))}
.stat b{display:block;font-size:28px;line-height:1.1;font-variant-numeric:tabular-nums}
.stat span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
.toolbar{display:flex;align-items:center;gap:12px;margin:0 0 20px;flex-wrap:wrap}
.toolbar input{flex:1;min-width:240px;background:var(--panel-2);border:1px solid var(--line);color:var(--text);
  border-radius:10px;padding:11px 14px;font:inherit}
.toolbar input::placeholder{color:#6b7c99}
.hint{color:var(--muted);font-size:12px}
kbd{background:#1c2740;border:1px solid var(--line);border-radius:4px;padding:1px 5px;font-size:11px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);
  padding:22px;margin-bottom:18px;box-shadow:var(--shadow)}
.panel-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;margin-bottom:14px}
h2{margin:0;font-size:18px;letter-spacing:.01em}
.subtitle{margin:2px 0 0;color:var(--muted);font-size:12px}
.section-count{font-size:12px;font-variant-numeric:tabular-nums;background:#1c2740;color:var(--cyan);
  border-radius:99px;padding:3px 10px}
.table-wrap{overflow:auto;max-height:460px;border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}
th{position:sticky;top:0;background:#0d1524;color:var(--muted);text-align:left;
  font-size:11px;text-transform:uppercase;letter-spacing:.08em;padding:10px 12px;border-bottom:1px solid var(--line)}
td{padding:10px 12px;border-bottom:1px solid rgba(34,48,74,.6);vertical-align:top;word-break:break-word}
tbody tr:hover{background:rgba(96,165,250,.05)}
tbody tr:last-child td{border-bottom:0}
td.mono,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;
  border:1px solid currentColor;white-space:nowrap}
.chip-red{color:var(--red);background:rgba(251,113,133,.10)}
.chip-amber{color:var(--amber);background:rgba(251,191,36,.10)}
.chip-green{color:var(--green);background:rgba(52,211,153,.10)}
.chip-blue{color:var(--blue);background:rgba(96,165,250,.10)}
.chip-neutral{color:var(--muted);background:rgba(147,164,191,.08)}
.bars{display:grid;gap:9px}
.bar-row{display:grid;grid-template-columns:170px 1fr 46px;gap:12px;align-items:center;font-size:12px}
.bar-track{height:9px;background:#1c2740;border-radius:99px;overflow:hidden}
.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,var(--cyan),var(--blue))}
.bar-row span:last-child{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.finding-card{background:var(--panel-2);border:1px solid var(--line);border-left:3px solid var(--red);
  border-radius:10px;padding:14px}
.finding-card strong{display:block;margin-bottom:6px}
.finding-card p{margin:3px 0;color:var(--muted);font-size:12px}
.empty{color:var(--muted);font-style:italic;margin:6px 0}
details{border:1px solid var(--line);border-radius:10px;padding:10px 14px;background:var(--panel-2)}
summary{cursor:pointer;color:var(--cyan);font-weight:600}
details ul{columns:3;column-gap:24px;padding-left:18px;margin:12px 0 4px;font-size:12px;color:var(--muted)}
footer{color:var(--muted);font-size:12px;text-align:center;padding:18px 0 40px}
.hidden{display:none!important}
@media(max-width:900px){.wrap{grid-template-columns:1fr;padding:18px}aside{position:static;order:2}
  .topbar{padding:12px 18px}.topbar nav{display:none}}
@media print{body{background:#fff;color:#111}.topbar,aside,.toolbar{display:none}.wrap{display:block}
  .panel,.hero{box-shadow:none;border-color:#ddd;break-inside:avoid}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
"""

SCRIPT = """
(function(){
  const input = document.getElementById('filter');
  const rows = Array.from(document.querySelectorAll('[data-table] tbody tr'));
  const count = document.getElementById('match-count');
  function apply(){
    const q = (input.value || '').trim().toLowerCase();
    let shown = 0;
    rows.forEach(function(row){
      const hit = !q || (row.dataset.search || '').indexOf(q) !== -1;
      row.classList.toggle('hidden', !hit);
      if (hit) shown++;
    });
    if (count) count.textContent = q ? shown + ' matching rows' : rows.length + ' rows';
  }
  input.addEventListener('input', apply);
  document.addEventListener('keydown', function(e){
    if (e.key === '/' && document.activeElement !== input) {
      e.preventDefault(); input.focus();
    }
    if (e.key === 'Escape' && document.activeElement === input) {
      input.value = ''; apply(); input.blur();
    }
  });
  const links = Array.from(document.querySelectorAll('aside a'));
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(function(entries){
      entries.forEach(function(entry){
        if (!entry.isIntersecting) return;
        links.forEach(function(a){ a.classList.toggle('active', a.getAttribute('href') === '#' + entry.target.id); });
      });
    }, {rootMargin:'-20% 0px -70% 0px'});
    document.querySelectorAll('main section[id]').forEach(function(s){ observer.observe(s); });
  }
})();
"""


def generate_json_report(db, domain):
    print(colored("[*]-Generating JSON report...", "yellow"))
    try:
        findings = utilities.DatabaseHelpers.getAllFindings(db, domain)
    except Exception as exc:
        print(colored(f"  \\__ Error retrieving findings: {type(exc).__name__}", "red"))
        return

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool": "Lepus",
        "tool_version": TOOL_VERSION,
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {key: len(value) for key, value in findings.items()},
        "findings": findings,
    }
    path = os.path.join("findings", domain)
    os.makedirs(path, exist_ok=True)
    report_path = os.path.join(path, f"{domain}.json")
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, default=str)
    print(colored(f"  \\__ JSON report saved to {report_path}", "green"))


def generate_html_report(db, domain):
    print(colored("\n[*]-Generating HTML report...", "yellow"))
    try:
        findings = utilities.DatabaseHelpers.getAllFindings(db, domain)
    except Exception as exc:
        print(colored(f"  \\__ Error retrieving findings: {type(exc).__name__}", "red"))
        return

    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    score, risk, tone, advice = _risk_assessment(findings)
    counts = {key: len(value) for key, value in findings.items()}
    risk_colors = {
        "red": "var(--red)", "amber": "var(--amber)",
        "blue": "var(--blue)", "green": "var(--green)",
    }
    accent = risk_colors[tone]
    findings_dir = os.path.join("findings", domain)
    os.makedirs(findings_dir, exist_ok=True)
    threat_name = f"{domain}_Threat_Report.md"
    threat_link = (
        f'<a href="{_esc(threat_name)}">Threat report (Markdown)</a>'
        if os.path.exists(os.path.join(findings_dir, threat_name)) else ""
    )

    out = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Lepus report — {_esc(domain)}</title>",
        "<style>", STYLE, "</style></head><body>",
        '<a class="skip" href="#main">Skip to findings</a>',
        '<header class="topbar"><div class="brand">LEPUS<small>recon report</small></div>',
        f'<div class="spacer"></div><nav><a href="{_esc(domain)}.json">JSON</a>{threat_link}</nav></header>',
        '<div class="wrap"><aside><h3>Findings</h3>',
    ]

    nav = [
        ("overview", "Overview", None),
        ("vulnerabilities", "Vulnerabilities", counts["vulnerabilities"]),
        ("takeovers", "Takeovers", counts["takeovers"]),
        ("resolved", "Resolved hosts", counts["resolved_subdomains"]),
        ("ports", "Open ports", counts["open_ports"]),
        ("technologies", "Technologies", counts["technologies"]),
        ("sensitive", "Sensitive files", counts["sensitive_files"]),
        ("networks", "Networks &amp; ASNs", counts["networks"] + counts["asns"]),
        ("urls", "URLs", counts["urls"]),
        ("unresolved", "Unresolved", counts["unresolved_subdomains"]),
    ]
    for anchor, label, count in nav:
        badge = f'<span class="dot">{count}</span>' if count is not None else ""
        out.append(f'<a href="#{anchor}">{label}{badge}</a>')
    out.append("</aside><main id='main'>")

    out.append(
        '<section class="hero" id="overview">'
        '<div class="eyebrow">Reconnaissance overview</div>'
        f"<h1>{_esc(domain)}</h1>"
        f"<p>Generated {_esc(generated)} · Lepus v{TOOL_VERSION} · schema {SCHEMA_VERSION}</p>"
        '<div class="riskline">'
        f'<span class="risk-badge" style="color:{accent}">Risk {_esc(risk)} · {score}/100</span>'
        f'<span class="risk-meter"><i style="width:{score}%;background:{accent}"></i></span>'
        f'<span class="risk-advice">{_esc(advice)}</span>'
        "</div></section>"
    )

    stat_cards = [
        ("Resolved hosts", counts["resolved_subdomains"], "var(--cyan)"),
        ("Open ports", counts["open_ports"], "var(--blue)"),
        ("Vulnerabilities", counts["vulnerabilities"], "var(--red)"),
        ("Takeovers", counts["takeovers"], "var(--amber)"),
        ("Technologies", counts["technologies"], "var(--violet)"),
        ("Sensitive files", counts["sensitive_files"], "var(--amber)"),
        ("ASNs", counts["asns"], "var(--blue)"),
        ("Networks", counts["networks"], "var(--green)"),
    ]
    out.append('<div class="stats">')
    for label, value, color in stat_cards:
        out.append(
            f'<div class="stat" style="--accent:{color}"><b>{value}</b><span>{_esc(label)}</span></div>'
        )
    out.append("</div>")

    out.append(
        '<div class="toolbar"><input id="filter" type="search" '
        'placeholder="Filter every table — host, port, CVE, technology…" '
        'aria-label="Filter findings"><span class="hint" id="match-count"></span>'
        '<span class="hint"><kbd>/</kbd> to focus · <kbd>Esc</kbd> to clear</span></div>'
    )

    vuln_rows = [
        (
            _chip(v.get("severity", "unknown"), "red" if v.get("severity") in ("critical", "high") else "amber"),
            _esc(v.get("subdomain")),
            _esc(v.get("template_id") or "—"),
            _chip(v.get("cve"), "red") if v.get("cve") else _esc("—"),
            _link(v.get("url", "")),
        )
        for v in sorted(
            findings["vulnerabilities"],
            key=lambda v: {"critical": 0, "high": 1, "medium": 2}.get(
                (v.get("severity") or "").lower(), 3
            ),
        )
    ]
    out.append(_section(
        "vulnerabilities", "Vulnerabilities",
        "Nuclei findings stored in the database, highest severity first.",
        _table(["Severity", "Host", "Template", "CVE", "Matched URL"], vuln_rows),
        counts["vulnerabilities"],
    ))

    takeover_rows = [
        (
            _esc(t["subdomain"]), _esc(t["provider"]), _esc(t["signature"]),
        )
        for t in findings["takeovers"]
    ]
    out.append(_section(
        "takeovers", "Potential takeovers",
        "Dangling DNS records matching a known provider signature.",
        _table(["Host", "Provider", "Signature"], takeover_rows),
        counts["takeovers"],
    ))

    resolved_rows = [
        (
            _esc(r["subdomain"]), f'<span class="mono">{_esc(r["address"])}</span>',
            _chip("wildcard", "amber") if r["isWildcard"] else _chip("resolved", "green"),
            _esc(r["source"]),
        )
        for r in findings["resolved_subdomains"]
    ]
    out.append(_section(
        "resolved", "Resolved hosts",
        "Each address and the source that discovered it.",
        _table(["Host", "Address", "Type", "Source"], resolved_rows),
        counts["resolved_subdomains"],
    ))

    port_rows = [
        (
            f'<span class="mono">{_esc(p["address"])}</span>',
            f'<span class="mono">{_esc(p["port"])}</span>',
            _chip("TLS", "green") if p["isSSL"] else _chip("plain", "neutral"),
        )
        for p in findings["open_ports"]
    ]
    out.append(_section(
        "ports", "Open ports", "Ports observed on resolved addresses.",
        _table(["Address", "Port", "Transport"], port_rows), counts["open_ports"],
    ))

    tech_counts = Counter(t["technology"] for t in findings["technologies"])
    top_tech = tech_counts.most_common(12)
    if top_tech:
        maximum = max(count for _, count in top_tech)
        bars = "".join(
            f'<div class="bar-row"><span>{_esc(name)}</span>'
            f'<span class="bar-track"><i class="bar-fill" style="display:block;width:{int(100 * count / maximum)}%"></i></span>'
            f"<span>{count}</span></div>"
            for name, count in top_tech
        )
        tech_body = (
            '<div class="bars">' + bars + "</div>"
            + _table(["Host", "Technology"], [
                (_esc(t["subdomain"]), _esc(t["technology"]))
                for t in findings["technologies"]
            ])
        )
    else:
        tech_body = '<p class="empty">No technologies identified.</p>'
    out.append(_section(
        "technologies", "Technology fingerprint",
        "Top technologies by host count, with the raw inventory below.",
        tech_body, counts["technologies"],
    ))

    sensitive_rows = [
        (_esc(s["subdomain"]), _link(s["url"])) for s in findings["sensitive_files"]
    ]
    out.append(_section(
        "sensitive", "Sensitive files",
        "Exposed configuration, backup and credential-looking paths.",
        _table(["Host", "URL"], sensitive_rows), counts["sensitive_files"],
    ))

    network_rows = [
        (_esc(n["cidr"]), _esc(n["identifier"]), _esc(n["country"]))
        for n in findings["networks"]
    ]
    asn_rows = [
        (_esc(a["id"]), _esc(a["prefix"]), _esc(a["description"]))
        for a in findings["asns"]
    ]
    out.append(_section(
        "networks", "Networks &amp; autonomous systems",
        "RDAP-derived ownership data for resolved public addresses.",
        _table(["CIDR", "Identifier", "Country"], network_rows)
        + _table(["ASN", "Prefix", "Description"], asn_rows),
        counts["networks"] + counts["asns"],
    ))

    url_rows = [(_link(u["url"]), _esc(u.get("domain", ""))) for u in findings["urls"]]
    out.append(_section(
        "urls", "Generated URLs", "Ready-to-visit URLs from port scan results.",
        _table(["URL", "Domain"], url_rows), counts["urls"],
    ))

    unresolved = findings["unresolved_subdomains"]
    unresolved_body = (
        f"<details><summary>{len(unresolved)} hostnames</summary><ul>"
        + "".join(f"<li>{_esc(u['subdomain'])}</li>" for u in unresolved)
        + "</ul></details>"
        if unresolved else '<p class="empty">No unresolved hostnames recorded.</p>'
    )
    out.append(_section(
        "unresolved", "Unresolved hostnames",
        "Discovered names that did not resolve during this run.",
        unresolved_body, counts["unresolved_subdomains"],
    ))

    out.extend([
        f'<footer>Lepus v{TOOL_VERSION} · generated {_esc(generated)} · '
        'single-file report, safe to share offline</footer>',
        "</main></div><script>", SCRIPT, "</script></body></html>",
    ])

    report_path = os.path.join(findings_dir, f"{domain}.html")
    with open(report_path, "w", encoding="utf-8") as handle:
        handle.write("".join(out))
    print(colored(f"  \\__ HTML report saved to {report_path}", "green"))
    return report_path
