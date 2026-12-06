import json
from pathlib import Path

from utilities.DatabaseHelpers import URL, Network, Technology, Vulnerability
from utilities.Reporting import generate_html_report, generate_json_report


def _seed(db):
    db.add(Vulnerability(
        domain="example.com", subdomain="admin",
        url="https://admin.example.com/<script>alert(1)</script>",
        timestamp=100, severity="critical", template_id="xss-test", cve="CVE-2020-0001",
    ))
    db.add(Technology(domain="example.com", subdomain="www", technology="Nginx", timestamp=100))
    db.add(Network(domain="example.com", cidr="1.2.3.0/24", identifier="ACME", country="US", timestamp=100))
    db.add(URL(domain="example.com", url="https://www.example.com/", timestamp=100))
    db.commit()


def test_json_report_is_versioned_and_complete(db):
    _seed(db)
    generate_json_report(db, "example.com")
    payload = json.loads(Path("findings/example.com/example.com.json").read_text())
    assert payload["schema_version"] == "1.0"
    assert payload["tool_version"] == "3.7.0"
    assert payload["summary"]["vulnerabilities"] == 1
    assert payload["findings"]["vulnerabilities"][0]["cve"] == "CVE-2020-0001"


def test_html_report_escapes_values_and_renders_all_sections(db):
    _seed(db)
    generate_html_report(db, "example.com")
    html_text = Path("findings/example.com/example.com.html").read_text()

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "<script>alert(1)</script>" not in html_text
    for section in (
        'id="overview"', 'id="vulnerabilities"', 'id="takeovers"',
        'id="resolved"', 'id="ports"', 'id="technologies"',
        'id="sensitive"', 'id="networks"', 'id="urls"', 'id="unresolved"',
    ):
        assert section in html_text
    assert "CVE-2020-0001" in html_text
    assert "1.2.3.0/24" in html_text
    assert "src=\"http" not in html_text  # no external assets
