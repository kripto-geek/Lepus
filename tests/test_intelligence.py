from pathlib import Path

from submodules import Intelligence
from utilities.DatabaseHelpers import (
    Resolution,
    SensitiveFile,
    Takeover,
    Technology,
    Vulnerability,
)


def test_intelligence_uses_db_not_csv(db, monkeypatch):
    db.add(Resolution(
        domain="example.com", subdomain="admin", address="1.2.3.4",
        isWildcard=False, source="Collectors", timestamp=100,
    ))
    db.add(Vulnerability(
        domain="example.com", subdomain="admin",
        url="https://admin.example.com/config", timestamp=100,
        severity="critical", template_id="known-exploit", cve="CVE-2020-0001",
    ))
    db.add(Technology(
        domain="example.com", subdomain="admin", technology="Jenkins", timestamp=100,
    ))
    db.add(SensitiveFile(
        domain="example.com", subdomain="admin",
        url="https://admin.example.com/.aws/credentials", timestamp=100,
    ))
    db.add(Takeover(
        domain="example.com", subdomain="ghost", provider="Heroku",
        signature="No such app", timestamp=100,
    ))
    db.commit()

    monkeypatch.setattr(Intelligence, "get_kev_data", lambda: {
        "vulnerabilities": [{"cveID": "CVE-2020-0001"}]
    })
    report_path = Intelligence.init(db, "example.com")
    report = Path(report_path).read_text()

    assert "CRITICAL FINDINGS" in report
    assert "ACTIVELY EXPLOITED (CISA KEV)" in report
    assert "Potential subdomain takeover" in report
    assert "## Module coverage" in report
    assert not Path("interesting_subdomains.csv").exists()  # no CSV plumbing needed


def test_no_findings_still_writes_a_report(db, monkeypatch):
    monkeypatch.setattr(Intelligence, "get_kev_data", lambda: None)
    path = Intelligence.init(db, "example.com")
    assert "No High-Impact Findings" in Path(path).read_text()
