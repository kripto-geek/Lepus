import json
import subprocess
from pathlib import Path

from submodules import VulnerabilityScanner
from utilities.DatabaseHelpers import Resolution, Vulnerability


def test_nuclei_findings_are_persisted(db, monkeypatch):
    db.add(Resolution(
        domain="example.com", subdomain="admin", address="1.2.3.4",
        isWildcard=False, source="Collectors", timestamp=100,
    ))
    db.commit()

    def fake_run(command, **kwargs):
        output = Path(command[command.index("-o") + 1])
        result = {
            "template-id": "http-vuln-check",
            "host": "https://admin.example.com",
            "matched-at": "https://admin.example.com/config",
            "info": {"severity": "high", "cve-id": "CVE-2024-0001"},
        }
        output.write_text(json.dumps(result) + "\n")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(VulnerabilityScanner.subprocess, "run", fake_run)
    findings = VulnerabilityScanner.init(
        db, "example.com", timeout=5, nuclei_path="/fake/nuclei"
    )

    assert len(findings) == 1
    row = db.query(Vulnerability).filter(Vulnerability.domain == "example.com").one()
    assert row.severity == "high"
    assert row.cve == "CVE-2024-0001"
    assert row.subdomain == "admin"
    assert (Path("findings/example.com/vulnerabilities.csv")).exists()
    assert not list(Path("findings/example.com").glob(".nuclei_*"))


def test_missing_nuclei_skips_cleanly(db, monkeypatch):
    monkeypatch.setattr(VulnerabilityScanner.shutil, "which", lambda _: None)
    assert VulnerabilityScanner.init(db, "example.com") == []
