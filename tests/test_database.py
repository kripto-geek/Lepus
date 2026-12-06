import sqlite3

import utilities.DatabaseHelpers as dbh
from utilities.DatabaseHelpers import Resolution, Vulnerability


def test_hostnames_round_trip_without_double_suffix(db):
    db.add(Resolution(
        domain="example.com", subdomain="", address="1.2.3.4",
        isWildcard=False, source="Collectors", timestamp=100,
    ))
    db.add(Resolution(
        domain="example.com", subdomain="www", address="1.2.3.5",
        isWildcard=False, source="Collectors", timestamp=100,
    ))
    db.commit()

    from utilities.DatabaseHelpers import getResolvedSubdomains
    assert set(getResolvedSubdomains(db, "example.com")) == {
        "example.com", "www.example.com",
    }


def test_vulnerability_fields_are_returned(db):
    db.add(Vulnerability(
        domain="example.com", subdomain="admin", url="https://admin.example.com/x",
        timestamp=100, severity="critical", template_id="cve-2020-1234",
        cve="CVE-2020-1234",
    ))
    db.commit()

    findings = dbh.getAllFindings(db, "example.com")
    vuln = findings["vulnerabilities"][0]
    assert vuln["subdomain"] == "admin.example.com"
    assert vuln["severity"] == "critical"
    assert vuln["template_id"] == "cve-2020-1234"
    assert vuln["cve"] == "CVE-2020-1234"


def test_legacy_database_is_migrated_additively(tmp_path, monkeypatch):
    legacy_dir = tmp_path / "legacy"
    legacy_dir.mkdir()
    monkeypatch.chdir(legacy_dir)
    connection = sqlite3.connect("lepusdb.sqlite")
    connection.execute(
        "CREATE TABLE vulnerabilities (subdomain TEXT, domain TEXT, url TEXT, "
        "timestamp INTEGER, PRIMARY KEY (subdomain, domain, url))"
    )
    connection.execute(
        "INSERT INTO vulnerabilities VALUES ('old', 'example.com', 'https://old', 1)"
    )
    connection.commit()
    connection.close()

    dbh.init()
    connection = sqlite3.connect("lepusdb.sqlite")
    columns = {row[1] for row in connection.execute("PRAGMA table_info(vulnerabilities)")}
    rows = connection.execute("SELECT subdomain FROM vulnerabilities").fetchall()
    connection.close()

    assert {"severity", "template_id", "cve"} <= columns
    assert rows == [("old",)]


def test_normalize_subdomain():
    assert dbh.normalize_subdomain("WWW.example.com.", "example.com") == "www"
    assert dbh.normalize_subdomain("example.com", "example.com") == ""
    assert dbh.normalize_subdomain("other.org", "example.com") == "other.org"
