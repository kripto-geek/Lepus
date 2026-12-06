from utilities.DatabaseHelpers import Resolution, ScanFinding
from utilities.MiscHelpers import build_scan_summary, compute_scan_diff


def _resolution(db, subdomain, timestamp):
    db.add(Resolution(
        domain="example.com", subdomain=subdomain, address=f"10.{timestamp // 100}.{ord(subdomain[0]) % 255}.1",
        isWildcard=False, source="Collectors", timestamp=timestamp,
    ))


def test_diff_reports_actual_hostnames_not_counts(db):
    _resolution(db, "a", 100)
    _resolution(db, "b", 100)
    db.commit()
    baseline = compute_scan_diff(db, "example.com", 100)
    assert baseline["has_baseline"] is False

    _resolution(db, "b", 200)
    _resolution(db, "c", 200)
    db.commit()
    diff = compute_scan_diff(db, "example.com", 200)

    assert diff["has_baseline"] is True
    assert "c.example.com" in diff["added"]["resolved"]
    assert "a.example.com" in diff["removed"]["resolved"]
    assert "b.example.com" not in diff["added"]["resolved"]
    assert any("new resolved subdomains" in line for line in diff["lines"])
    assert any("no longer seen" in line for line in diff["lines"])

    stored = db.query(ScanFinding).filter(ScanFinding.scan_timestamp == 200).count()
    assert stored == 2


def test_summary_contains_counts_and_changes(db):
    _resolution(db, "www", 100)
    db.commit()
    diff = compute_scan_diff(db, "example.com", 100)
    summary = build_scan_summary(db, "example.com", 100, diff)
    assert "example.com" in summary
    assert "Resolved: 1" in summary
    assert "Baseline saved" in summary
