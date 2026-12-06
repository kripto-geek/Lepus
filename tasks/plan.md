# Implementation Plan: Lepus v3.7.0 — Reliability and Single Source of Truth

## Overview

v3.6.1 stabilized the collector phase (async concurrency, timeout, dead-source cleanup) but left several paths half-finished: timed-out collector threads are never actually stopped, vulnerabilities never reach the database, `--diff` compares counts instead of findings, notifications are only wired for one case, and the intelligence engine reads CSV side effects rather than the DB. There is no test suite at all. This release makes results trustworthy and the codebase safely changeable, then refreshes packaging/docs. No new passive data sources are added in this release.

Grounding (code inspected at v3.6.1, commit f0a2023):
- `lepus.py:161-167` cancels executor futures on timeout; the worker threads keep running.
- `Vulnerability` model exists (`utilities/DatabaseHelpers.py:101`) but is never written anywhere in the repo.
- `compute_scan_diff` (`utilities/MiscHelpers.py:268-324`) compares scalar counts from `ScanSnapshot`, not hostname sets.
- `send_notification` (`utilities/MiscHelpers.py:261`) is defined but never called; only takeover alerts are sent (`lepus.py:339-343`).
- `submodules/Intelligence.py:38-105` depends on four CSV files produced as side effects of other modules.
- `lepus.py:30` suppresses every warning globally; `submodules/VulnerabilityScanner.py:26-45` uses fixed global filenames and a hardcoded 600s timeout.
- Working tree currently has a mode-only change to `lepus.py` (100644 -> 100755); no content change.

## Architecture Decisions

- SQLite stays the single source of truth. Submodules write `Vulnerability`/`Technology`/`SensitiveFile` rows; CSV files remain as optional human exports (backwards compatible), not as inter-module contracts.
- Keep the collector plugin contract `init(domain) -> list[str]` unchanged so third-party collectors keep working. Implement timeouts with daemon threads + a queue in the parent, so abandoned collectors cannot keep the process alive; do not rely on `Future.cancel()` for running threads.
- Schema changes are additive and guarded by `PRAGMA table_info` checks; never destructively migrate `lepusdb.sqlite`. Tests run against temporary/copy databases only.
- Version string lives in one place (`__version__` in `lepus.py`); README/CHANGELOG are updated from it.
- Introduce pytest + ruff as dev-only dependencies. No new runtime dependency is required for this release.

## Task List

### Phase 0 — Safety net

**T1: Test harness and CI**
Description: Add pytest with isolated fixtures (temporary CWD, temporary SQLite DB, mocked network/tool calls), a fake collector module for plugin tests, and a GitHub Actions matrix. Acceptance criteria:
- [ ] `pytest -q` passes fully offline with no external tools or network.
- [ ] Tests cover CLI (`-v`, `--help`, invalid args), collector discovery with a fake plugin, and a `getAllFindings` round-trip on a temp DB.
- [ ] `ruff check .` passes with a checked-in config.
Verification: `pytest -q`; `ruff check .`; CI workflow green.
Dependencies: None.
Files: `tests/conftest.py`, `tests/test_cli.py`, `tests/test_collectors.py`, `tests/test_database.py`, `pyproject.toml`, `.github/workflows/ci.yml`.
Scope: M.

### Phase 1 — Reliability (fail fast)

**T2: Make collector timeout actually terminate the phase**
Description: Replace `loop.run_in_executor` + `Future.cancel()` with daemon `threading.Thread`s writing to a `queue.Queue`; join with the remaining deadline, mark stragglers as `timed out`, and keep the summary deterministic (sorted by collector name, not completion order). Acceptance criteria:
- [ ] A collector sleeping 5s with `--collector-timeout 1` returns in ~1s and the process exits without waiting for the thread.
- [ ] Timed-out collectors are listed as failures in the summary; their partial output never enters the result set.
- [ ] Legacy collectors exposing only `init(domain)` still load and run (test with fake plugin).
Verification: `pytest -q tests/test_collectors.py`; `python lepus.py -nc -v` smoke run.
Dependencies: T1.
Files: `lepus.py`, `tests/test_collectors.py`.
Scope: M.

**T3: Targeted warnings and argument validation**
Description: Replace `simplefilter("ignore")` with narrow filters for the specific noisy third-party warnings; validate positive `--threads`/`--collector-timeout`, paired Slack/Telegram credentials, and a bare-domain `domain` argument (reject URL/wildcard input). Acceptance criteria:
- [ ] Invalid invocations exit 1 with an actionable message and no banner.
- [ ] Real `SyntaxWarning`/`DeprecationWarning` from lepus code is no longer globally hidden (verified by a test that emits one).
Verification: `pytest -q tests/test_cli.py`; `ruff check lepus.py utilities/MiscHelpers.py`.
Dependencies: T1.
Files: `lepus.py`, `utilities/MiscHelpers.py`, `tests/test_cli.py`.
Scope: S.

### Phase 2 — One source of truth

**T4: Persist vulnerability findings**
Description: After parsing Nuclei JSONL, write `Vulnerability` rows via a scoped session; add additive columns `severity`, `template_id`, `cve` with a guarded migration helper; move scratch files into the per-domain findings directory (`findings/<domain>/`) to avoid cross-run collisions; make the Nuclei timeout configurable. Acceptance criteria:
- [ ] A mocked Nuclei run produces `getAllFindings()["vulnerabilities"]` with severity/template/CVE fields.
- [ ] JSON and HTML reports show the same vulnerabilities as the DB.
- [ ] Running against a pre-existing `lepusdb.sqlite` adds columns without losing rows.
Verification: `pytest -q tests/test_vuln_scan.py`; manual report inspection on a copy of the DB.
Dependencies: T1.
Files: `submodules/VulnerabilityScanner.py`, `utilities/DatabaseHelpers.py`, `utilities/Reporting.py`, `tests/test_vuln_scan.py`.
Scope: M.

**T5: DB-backed intelligence report**
Description: Rewrite `Intelligence.init` to consume `getAllFindings(db, domain)` instead of four CSVs; keep CISA KEV caching with a 24h TTL; write the threat report into `findings/<domain>/` and link it from the HTML report. Missing modules must yield "not run" sections, not silent skips. Acceptance criteria:
- [ ] Seeded DB (interesting + tech + vuln + sensitive + KEV hit) yields a CRITICAL finding in the Markdown report.
- [ ] `--intelligence` works when no CSV files exist.
- [ ] KEV fetch failure falls back to cache and says so.
Verification: `pytest -q tests/test_intelligence.py`.
Dependencies: T4 (shared finding shape).
Files: `submodules/Intelligence.py`, `utilities/Reporting.py`, `lepus.py`, `tests/test_intelligence.py`.
Scope: M.

**T6: Real change detection**
Description: Store per-scan finding sets (new additive `ScanFinding` table: domain, timestamp, kind, value) and compute set-based deltas: newly discovered, newly resolved, newly unresolved, newly vulnerable, lost. `--diff` prints actual hostnames; snapshots remain available for history. Acceptance criteria:
- [ ] Two synthetic scans with a removed and three added hosts produce exact added/removed lists, not counts.
- [ ] Takeover and vulnerability changes are included.
- [ ] Existing `lepusdb.sqlite` scans still work (no data loss, old snapshots ignored gracefully).
Verification: `pytest -q tests/test_diff.py`; two runs against a local test domain with `--diff`.
Dependencies: T1.
Files: `utilities/DatabaseHelpers.py`, `utilities/MiscHelpers.py`, `lepus.py`, `tests/test_diff.py`.
Scope: M.

**Checkpoint: after T2-T6**
- [ ] Full offline end-to-end scan with mocked collectors/submodules: DB, JSON report, HTML report, threat report and diff all agree.
- [ ] No test writes to the real `lepusdb.sqlite` or `findings/`.
- [ ] Review with human before Phase 3.

### Phase 3 — Usability and hardening

**T7: Complete notification path**
Description: Call `send_notification` at scan end with a summary (counts, top findings, diffs), keep takeover alerts immediate, and add `LEPUS_SLACK_TOKEN`/`LEPUS_TELEGRAM_TOKEN` env fallbacks so tokens need not appear in the process list. Acceptance criteria:
- [ ] With both transports configured and mocked, one summary message + one takeover alert is sent; no token appears in stdout or logs.
- [ ] No transports configured -> no network calls, no errors.
Verification: `pytest -q tests/test_notify.py`.
Dependencies: T6.
Files: `utilities/MiscHelpers.py`, `lepus.py`, `tests/test_notify.py`.
Scope: S.

**T8: Report hardening**
Description: HTML-escape every interpolated value; add missing sections (networks, URLs, scan metadata, KEV flags); add a schema version and generated timestamp to JSON. Acceptance criteria:
- [ ] A crafted `<script>` value from a mocked finding is escaped in HTML.
- [ ] JSON validates against a checked-in minimal schema and includes all finding categories.
Verification: `pytest -q tests/test_reporting.py`.
Dependencies: T4 (can run in parallel with T7 once finding shapes are fixed).
Files: `utilities/Reporting.py`, `tests/test_reporting.py`.
Scope: S.

**T9: External tool preflight**
Description: Add `--tools-check` that reports which of `nuclei`, `ffuf`, `subfinder`, `amass`, `httpx` are on PATH and which features they gate; modules print one clear line when skipping. Acceptance criteria:
- [ ] `--tools-check` exits 0 and prints a table without running a scan.
- [ ] Missing tools produce a skip message, never a traceback.
Verification: `pytest -q tests/test_preflight.py`.
Dependencies: T1.
Files: `lepus.py`, `utilities/MiscHelpers.py`, `tests/test_preflight.py`.
Scope: S.

**T10: Packaging and docs refresh**
Description: Add `pyproject.toml` metadata with a `lepus` console script and dev extras; bump version to 3.7.0; rewrite README install instructions (Python 3.10+, not 3.7), regenerate the Arguments block from `--help`, update the badge; add CHANGELOG v3.7.0; remove/reconcile dead Slack keys in `config.ini`. Acceptance criteria:
- [ ] `pip install -e .` exposes `lepus --version` -> v3.7.0.
- [ ] Every documented flag exists in `--help` and vice versa (tested).
Verification: `pip install -e .` in a venv; `pytest -q`; manual README diff.
Dependencies: T2-T9.
Files: `pyproject.toml`, `README.md`, `CHANGELOG.md`, `config.ini`, `lepus.py`, `tests/test_cli.py`.
Scope: M.

**Checkpoint: release**
- [ ] `pytest -q` and `ruff check .` green on the CI matrix.
- [ ] One full annotated scan completed against an authorized test domain with all features enabled; reports reviewed.
- [ ] CHANGELOG and version bump reviewed; no secrets in config or test fixtures.

## Parallelization Opportunities

- T4/T5/T6 and T8 touch overlapping reporting/DB contracts: define finding shapes first (T4), then T5, T6 and T8 can be split across agents with a shared contract note.
- T7, T9 and T10-doc work are independent of each other once T6 lands.
- T1 must be sequential first; T2/T3 can then run in parallel.

## Risks and Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| Daemon-thread timeout changes collector execution semantics | High | Keep `init(domain)` contract; fake-plugin regression test; verify process exits after timeout |
| SQLite additive migration corrupts an existing DB | High | Guarded `ALTER TABLE`, test against a copy, no destructive rewrites |
| Intelligence rewrite loses CSV-based workflows | Medium | Keep CSV exports produced as before; DB is an additional source only |
| Nuclei/ffuf absent on developer machines | Medium | Mock in tests; `--tools-check` preflight; clear skip messages |
| Large scans make end-to-end tests slow | Medium | Synthetic fixtures with 10-50 hosts; no live network in tests |
| Notification tokens leaked in CI logs | Medium | Env fallbacks and tests asserting tokens never printed |

## Open Questions

- Python floor: repo README says 3.8+, local venvs are 3.12/3.14. Recommend 3.10+ for CI and typing. Confirm before T1.
- Keep CSV exports long-term, or deprecate them in 3.8? Plan keeps them for now.
- Publish to PyPI, or keep `pip install -e .`/GitHub-only distribution? Affects `pyproject.toml` metadata in T10.
- Refresh takeover signatures in this release or split into v3.7.1? Plan defers to keep the release focused.
