# Lepus v3.7.0 — Task Checklist

Plan: `tasks/plan.md`. Status: implemented and verified locally (2026-11-29).

## Phase 0 — Safety net
- [x] T1: pytest harness, temp DB/CWD fixtures, fake collector, ruff config, CI matrix
  - [x] `pytest -q` passes offline (27 tests); `ruff check .` passes
  - [x] CLI, collector discovery, DB round-trip covered

## Phase 1 — Reliability
- [x] T2: daemon-thread collector timeout with deterministic summary
  - [x] Hung collector (3s) with 1s timeout returns in <2s; straggler excluded and reported
  - [x] Legacy `init(domain)` plugin contract preserved
- [x] T3: argument validation; global warning suppression removed
  - [x] Invalid args exit 1; warnings no longer globally hidden

## Phase 2 — One source of truth
- [x] T4: persist Nuclei vulnerabilities with severity/template/CVE + additive column migration
  - [x] Mocked scan -> DB rows -> JSON/HTML report consistent; legacy DB preserved
- [x] T5: DB-backed intelligence report with KEV fallback
  - [x] Seeded KEV hit -> CRITICAL; works with no CSV files present
- [x] T6: set-based scan diff via `ScanFinding` table
  - [x] Exact added/removed hostnames reported; verified on a real two-run scan

## Checkpoint: after T2-T6
- [x] End-to-end scan (example.com, -nc): DB, JSON/HTML reports and diff agree
- [x] No test or smoke run wrote to the repo's `lepusdb.sqlite`

## Phase 3 — Usability and hardening
- [x] T7: end-of-scan notifications + env credential fallbacks + `--no-notify`
  - [x] Both transports called; tokens never printed
- [x] T8: report escaping, all finding sections, JSON schema version
  - [x] `<script>` payload escaped; responsive dashboard visually checked at 1440px and 390px
- [x] T9: `--tools-check` preflight and clean skip messages
- [x] T10: pyproject console script, version 3.7.0, README/CHANGELOG/config refresh
  - [x] `lepus --version` -> v3.7.0; docs updated

## Checkpoint: release
- [x] Tests + ruff green locally; CI matrix defined for Python 3.10-3.12
- [x] Full scan of authorized test domain (example.com) reviewed
- [x] Version/CHANGELOG reviewed; no secrets committed

## Deferred / follow-ups
- Takeover signature refresh (was an open question; deferred to a later release).
- PyPI publishing not configured: editable/GitHub install only.
- CSV exports retained for compatibility; consider deprecating in 3.8.
