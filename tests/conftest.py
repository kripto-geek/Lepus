"""Shared fixtures: every test runs in its own empty directory with its own DB."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import utilities.DatabaseHelpers as dbh  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    yield
    if dbh.Session is not None:
        dbh.Session.remove()
    if dbh.engine is not None:
        dbh.engine.dispose()
        dbh.engine = None
        dbh.Session = None


@pytest.fixture
def db(isolated_workspace):
    return dbh.init()
