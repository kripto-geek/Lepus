from utilities import MiscHelpers


def test_preflight_reports_all_tools(monkeypatch):
    monkeypatch.setattr(MiscHelpers.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    result = MiscHelpers.tool_preflight()
    assert len(result) == 5
    assert all(entry["available"] for entry in result)
    assert {entry["tool"] for entry in result} == {
        "nuclei", "ffuf", "subfinder", "amass", "httpx",
    }


def test_preflight_handles_missing_tools(monkeypatch):
    monkeypatch.setattr(MiscHelpers.shutil, "which", lambda _: None)
    assert all(not entry["available"] for entry in MiscHelpers.tool_preflight())
