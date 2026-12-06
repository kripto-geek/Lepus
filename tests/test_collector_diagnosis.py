"""Regressions for the zero-result collector investigation."""

import json
from types import SimpleNamespace

import collectors.CertSpotter as CertSpotter
import collectors.CRT as CRT
from lepus import _collector_status


def test_status_explains_missing_credentials():
    status, reason = _collector_status(0, None, "[*]-Searching Shodan...\n  \\__ No Shodan API key configured\n")
    assert status == "SKIP"
    assert reason == "credentials missing"


def test_status_explains_rate_limit_and_timeout():
    assert _collector_status(0, None, "  \\__ Search rate limit exceeded.")[0] == "RATE"
    assert _collector_status(0, None, "  \\__ Amass timed out after 130s")[0] == "TIME"
    assert _collector_status(0, "boom", "")[0] == "ERROR"


def test_status_ok_when_results_exist():
    assert _collector_status(17, None, "  \\__ Subdomains found: 17") == ("OK", "")


def test_status_partial_when_results_and_error_text():
    assert _collector_status(3, None, "  \\__ Pagination stopped at HTTP 404 after 3 names.") == (
        "PARTIAL", "partial results",
    )


def test_certspotter_parses_json_not_raw_regex():
    payload = [
        {"dns_names": ["www.example.com", "*.api.example.com", "other.org", "WEIRD EXAMPLE.COM"]},
        {"dns_names": ["deep.api.example.com."]},
    ]
    assert CertSpotter.parseResponse(json.dumps(payload), "example.com") == [
        "api.example.com", "deep.api.example.com", "www.example.com",
    ]
    assert CertSpotter.parseResponse("not json", "example.com") == []


def test_certspotter_retries_rate_limit_and_paginates(monkeypatch):
    pages = [
        SimpleNamespace(
            status_code=429, headers={}, json=lambda: {},
        ),
        SimpleNamespace(
            status_code=200,
            headers={"Link": '<https://api.certspotter.com/v1/issuances?after=xyz>; rel="next"'},
            json=lambda: [{"dns_names": ["www.example.com"]}],
        ),
        SimpleNamespace(
            status_code=200, headers={},
            json=lambda: [{"dns_names": ["mail.example.com"]}],
        ),
    ]
    urls = []

    def fake_get(url, **kwargs):
        urls.append(url)
        return pages.pop(0)

    slept = []
    monkeypatch.setattr(CertSpotter.requests, "get", fake_get)
    monkeypatch.setattr(CertSpotter.time, "sleep", lambda seconds: slept.append(seconds))
    result = CertSpotter.init("example.com")

    assert result == ["mail.example.com", "www.example.com"]
    assert slept == [2]
    assert len(urls) == 3  # rate-limit retry + two pages


def test_crt_retries_upstream_502(monkeypatch):
    responses = [
        SimpleNamespace(status_code=502, headers={}, json=lambda: []),
        SimpleNamespace(
            status_code=200, headers={},
            json=lambda: [{"name_value": "www.example.com\n*.api.example.com"}],
        ),
    ]
    slept = []
    monkeypatch.setattr(CRT.requests, "get", lambda *a, **k: responses.pop(0))
    monkeypatch.setattr(CRT.time, "sleep", lambda seconds: slept.append(seconds))
    assert CRT.init("example.com") == ["api.example.com", "www.example.com"]
    assert slept == [1]


def test_crt_gives_up_with_a_clear_message(monkeypatch, capsys):
    monkeypatch.setattr(
        CRT.requests, "get",
        lambda *a, **k: SimpleNamespace(status_code=502, headers={}, json=lambda: []),
    )
    monkeypatch.setattr(CRT.time, "sleep", lambda _: None)
    assert CRT.init("example.com") == []
    assert "unavailable after 3 attempts" in capsys.readouterr().out


def test_amass_uses_enum_passive_for_v5(monkeypatch, tmp_path, capsys):
    import collectors.Amass as Amass

    seen = {}

    def fake_run(command, **kwargs):
        if "-version" in command:
            return SimpleNamespace(stdout="v5.1.3", stderr="", returncode=0)
        seen["command"] = command
        output_prefix = command[command.index("-oA") + 1]
        with open(output_prefix + ".txt", "w") as handle:
            handle.write("WWW.Example.com.\nexample.com\nother.org\n")
        return SimpleNamespace(stdout="v5.1.3", returncode=0)

    monkeypatch.setattr(Amass, "which", lambda _: "/usr/bin/amass")
    monkeypatch.setattr(Amass.subprocess, "run", fake_run)
    assert Amass.init("example.com") == ["example.com", "www.example.com"]
    assert seen["command"][:3] == ["/usr/bin/amass", "enum", "-passive"]
    assert "-oA" in seen["command"]


def test_amass_version_from_stderr(monkeypatch):
    import collectors.Amass as Amass

    monkeypatch.setattr(
        Amass.subprocess, "run",
        lambda *a, **k: SimpleNamespace(stdout="", stderr="v5.1.3"),
    )
    assert Amass._major_version("/usr/bin/amass") == 5


def test_amass_timeout_is_reported(monkeypatch, capsys):
    import subprocess

    import collectors.Amass as Amass

    monkeypatch.setattr(Amass, "which", lambda _: "/usr/bin/amass")
    monkeypatch.setattr(
        Amass.subprocess, "run",
        lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(a[0], 1)),
    )
    assert Amass.init("example.com") == []
    assert "timed out" in capsys.readouterr().out
