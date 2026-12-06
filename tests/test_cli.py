import subprocess
import sys
from pathlib import Path

from lepus import build_parser, main
from utilities.MiscHelpers import checkArgumentValidity

ROOT = Path(__file__).resolve().parents[1]


def test_version_flag_reports_370():
    result = subprocess.run(
        [sys.executable, str(ROOT / "lepus.py"), "-v"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0
    assert "3.7.0" in result.stdout


def test_help_exposes_new_flags():
    help_text = build_parser().format_help()
    for flag in ("--collector-timeout", "--nuclei-timeout", "--tools-check", "--no-notify"):
        assert flag in help_text


def test_bare_domain_required():
    assert main(["example.com/path"]) == 1
    assert main(["*.example.com"]) == 1


def test_tool_check_exits_without_scan():
    assert main(["example.com", "--tools-check"]) == 0


def test_notification_arguments_must_be_paired(capsys):
    parser = build_parser()
    args = parser.parse_args(["example.com", "--slack-token", "xoxb-test"])
    assert checkArgumentValidity(parser, args) is False
    assert "must be provided together" in capsys.readouterr().out


def test_positive_numeric_arguments():
    parser = build_parser()
    args = parser.parse_args(["example.com", "-t", "0"])
    assert checkArgumentValidity(parser, args) is False


def test_warnings_are_not_globally_suppressed():
    source = (ROOT / "lepus.py").read_text()
    assert 'simplefilter("ignore")' not in source
