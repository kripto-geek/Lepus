from types import SimpleNamespace

from utilities import MiscHelpers
from utilities.MiscHelpers import get_notification_credentials, send_notification


def test_send_notification_uses_both_transports(monkeypatch):
    calls = []
    monkeypatch.setattr(MiscHelpers, "slack_notification", lambda *a: calls.append(("slack", a)))
    monkeypatch.setattr(MiscHelpers, "telegram_notification", lambda *a: calls.append(("telegram", a)))
    args = SimpleNamespace(
        slack_token="xoxb-x", slack_channel="#alerts",
        telegram_token="123:abc", telegram_chat_id="-1",
    )
    assert send_notification(args, "hello") == 2
    assert [name for name, _ in calls] == ["slack", "telegram"]


def test_environment_fallback(monkeypatch):
    monkeypatch.setenv("LEPUS_SLACK_TOKEN", "xoxb-env")
    monkeypatch.setenv("LEPUS_SLACK_CHANNEL", "#env")
    args = SimpleNamespace(
        slack_token=None, slack_channel=None,
        telegram_token=None, telegram_chat_id=None,
    )
    creds = get_notification_credentials(args)
    assert creds["slack_token"] == "xoxb-env"
    assert creds["slack_channel"] == "#env"


def test_no_transports_is_a_noop(monkeypatch):
    calls = []
    monkeypatch.setattr(MiscHelpers, "slack_notification", lambda *a: calls.append(a))
    monkeypatch.setattr(MiscHelpers, "telegram_notification", lambda *a: calls.append(a))
    args = SimpleNamespace(
        slack_token=None, slack_channel=None,
        telegram_token=None, telegram_chat_id=None,
    )
    assert send_notification(args, "hello") == 0
    assert calls == []
