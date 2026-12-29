from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app.alerter import DriftAlerter
from app.models import DriftEventType, Severity
from app.schemas import DriftEventDraft


def _sample_event(port: int = 8080) -> DriftEventDraft:
    return DriftEventDraft(
        event_type=DriftEventType.PORT_OPENED,
        severity=Severity.HIGH,
        summary=f"New open port detected on lab-web: {port}/tcp (http-alt)",
        details={
            "host": "lab-web",
            "port": port,
            "protocol": "tcp",
            "fingerprint": f"lab-web:{port}/tcp",
        },
    )


def test_alerter_dry_run_logs_to_stdout_without_http_calls(
    capsys: pytest.CaptureFixture[str],
) -> None:
    alerter = DriftAlerter(
        discord_webhook_url="",
        telegram_bot_token="",
        telegram_chat_id="",
        cooldown_seconds=3600,
    )

    with patch("app.alerter.httpx.post") as mock_post:
        result = alerter.send_alerts(
            [_sample_event()], target_name="lab-web", host="lab-web", now=1000.0
        )

    mock_post.assert_not_called()
    assert result.dry_run is True
    assert result.sent_count == 1
    assert result.channels_sent == ["stdout"]
    captured = capsys.readouterr()
    assert "[DRY-RUN ALERT]" in captured.out
    assert "PORT_OPENED" in captured.out


def test_alerter_sends_discord_and_telegram_webhooks() -> None:
    alerter = DriftAlerter(
        discord_webhook_url="https://discord.example/api/webhooks/test",
        telegram_bot_token="123456:TEST_TOKEN",
        telegram_chat_id="-100999888",
        cooldown_seconds=3600,
    )

    mock_response = MagicMock()
    mock_response.raise_for_status.return_value = None

    with patch("app.alerter.httpx.post", return_value=mock_response) as mock_post:
        result = alerter.send_alerts(
            [_sample_event()], target_name="lab-web", host="lab-web", now=1000.0
        )

    assert result.dry_run is False
    assert result.sent_count == 1
    assert result.channels_sent == ["discord", "telegram"]
    assert result.errors == []
    assert mock_post.call_count == 2

    discord_call = mock_post.call_args_list[0]
    assert discord_call.args[0] == "https://discord.example/api/webhooks/test"
    assert "PORT_OPENED" in discord_call.kwargs["json"]["content"]

    telegram_call = mock_post.call_args_list[1]
    assert telegram_call.args[0] == "https://api.telegram.org/bot123456:TEST_TOKEN/sendMessage"
    assert telegram_call.kwargs["json"]["chat_id"] == "-100999888"
    assert "PORT_OPENED" in telegram_call.kwargs["json"]["text"]


def test_alerter_cooldown_deduplicates_identical_events() -> None:
    alerter = DriftAlerter(
        discord_webhook_url="https://discord.example/api/webhooks/test",
        telegram_bot_token="",
        telegram_chat_id="",
        cooldown_seconds=600,
    )
    mock_response = MagicMock()
    mock_response.raise_for_status.return_value = None

    with patch("app.alerter.httpx.post", return_value=mock_response) as mock_post:
        first = alerter.send_alerts(
            [_sample_event(8080)], target_name="lab-web", host="lab-web", now=1000.0
        )
        # Same event within 600s cooldown -> suppressed
        second = alerter.send_alerts(
            [_sample_event(8080)], target_name="lab-web", host="lab-web", now=1200.0
        )
        # Same event after 600s cooldown -> sent again
        third = alerter.send_alerts(
            [_sample_event(8080)], target_name="lab-web", host="lab-web", now=1700.0
        )

    assert first.sent_count == 1
    assert second.sent_count == 0
    assert second.suppressed_count == 1
    assert third.sent_count == 1
    assert mock_post.call_count == 2


def test_alerter_empty_events_is_noop() -> None:
    alerter = DriftAlerter(discord_webhook_url="https://discord.example/api/webhooks/test")
    with patch("app.alerter.httpx.post") as mock_post:
        result = alerter.send_alerts([], target_name="lab-web", host="lab-web")

    mock_post.assert_not_called()
    assert result.sent_count == 0
    assert result.suppressed_count == 0
    assert result.channels_sent == []
