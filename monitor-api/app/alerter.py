from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol as TypingProtocol

import httpx

from app.config import get_settings

logger = logging.getLogger(__name__)


class AlertableDriftEvent(TypingProtocol):
    event_type: Any
    severity: Any
    summary: str
    details: dict[str, Any]


@dataclass(slots=True)
class AlertDeliveryResult:
    sent_count: int = 0
    suppressed_count: int = 0
    channels_sent: list[str] = field(default_factory=list)
    dry_run: bool = False
    errors: list[str] = field(default_factory=list)


def _enum_str(value: Any) -> str:
    return value.value if hasattr(value, "value") else str(value)


def build_event_dedup_key(event: AlertableDriftEvent, target_label: str = "") -> str:
    """Build a deterministic deduplication key for an unresolved drift event."""
    target_id = getattr(event, "target_id", None) or target_label
    event_type = _enum_str(event.event_type)
    details = event.details or {}
    fingerprint = details.get("fingerprint") or details.get("host") or event.summary
    return f"{target_id}|{event_type}|{fingerprint}"


def format_drift_alert(
    events: Sequence[AlertableDriftEvent],
    *,
    target_name: str | None = None,
    host: str | None = None,
) -> str:
    """Format a clean, readable summary for one or more drift events."""
    header_target = target_name or host or "unknown-target"
    if target_name and host and target_name != host:
        header_target = f"{target_name} ({host})"

    lines = [
        f"Attack Surface Drift Detected — {header_target} ({len(events)} event(s)):",
    ]
    for event in events:
        severity = _enum_str(event.severity)
        event_type = _enum_str(event.event_type)
        lines.append(f"- [{severity}] {event_type}: {event.summary}")

    return "\n".join(lines)


class DriftAlerter:
    """Dispatches drift alerts to Discord / Telegram with cooldown deduplication."""

    def __init__(
        self,
        *,
        discord_webhook_url: str | None = None,
        telegram_bot_token: str | None = None,
        telegram_chat_id: str | None = None,
        cooldown_seconds: int | None = None,
        http_timeout: float = 10.0,
    ) -> None:
        settings = get_settings()
        self.discord_webhook_url = (
            settings.discord_webhook_url
            if discord_webhook_url is None
            else discord_webhook_url
        ).strip()
        self.telegram_bot_token = (
            settings.telegram_bot_token
            if telegram_bot_token is None
            else telegram_bot_token
        ).strip()
        self.telegram_chat_id = (
            settings.telegram_chat_id
            if telegram_chat_id is None
            else telegram_chat_id
        ).strip()
        self.cooldown_seconds = (
            settings.alert_cooldown_seconds
            if cooldown_seconds is None
            else cooldown_seconds
        )
        self.http_timeout = http_timeout
        self._last_sent_at: dict[str, float] = {}

    @property
    def has_discord(self) -> bool:
        return bool(self.discord_webhook_url)

    @property
    def has_telegram(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    def _filter_eligible(
        self,
        events: Sequence[AlertableDriftEvent],
        *,
        target_label: str,
        now: float,
    ) -> tuple[list[tuple[str, AlertableDriftEvent]], int]:
        eligible: list[tuple[str, AlertableDriftEvent]] = []
        suppressed = 0
        seen_in_batch: set[str] = set()

        for event in events:
            if getattr(event, "alerted", False) is True:
                suppressed += 1
                continue

            key = build_event_dedup_key(event, target_label=target_label)
            last_sent = self._last_sent_at.get(key)
            if key in seen_in_batch or (
                last_sent is not None and (now - last_sent) < self.cooldown_seconds
            ):
                suppressed += 1
                continue

            seen_in_batch.add(key)
            eligible.append((key, event))

        return eligible, suppressed

    def send_alerts(
        self,
        events: Sequence[AlertableDriftEvent],
        *,
        target_name: str | None = None,
        host: str | None = None,
        now: float | None = None,
    ) -> AlertDeliveryResult:
        if not events:
            return AlertDeliveryResult()

        current_time = time.monotonic() if now is None else now
        target_label = target_name or host or ""
        eligible_pairs, suppressed = self._filter_eligible(
            events, target_label=target_label, now=current_time
        )

        if not eligible_pairs:
            return AlertDeliveryResult(sent_count=0, suppressed_count=suppressed)

        eligible_events = [event for _, event in eligible_pairs]
        message = format_drift_alert(
            eligible_events, target_name=target_name, host=host
        )

        # Dry-run mode when no webhook channels are configured
        if not self.has_discord and not self.has_telegram:
            logger.info("[DRY-RUN ALERT]\n%s", message)
            print(f"[DRY-RUN ALERT]\n{message}", flush=True)
            for key, _ in eligible_pairs:
                self._last_sent_at[key] = current_time
            return AlertDeliveryResult(
                sent_count=len(eligible_events),
                suppressed_count=suppressed,
                channels_sent=["stdout"],
                dry_run=True,
            )

        channels_sent: list[str] = []
        errors: list[str] = []

        if self.has_discord:
            try:
                response = httpx.post(
                    self.discord_webhook_url,
                    json={"content": message},
                    timeout=self.http_timeout,
                )
                response.raise_for_status()
                channels_sent.append("discord")
            except httpx.HTTPError as exc:
                logger.error("Failed to send Discord alert: %s", exc)
                errors.append(f"discord: {exc}")

        if self.has_telegram:
            telegram_url = (
                f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
            )
            try:
                response = httpx.post(
                    telegram_url,
                    json={"chat_id": self.telegram_chat_id, "text": message},
                    timeout=self.http_timeout,
                )
                response.raise_for_status()
                channels_sent.append("telegram")
            except httpx.HTTPError as exc:
                logger.error("Failed to send Telegram alert: %s", exc)
                errors.append(f"telegram: {exc}")

        if channels_sent:
            for key, _ in eligible_pairs:
                self._last_sent_at[key] = current_time

        return AlertDeliveryResult(
            sent_count=len(eligible_events) if channels_sent else 0,
            suppressed_count=suppressed,
            channels_sent=channels_sent,
            dry_run=False,
            errors=errors,
        )
