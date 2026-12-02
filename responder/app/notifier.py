"""Optional Slack and Telegram webhook notifications."""

from __future__ import annotations

import logging
import httpx

from .config import Settings

logger = logging.getLogger("sentinelnet.notifier")


class Notifier:
    """Dispatches alert/block notifications to configured webhooks."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def notify(self, title: str, message: str) -> None:
        text = f"[SentinelNet] {title}\n{message}"

        if self.settings.slack_webhook_url:
            await self._send_slack(text)

        if self.settings.telegram_bot_token and self.settings.telegram_chat_id:
            await self._send_telegram(text)

    async def _send_slack(self, text: str) -> None:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(self.settings.slack_webhook_url, json={"text": text})
                resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Slack notification failed: %s", exc)

    async def _send_telegram(self, text: str) -> None:
        url = f"https://api.telegram.org/bot{self.settings.telegram_bot_token}/sendMessage"
        payload = {"chat_id": self.settings.telegram_chat_id, "text": text}
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(url, json=payload)
                resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Telegram notification failed: %s", exc)
