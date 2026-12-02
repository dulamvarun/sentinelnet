"""Configuration loader for the SentinelNet Responder service."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _parse_csv_ips(raw: str) -> set[str]:
    return {item.strip() for item in raw.split(",") if item.strip()}


@dataclass
class Settings:
    """Runtime settings loaded from environment variables."""

    responder_port: int = int(os.getenv("RESPONDER_PORT", "8000"))
    eve_log_path: str = os.getenv("EVE_LOG_PATH", "/var/log/suricata/eve.json")
    audit_log_path: str = os.getenv("AUDIT_LOG_PATH", "/var/log/sentinelnet/audit.jsonl")
    block_threshold_score: int = int(os.getenv("BLOCK_THRESHOLD_SCORE", "100"))
    block_window_seconds: int = int(os.getenv("BLOCK_WINDOW_SECONDS", "120"))
    block_ttl_seconds: int = int(os.getenv("BLOCK_TTL_SECONDS", "300"))
    victim_ip: str = os.getenv("VICTIM_IP", "172.28.0.20")
    allowlist_ips: set[str] = field(default_factory=set)
    telegram_bot_token: str = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    telegram_chat_id: str = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    slack_webhook_url: str = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    max_alerts_in_memory: int = int(os.getenv("MAX_ALERTS_IN_MEMORY", "500"))

    def __post_init__(self) -> None:
        env_allow = _parse_csv_ips(
            os.getenv(
                "ALLOWLIST_IPS",
                "127.0.0.1,172.28.0.1,172.28.0.10,172.28.0.11,172.28.0.12,172.28.0.20",
            )
        )
        self.allowlist_ips = self.allowlist_ips | env_allow | {"127.0.0.1", "::1", self.victim_ip}


def get_settings() -> Settings:
    """Create a Settings instance from the current environment."""
    return Settings()
