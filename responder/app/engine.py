"""Core detection, scoring, blocking, TTL expiration, and audit logging engine."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import Settings
from .firewall import FirewallBackend, validate_ip
from .models import AlertRecord, BlockedIPRecord
from .notifier import Notifier

logger = logging.getLogger("sentinelnet.engine")


def _utc_iso(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat()


@dataclass
class BlockEntry:
    ip: str
    blocked_ts: float
    expires_ts: float
    score: int
    reason: str
    backend: str

    def to_model(self) -> BlockedIPRecord:
        now = time.time()
        return BlockedIPRecord(
            ip=self.ip,
            blocked_at=_utc_iso(self.blocked_ts),
            expires_at=_utc_iso(self.expires_ts),
            remaining_seconds=max(0, int(self.expires_ts - now)),
            score=self.score,
            reason=self.reason,
            backend=self.backend,
        )


def score_alert(alert: dict[str, Any]) -> int:
    """Compute a numeric threat score from a Suricata EVE alert object."""
    severity = int(alert.get("severity", 3))
    base_scores = {1: 35, 2: 20, 3: 10}
    score = base_scores.get(severity, 15)

    signature = str(alert.get("signature", "")).lower()
    category = str(alert.get("category", "")).lower()
    combined = f"{signature} {category}"

    if any(k in combined for k in ("sql injection", "sqli", "xss", "exploit", "flood", "denial of service")):
        score += 15
    elif any(k in combined for k in ("brute", "attempted-admin", "ssh")):
        score += 10
    elif any(k in combined for k in ("scan", "404", "enumeration", "recon", "user-agent")):
        score += 5

    return score


def extract_offending_ip(event: dict[str, Any], victim_ip: str) -> str:
    """Determine the offending IP (handles response-direction rules like 404 bursts)."""
    src_ip = str(event.get("src_ip", "")).strip()
    dest_ip = str(event.get("dest_ip", "")).strip()
    alert = event.get("alert", {})
    metadata = alert.get("metadata", {}) if isinstance(alert, dict) else {}

    offender_meta = metadata.get("offender", []) if isinstance(metadata, dict) else []
    if (isinstance(offender_meta, list) and "dst" in offender_meta) or (src_ip == victim_ip and dest_ip):
        return dest_ip or src_ip
    return src_ip


class ResponderEngine:
    """Tails Suricata eve.json, scores threats, manages blocks and TTLs."""

    def __init__(
        self,
        settings: Settings,
        firewall: FirewallBackend,
        notifier: Notifier,
    ) -> None:
        self.settings = settings
        self.firewall = firewall
        self.notifier = notifier
        self.allowlist: set[str] = set(settings.allowlist_ips)
        self._alerts: deque[AlertRecord] = deque(maxlen=settings.max_alerts_in_memory)
        self._scores: dict[str, list[tuple[float, int]]] = defaultdict(list)
        self._blocked: dict[str, BlockEntry] = {}
        self._lock: Optional[asyncio.Lock] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._tasks: list[asyncio.Task[Any]] = []

        Path(self.settings.audit_log_path).parent.mkdir(parents=True, exist_ok=True)

    @property
    def lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    @property
    def stop_event(self) -> asyncio.Event:
        if self._stop_event is None:
            self._stop_event = asyncio.Event()
        return self._stop_event

    async def start(self) -> None:
        self.stop_event.clear()
        self._tasks = [
            asyncio.create_task(self._tail_eve_loop(), name="eve-tailer"),
            asyncio.create_task(self._ttl_reaper_loop(), name="ttl-reaper"),
        ]
        logger.info(
            "ResponderEngine started (threshold=%s, window=%ss, ttl=%ss, backend=%s)",
            self.settings.block_threshold_score,
            self.settings.block_window_seconds,
            self.settings.block_ttl_seconds,
            self.firewall.name,
        )

    async def stop(self) -> None:
        self.stop_event.set()
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    def write_audit_log(
        self,
        action: str,
        target_ip: str,
        reason: str,
        score: int = 0,
        extra: Optional[dict[str, Any]] = None,
    ) -> None:
        record: dict[str, Any] = {
            "@timestamp": _utc_iso(),
            "event": {"dataset": "sentinelnet.audit", "kind": "event", "type": action},
            "source": {"ip": target_ip},
            "responder": {
                "action": action,
                "target_ip": target_ip,
                "score": score,
                "reason": reason,
                "backend": self.firewall.name,
            },
        }
        if extra:
            record["responder"].update(extra)

        with open(self.settings.audit_log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")

    async def process_eve_line(self, line: str) -> Optional[AlertRecord]:
        line = line.strip()
        if not line:
            return None
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("Skipping malformed EVE JSON line")
            return None

        if event.get("event_type") != "alert":
            return None

        alert = event.get("alert")
        if not isinstance(alert, dict):
            return None

        raw_ip = extract_offending_ip(event, self.settings.victim_ip)
        try:
            offending_ip = validate_ip(raw_ip)
        except ValueError:
            return None

        now = time.time()
        added = score_alert(alert)
        signature = str(alert.get("signature", "Unknown Suricata Alert"))
        category = str(alert.get("category", "Unknown"))
        suricata_sev = int(alert.get("severity", 3))
        sig_id = alert.get("signature_id")

        should_block = False
        cumulative = 0

        async with self.lock:
            cutoff = now - self.settings.block_window_seconds
            history = [(ts, sc) for ts, sc in self._scores[offending_ip] if ts >= cutoff]
            history.append((now, added))
            self._scores[offending_ip] = history
            cumulative = sum(sc for _, sc in history)

            record = AlertRecord(
                timestamp=str(event.get("timestamp", _utc_iso(now))),
                offending_ip=offending_ip,
                src_ip=str(event.get("src_ip", "")),
                dest_ip=str(event.get("dest_ip", "")),
                src_port=event.get("src_port"),
                dest_port=event.get("dest_port"),
                proto=event.get("proto"),
                signature=signature,
                signature_id=int(sig_id) if sig_id is not None else None,
                category=category,
                suricata_severity=suricata_sev,
                score_added=added,
                cumulative_score=cumulative,
            )
            self._alerts.appendleft(record)

            if offending_ip in self.allowlist:
                self.write_audit_log(
                    action="allowlist_skip",
                    target_ip=offending_ip,
                    reason=f"Allowlisted IP triggered: {signature}",
                    score=cumulative,
                )
            elif cumulative >= self.settings.block_threshold_score and offending_ip not in self._blocked:
                if self.firewall.block_ip(offending_ip):
                    expires_ts = now + self.settings.block_ttl_seconds
                    self._blocked[offending_ip] = BlockEntry(
                        ip=offending_ip,
                        blocked_ts=now,
                        expires_ts=expires_ts,
                        score=cumulative,
                        reason=signature,
                        backend=self.firewall.name,
                    )
                    self.write_audit_log(
                        action="block",
                        target_ip=offending_ip,
                        reason=signature,
                        score=cumulative,
                        extra={"ttl_seconds": self.settings.block_ttl_seconds},
                    )
                    should_block = True

        if should_block:
            await self.notifier.notify(
                title=f"Blocked IP {offending_ip}",
                message=(
                    f"Score: {cumulative} (threshold {self.settings.block_threshold_score})\n"
                    f"Trigger: {signature}\n"
                    f"TTL: {self.settings.block_ttl_seconds}s"
                ),
            )

        return record

    async def unblock_ip(self, ip: str, action: str = "manual_unblock", reason: str = "Manual unblock via API") -> bool:
        clean_ip = validate_ip(ip)
        removed = False
        async with self.lock:
            ok = self.firewall.unblock_ip(clean_ip)
            entry = self._blocked.pop(clean_ip, None)
            self._scores.pop(clean_ip, None)
            if ok and entry is not None:
                removed = True
            self.write_audit_log(
                action=action,
                target_ip=clean_ip,
                reason=reason,
                score=entry.score if entry else 0,
            )
        if removed:
            await self.notifier.notify(
                title=f"Unblocked IP {clean_ip}",
                message=f"Action: {action}\nReason: {reason}",
            )
        return removed

    async def add_allowlist(self, ip: str, reason: str = "manual_api") -> str:
        clean_ip = validate_ip(ip)
        was_blocked = False
        async with self.lock:
            self.allowlist.add(clean_ip)
            if clean_ip in self._blocked:
                self.firewall.unblock_ip(clean_ip)
                self._blocked.pop(clean_ip, None)
                was_blocked = True
            self._scores.pop(clean_ip, None)
            self.write_audit_log(
                action="allowlist_add",
                target_ip=clean_ip,
                reason=reason,
                extra={"unblocked_existing": was_blocked},
            )
        return clean_ip

    def get_alerts(
        self,
        limit: int = 100,
        ip: Optional[str] = None,
        severity: Optional[int] = None,
    ) -> list[AlertRecord]:
        items = list(self._alerts)
        if ip:
            items = [a for a in items if a.offending_ip == ip or a.src_ip == ip]
        if severity is not None:
            items = [a for a in items if a.suricata_severity == severity]
        return items[: max(1, min(limit, self.settings.max_alerts_in_memory))]

    def get_blocked(self) -> list[BlockedIPRecord]:
        return [entry.to_model() for entry in self._blocked.values()]

    def get_allowlist(self) -> list[str]:
        return sorted(self.allowlist)

    async def _tail_eve_loop(self) -> None:
        eve_path = self.settings.eve_log_path
        while not os.path.exists(eve_path) and not self.stop_event.is_set():
            logger.info("Waiting for %s to appear...", eve_path)
            await asyncio.sleep(1.0)

        if self.stop_event.is_set():
            return

        fh = open(eve_path, "r", encoding="utf-8", errors="replace")
        # Start from existing EOF or beginning? On fresh container start, read from start
        # so initial alerts are not missed if Suricata started slightly earlier.
        current_inode = os.stat(eve_path).st_ino
        buffer = ""

        try:
            while not self.stop_event.is_set():
                chunk = fh.read()
                if chunk:
                    buffer += chunk
                    while "\n" in buffer:
                        line, buffer = buffer.split("\n", 1)
                        await self.process_eve_line(line)
                else:
                    # Handle log rotation / truncation
                    try:
                        st = os.stat(eve_path)
                        if st.st_ino != current_inode or st.st_size < fh.tell():
                            logger.info("Detected EVE log rotation/truncation; reopening %s", eve_path)
                            fh.close()
                            fh = open(eve_path, "r", encoding="utf-8", errors="replace")
                            current_inode = st.st_ino
                            buffer = ""
                    except FileNotFoundError:
                        pass
                    await asyncio.sleep(0.25)
        finally:
            fh.close()

    async def _ttl_reaper_loop(self) -> None:
        while not self.stop_event.is_set():
            now = time.time()
            expired: list[str] = []
            async with self.lock:
                for ip, entry in self._blocked.items():
                    if now >= entry.expires_ts:
                        expired.append(ip)
            for ip in expired:
                await self.unblock_ip(ip, action="auto_unblock", reason="Block TTL expired")
            await asyncio.sleep(2.0)
