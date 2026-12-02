"""Unit tests for SentinelNet Responder scoring, allowlisting, blocking, and TTL expiry."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings
from app.engine import ResponderEngine, extract_offending_ip, score_alert
from app.firewall import FirewallBackend
from app.notifier import Notifier


class MockFirewall(FirewallBackend):
    name = "mock"

    def __init__(self) -> None:
        self.blocked_ips: set[str] = set()

    def block_ip(self, ip: str) -> bool:
        self.blocked_ips.add(ip)
        return True

    def unblock_ip(self, ip: str) -> bool:
        self.blocked_ips.discard(ip)
        return True

    def is_blocked(self, ip: str) -> bool:
        return ip in self.blocked_ips


class ResponderEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.audit_path = str(Path(self.tmp_dir.name) / "audit.jsonl")
        self.eve_path = str(Path(self.tmp_dir.name) / "eve.json")
        self.settings = Settings(
            eve_log_path=self.eve_path,
            audit_log_path=self.audit_path,
            block_threshold_score=60,
            block_window_seconds=120,
            block_ttl_seconds=2,
            victim_ip="172.28.0.20",
            allowlist_ips={"127.0.0.1", "172.28.0.20", "172.28.0.10"},
        )
        self.fw = MockFirewall()
        self.engine = ResponderEngine(self.settings, self.fw, Notifier(self.settings))

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_score_alert_variants(self) -> None:
        sqli = {"severity": 1, "signature": "SENTINELNET HTTP SQL Injection Attempt", "category": "Web Application Attack"}
        scan = {"severity": 2, "signature": "SENTINELNET Nmap TCP SYN Port Scan Detected", "category": "Attempted Information Leak"}
        self.assertEqual(score_alert(sqli), 50)
        self.assertEqual(score_alert(scan), 25)

    def test_extract_offending_ip_handles_404_response_rule(self) -> None:
        evt = {
            "src_ip": "172.28.0.20",
            "dest_ip": "172.28.0.30",
            "alert": {"metadata": {"offender": ["dst"]}},
        }
        self.assertEqual(extract_offending_ip(evt, "172.28.0.20"), "172.28.0.30")

    def test_threshold_block_allowlist_and_unblock(self) -> None:
        async def run() -> None:
            sqli_line = json.dumps({
                "timestamp": "2026-12-02T12:00:00Z",
                "event_type": "alert",
                "src_ip": "172.28.0.30",
                "dest_ip": "172.28.0.20",
                "src_port": 44444,
                "dest_port": 80,
                "proto": "TCP",
                "alert": {
                    "signature": "SENTINELNET HTTP SQL Injection Attempt",
                    "signature_id": 1000020,
                    "category": "Web Application Attack",
                    "severity": 1,
                },
            })
            # First alert: 50 < 60 -> not blocked yet
            await self.engine.process_eve_line(sqli_line)
            self.assertNotIn("172.28.0.30", self.fw.blocked_ips)

            # Second alert: 100 >= 60 -> blocked
            await self.engine.process_eve_line(sqli_line)
            self.assertIn("172.28.0.30", self.fw.blocked_ips)
            self.assertEqual(len(self.engine.get_blocked()), 1)

            # Manual unblock clears block
            removed = await self.engine.unblock_ip("172.28.0.30")
            self.assertTrue(removed)
            self.assertNotIn("172.28.0.30", self.fw.blocked_ips)

            # Allowlisted IP is never blocked
            allow_line = sqli_line.replace("172.28.0.30", "172.28.0.10")
            await self.engine.process_eve_line(allow_line)
            await self.engine.process_eve_line(allow_line)
            self.assertNotIn("172.28.0.10", self.fw.blocked_ips)

            # Audit log contains block, manual_unblock, and allowlist_skip
            audit_lines = [json.loads(l) for l in Path(self.audit_path).read_text().splitlines()]
            actions = [entry["responder"]["action"] for entry in audit_lines]
            self.assertIn("block", actions)
            self.assertIn("manual_unblock", actions)
            self.assertIn("allowlist_skip", actions)

        asyncio.run(run())

    def test_ttl_auto_unblock(self) -> None:
        async def run() -> None:
            self.engine.settings.block_ttl_seconds = 1
            line = json.dumps({
                "event_type": "alert",
                "src_ip": "172.28.0.99",
                "dest_ip": "172.28.0.20",
                "alert": {"signature": "SENTINELNET HTTP SQL Injection Attempt", "severity": 1},
            })
            await self.engine.process_eve_line(line)
            await self.engine.process_eve_line(line)
            self.assertIn("172.28.0.99", self.fw.blocked_ips)

            # Simulate TTL elapsed and invoke unblock via expiry check
            self.engine._blocked["172.28.0.99"].expires_ts = time.time() - 1
            expired = [ip for ip, e in self.engine._blocked.items() if time.time() >= e.expires_ts]
            for ip in expired:
                await self.engine.unblock_ip(ip, action="auto_unblock", reason="TTL expired")
            self.assertNotIn("172.28.0.99", self.fw.blocked_ips)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
