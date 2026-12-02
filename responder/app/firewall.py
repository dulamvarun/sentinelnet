"""Firewall backend abstraction supporting iptables and nftables."""

from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess
from abc import ABC, abstractmethod

logger = logging.getLogger("sentinelnet.firewall")


def validate_ip(ip: str) -> str:
    """Validate and normalize an IPv4/IPv6 address to prevent command injection."""
    return str(ipaddress.ip_address(ip.strip()))


class FirewallBackend(ABC):
    """Abstract firewall interface for blocking and unblocking IP addresses."""

    name: str = "base"

    @abstractmethod
    def block_ip(self, ip: str) -> bool:
        """Drop all ingress traffic from the given IP."""

    @abstractmethod
    def unblock_ip(self, ip: str) -> bool:
        """Remove ingress drop rule for the given IP."""

    @abstractmethod
    def is_blocked(self, ip: str) -> bool:
        """Return True if the given IP currently has a drop rule."""


class IptablesBackend(FirewallBackend):
    """Manages INPUT DROP rules using iptables or iptables-legacy."""

    def __init__(self, binary: str = "iptables") -> None:
        self.binary = binary
        self.name = binary

    def _run(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        cmd = [self.binary, *args]
        return subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)

    def is_blocked(self, ip: str) -> bool:
        clean_ip = validate_ip(ip)
        res = self._run(["-C", "INPUT", "-s", clean_ip, "-j", "DROP"])
        return res.returncode == 0

    def block_ip(self, ip: str) -> bool:
        clean_ip = validate_ip(ip)
        if self.is_blocked(clean_ip):
            return True
        res = self._run(["-I", "INPUT", "1", "-s", clean_ip, "-j", "DROP"])
        if res.returncode != 0:
            logger.error("iptables block failed for %s: %s", clean_ip, res.stderr.strip())
            return False
        logger.info("Blocked %s via %s", clean_ip, self.binary)
        return True

    def unblock_ip(self, ip: str) -> bool:
        clean_ip = validate_ip(ip)
        removed = False
        # Remove duplicates if any exist
        while self.is_blocked(clean_ip):
            res = self._run(["-D", "INPUT", "-s", clean_ip, "-j", "DROP"])
            if res.returncode != 0:
                logger.error("iptables unblock failed for %s: %s", clean_ip, res.stderr.strip())
                return False
            removed = True
        if removed:
            logger.info("Unblocked %s via %s", clean_ip, self.binary)
        return True


class NftablesBackend(FirewallBackend):
    """Fallback nftables backend if iptables is unavailable."""

    name = "nftables"
    table = "sentinelnet"
    chain = "input"

    def __init__(self) -> None:
        self._ensure_chain()

    def _run(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["nft", *args], capture_output=True, text=True, check=False, timeout=5)

    def _ensure_chain(self) -> None:
        self._run(["add", "table", "inet", self.table])
        self._run(
            [
                "add",
                "chain",
                "inet",
                self.table,
                self.chain,
                "{ type filter hook input priority 0 ; policy accept ; }",
            ]
        )

    def is_blocked(self, ip: str) -> bool:
        clean_ip = validate_ip(ip)
        res = self._run(["list", "chain", "inet", self.table, self.chain])
        return res.returncode == 0 and f"ip saddr {clean_ip} drop" in res.stdout

    def block_ip(self, ip: str) -> bool:
        clean_ip = validate_ip(ip)
        if self.is_blocked(clean_ip):
            return True
        self._ensure_chain()
        res = self._run(["insert", "rule", "inet", self.table, self.chain, "ip", "saddr", clean_ip, "drop"])
        if res.returncode != 0:
            logger.error("nft block failed for %s: %s", clean_ip, res.stderr.strip())
            return False
        logger.info("Blocked %s via nftables", clean_ip)
        return True

    def unblock_ip(self, ip: str) -> bool:
        clean_ip = validate_ip(ip)
        res = self._run(["-a", "list", "chain", "inet", self.table, self.chain])
        if res.returncode != 0:
            return False
        for line in res.stdout.splitlines():
            if f"ip saddr {clean_ip} drop" in line and "# handle " in line:
                handle = line.split("# handle ")[-1].strip()
                self._run(["delete", "rule", "inet", self.table, self.chain, "handle", handle])
        return True


def detect_firewall_backend() -> FirewallBackend:
    """Select a working firewall backend in the current container."""
    for candidate in ("iptables", "iptables-legacy"):
        path = shutil.which(candidate)
        if path:
            probe = subprocess.run([path, "-L", "INPUT", "-n"], capture_output=True, text=True, check=False, timeout=5)
            if probe.returncode == 0:
                logger.info("Selected firewall backend: %s", candidate)
                return IptablesBackend(candidate)
    if shutil.which("nft"):
        probe = subprocess.run(["nft", "list", "tables"], capture_output=True, text=True, check=False, timeout=5)
        if probe.returncode == 0:
            logger.info("Selected firewall backend: nftables")
            return NftablesBackend()
    logger.warning("No working iptables/nftables kernel interface detected; defaulting to iptables wrapper.")
    return IptablesBackend("iptables")
