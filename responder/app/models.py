"""Pydantic models for the SentinelNet Responder REST API."""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class AlertRecord(BaseModel):
    timestamp: str
    offending_ip: str
    src_ip: str
    dest_ip: str
    src_port: Optional[int] = None
    dest_port: Optional[int] = None
    proto: Optional[str] = None
    signature: str
    signature_id: Optional[int] = None
    category: str = "Unknown"
    suricata_severity: int = 3
    score_added: int
    cumulative_score: int


class BlockedIPRecord(BaseModel):
    ip: str
    blocked_at: str
    expires_at: str
    remaining_seconds: int
    score: int
    reason: str
    backend: str


class AllowlistRequest(BaseModel):
    ip: str = Field(..., description="IPv4/IPv6 address to add to the permanent allowlist")
    reason: str = Field(default="manual_api", description="Reason for allowlisting")


class ActionResponse(BaseModel):
    status: str
    ip: str
    detail: str
