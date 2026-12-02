"""FastAPI application entrypoint for the SentinelNet Responder service."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query

from .config import get_settings
from .engine import ResponderEngine
from .firewall import detect_firewall_backend, validate_ip
from .models import ActionResponse, AlertRecord, AllowlistRequest, BlockedIPRecord
from .notifier import Notifier

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

settings = get_settings()
firewall = detect_firewall_backend()
notifier = Notifier(settings)
engine = ResponderEngine(settings=settings, firewall=firewall, notifier=notifier)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await engine.start()
    try:
        yield
    finally:
        await engine.stop()


app = FastAPI(
    title="SentinelNet Responder API",
    description="Automated Suricata EVE alert scoring and iptables/nftables containment service",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "firewall_backend": firewall.name,
        "blocked_count": len(engine.get_blocked()),
        "alerts_buffered": len(engine.get_alerts(limit=settings.max_alerts_in_memory)),
    }


@app.get("/alerts", response_model=list[AlertRecord])
async def list_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    ip: Optional[str] = Query(default=None),
    severity: Optional[int] = Query(default=None, ge=1, le=3),
) -> list[AlertRecord]:
    return engine.get_alerts(limit=limit, ip=ip, severity=severity)


@app.get("/blocked", response_model=list[BlockedIPRecord])
async def list_blocked() -> list[BlockedIPRecord]:
    return engine.get_blocked()


@app.post("/unblock/{ip}", response_model=ActionResponse)
async def unblock_ip(ip: str) -> ActionResponse:
    try:
        clean_ip = validate_ip(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {ip}") from exc

    removed = await engine.unblock_ip(clean_ip)
    detail = (
        f"IP {clean_ip} unblocked and removed from firewall"
        if removed
        else f"IP {clean_ip} was not actively tracked; firewall rule cleared if present"
    )
    return ActionResponse(status="unblocked", ip=clean_ip, detail=detail)


@app.get("/allowlist", response_model=list[str])
async def get_allowlist() -> list[str]:
    return engine.get_allowlist()


@app.post("/allowlist", response_model=ActionResponse)
async def add_to_allowlist(req: AllowlistRequest) -> ActionResponse:
    try:
        clean_ip = await engine.add_allowlist(req.ip, reason=req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {req.ip}") from exc
    return ActionResponse(
        status="allowlisted",
        ip=clean_ip,
        detail=f"IP {clean_ip} added to allowlist (any active block removed)",
    )
