"""Opt-in Solana screening through GoPlus only."""

import asyncio
import logging
import os
from typing import Literal, get_args
from contextlib import asynccontextmanager

import base58
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from advisory import GoPlus

router = APIRouter()
logger = logging.getLogger(__name__)
Event = Literal["login", "create_deal"]


def valid(address):
    return (
        isinstance(address, str)
        and 32 <= len(address) <= 44
        and all(c in "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" for c in address)
        and len(base58.b58decode(address)) == 32
    )


class Query(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event: Event
    addresses: list[str] = Field(min_length=1, max_length=2)

    @model_validator(mode="after")
    def public_keys(self):
        if len(self.addresses) != (1 if self.event == "login" else 2):
            raise ValueError("Unexpected number of addresses for this event")
        if not all(map(valid, self.addresses)):
            raise ValueError("Expected Solana public keys")
        return self


@asynccontextmanager
async def lifespan(app):
    enabled = os.getenv("WALLET_ENABLED") == "1" and os.getenv("WALLET_GOPLUS") == "1"
    events = {
        item.strip()
        for item in os.getenv("WALLET_GOPLUS_EVENTS", "login,create_deal").split(",")
        if item.strip()
    }
    allowed = set(get_args(Event))
    if events - allowed:
        logger.warning("Unknown event in WALLET_GOPLUS_EVENTS ignored")
    app.state.wallet_events = events & allowed
    app.state.wallet = None
    if enabled:
        try:
            app.state.wallet = GoPlus(int(os.getenv("WALLET_GOPLUS_RPM", "95")))
        except ValueError:
            logger.error("Invalid WALLET_GOPLUS_RPM, wallet checks disabled")
    yield


@router.get("/wallet/status")
async def status(request: Request):
    return {
        "enabled": request.app.state.wallet is not None,
        "provider": "goplus",
        "limits": request.app.state.wallet.limits() if request.app.state.wallet else None,
        "events": sorted(request.app.state.wallet_events),
    }


@router.post("/wallet/check")
async def check_wallets(query: Query, request: Request):
    service = request.app.state.wallet
    if service is None:
        raise HTTPException(503, "Wallet screening disabled")
    if query.event not in request.app.state.wallet_events:
        return Response(status_code=204)
    keys = list(dict.fromkeys(query.addresses))
    replies = await asyncio.gather(*(service.lookup(key) for key in keys))
    by_key = dict(zip(keys, replies))
    return {"network": "solana", "results": [{"address": key, **by_key[key]} for key in query.addresses]}
