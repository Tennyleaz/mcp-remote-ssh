from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from typing import TYPE_CHECKING

from loguru import logger

from mcp_remote_ssh.config import get_idle_ttl
from mcp_remote_ssh.session import SessionStore

if TYPE_CHECKING:
    from fastmcp import FastMCP


@dataclass
class LifespanContext:
    sessions: SessionStore


async def reap_idle_sessions(store: SessionStore, ttl: float) -> int:
    """Close and drop sessions idle longer than ``ttl`` seconds."""
    closed = 0
    for session in store.idle_sessions(ttl):
        sid = session.session_id
        errors = session.close()
        await store.remove(sid)
        closed += 1
        if errors:
            logger.warning(f'Idle session {sid} cleanup errors: {errors}')
        else:
            logger.debug(f'Reaped idle session {sid}')
    return closed


async def _idle_reaper(store: SessionStore, ttl: float) -> None:
    interval = min(60.0, max(ttl / 2, 1.0))
    while True:
        await asyncio.sleep(interval)
        try:
            await reap_idle_sessions(store, ttl)
        except Exception as exc:  # noqa: BLE001 -- keep the reaper alive
            logger.warning(f'Idle session reaper failed: {exc}')


@asynccontextmanager
async def lifespan(app: FastMCP) -> AsyncIterator[LifespanContext]:
    ctx = LifespanContext(sessions=SessionStore())
    ttl = get_idle_ttl()
    reaper: asyncio.Task[None] | None = None
    if ttl > 0:
        reaper = asyncio.create_task(_idle_reaper(ctx.sessions, float(ttl)))
    try:
        yield ctx
    finally:
        if reaper is not None:
            reaper.cancel()
            with suppress(asyncio.CancelledError):
                await reaper
        for info in ctx.sessions.list_all():
            sid = info['session_id']
            session = ctx.sessions.get(sid)
            errors = session.close()
            if errors:
                logger.warning(f'Session {sid} cleanup errors: {errors}')
            else:
                logger.debug(f'Cleaned up session {sid}')
