"""Idle SSH sessions on the shared gateway must be reaped."""

from __future__ import annotations

import time
from unittest.mock import MagicMock

import pytest

from mcp_remote_ssh.lifespan import reap_idle_sessions
from mcp_remote_ssh.session import SessionStore, SSHSession


@pytest.mark.asyncio
async def test_idle_session_is_closed_and_removed():
    store = SessionStore()
    session = SSHSession(host='h', username='root')
    session.client = MagicMock()
    session.header_reuse_key = 'abc'
    session.last_used = time.time() - 120
    await store.add(session)

    closed = await reap_idle_sessions(store, ttl=60)
    assert closed == 1
    assert len(store) == 0
    session.client.close.assert_called()


@pytest.mark.asyncio
async def test_recent_session_is_kept():
    store = SessionStore()
    session = SSHSession(host='h', username='root')
    session.client = MagicMock()
    session.header_reuse_key = 'abc'
    session.touch()
    await store.add(session)

    closed = await reap_idle_sessions(store, ttl=60)
    assert closed == 0
    assert len(store) == 1
    session.client.close.assert_not_called()
