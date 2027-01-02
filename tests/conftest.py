from __future__ import annotations


def bind_session(monkeypatch, session):
    """Make tool calls use ``session`` instead of opening a header login."""

    async def fake_resolve(ctx):
        session.touch()
        return session

    async def fake_existing(ctx):
        session.touch()
        return session

    monkeypatch.setattr('mcp_remote_ssh.server.helpers.resolve_session', fake_resolve)
    monkeypatch.setattr('mcp_remote_ssh.server.connection.resolve_existing_session', fake_existing)
    return session
