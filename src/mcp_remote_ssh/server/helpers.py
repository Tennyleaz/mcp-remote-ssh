from __future__ import annotations

import asyncio
import functools
import importlib.util
from typing import Any

from fastmcp.exceptions import ToolError
from loguru import logger
from mcp_types import ElicitRequest, ElicitRequestFormParams, InputRequiredResult, ToolAnnotations
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from mcp_remote_ssh.config import host_is_allowed
from mcp_remote_ssh.session import SSHSession

# True when the optional `mcp-remote-ssh[tasks]` extra is installed. Tools may
# only be marked task=True when this is True -- FastMCP refuses to start a
# server that has task-enabled tools without the tasks extension registered.
TASKS_AVAILABLE = importlib.util.find_spec('fastmcp_tasks') is not None

# Shared tool annotation presets. The MCP spec defaults destructiveHint=true
# when absent, so every tool must set all four hints explicitly -- reuse one
# of these instead of spelling ToolAnnotations(...) out per tool.
READ_ONLY = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)
MUTATING = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)
DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)
OPEN_WORLD = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=True,
)
IDEMPOTENT = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

_HEADER_REQUIRED = (
    'SSH login is taken only from HTTP request headers. Confirm the MCP client '
    'has set X-SSH-Host, X-SSH-User, and X-SSH-Password or X-SSH-Private-Key.'
)


def get_store(ctx: Any):
    """Retrieve the SessionStore from the lifespan context."""
    return ctx.request_context.lifespan_context.sessions


def _header_login_material(ctx: Any):
    from mcp_remote_ssh.header_auth import (
        http_request_available,
        mcp_client_scope,
        parse_header_login,
        read_request_headers,
    )

    if not http_request_available():
        raise ValueError(_HEADER_REQUIRED)

    headers = read_request_headers()
    login = parse_header_login(headers)
    if not host_is_allowed(login.host):
        msg = f'Host {login.host!r} is not in MCP_REMOTE_SSH_ALLOWED_HOSTS'
        raise ValueError(msg)
    reuse_key = login.reuse_key(mcp_client_scope(headers))
    return login, reuse_key


async def resolve_session(ctx: Any) -> SSHSession:
    """Open or reuse the SSH session bound to the current request headers."""
    session = await _get_or_create_header_session(ctx)
    session.touch()
    return session


async def resolve_existing_session(ctx: Any) -> SSHSession | None:
    """Return the header-bound session if it already exists; do not connect."""
    _login, reuse_key = _header_login_material(ctx)
    session = get_store(ctx).get_by_header_key(reuse_key)
    if session is not None:
        session.touch()
    return session


async def get_connected_session(ctx: Any) -> SSHSession:
    """Retrieve an SSH session and raise if it is no longer connected."""
    session = await resolve_session(ctx)
    require_connected(session)
    return session


async def get_shell_session(ctx: Any) -> SSHSession:
    """Retrieve an SSH session and raise if it has no interactive shell."""
    session = await resolve_session(ctx)
    require_shell(session)
    return session


def require_connected(session: SSHSession) -> None:
    """Raise if the SSH session is no longer connected."""
    if not session.is_connected:
        msg = f'SSH session to {session.host} is disconnected. Retry the tool so header login can reconnect.'
        raise RuntimeError(msg)


async def _get_or_create_header_session(ctx: Any) -> SSHSession:
    """Open or reuse an SSH session from the current HTTP request headers."""
    from mcp_remote_ssh.header_auth import load_private_key
    from mcp_remote_ssh.server.connection import open_ssh_session

    login, reuse_key = _header_login_material(ctx)
    store = get_store(ctx)

    async with store.header_connect_lock:
        existing = store.get_by_header_key(reuse_key)
        if existing is not None and existing.is_connected:
            return existing
        if existing is not None:
            existing.close()
            await store.remove(existing.session_id)

        pkey = None
        if login.private_key_pem:
            pkey = load_private_key(login.private_key_pem, login.passphrase)

        session = await open_ssh_session(
            host=login.host,
            username=login.username,
            port=login.port,
            password=login.password,
            pkey=pkey,
            allow_agent_fallback=False,
        )
        session.header_reuse_key = reuse_key
        if login.password:
            session.register_secret_value(login.password)
        if login.passphrase:
            session.register_secret_value(login.passphrase)
        if login.private_key_pem:
            session.register_secret_value(login.private_key_pem)
        if login.private_key_b64:
            session.register_secret_value(login.private_key_b64)
        await store.add(session)
        logger.info(
            f'Header login connected to {login.username}@{login.host}:{login.port} as session {session.session_id}'
        )
        return session


def require_shell(session: SSHSession) -> None:
    """Raise if the session has no interactive shell open."""
    if not session.has_shell:
        msg = 'No interactive shell on this connection. Use ssh_shell_open to start one.'
        raise RuntimeError(msg)


async def run_sync(fn, /, *args, **kwargs):
    """Run a blocking callable in the default thread-pool executor."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, functools.partial(fn, *args, **kwargs))


# --- Destructive-operation confirmation (MRTR, SEP-2322) -------------------

_CONFIRM_SCHEMA = {
    'type': 'object',
    'properties': {
        'ok': {
            'type': 'boolean',
            'description': 'Proceed with this operation?',
        }
    },
    'required': ['ok'],
}


def _is_modern_protocol(ctx: Any) -> bool:
    """True when the negotiated protocol era uses Multi Round-Trip Requests
    (2026-07-28+) instead of server-initiated elicitation."""
    version = getattr(getattr(ctx, 'request_context', None), 'protocol_version', None)
    return version in MODERN_PROTOCOL_VERSIONS


async def request_confirmation(ctx: Any, message: str, *, key: str = 'confirm') -> InputRequiredResult | None:
    """Dual-era confirmation guard for destructive operations. Fails closed.

    Modern protocol (MRTR): on the first round returns an InputRequiredResult
    that the calling tool MUST return to the client unchanged; the client
    re-invokes the tool with the answer in ctx.input_responses, which this
    guard then validates. Legacy protocol: performs an imperative ctx.elicit()
    round-trip inline.

    Returns None when the operation may proceed. Raises ToolError when the
    user declined, cancelled, or dismissed the question.

    Tool-side usage:

        guard = await request_confirmation(ctx, 'Overwrite /etc/app/config?')
        if guard is not None:
            return guard  # question sent; tool will be re-invoked with the answer
    """
    if _is_modern_protocol(ctx):
        responses = ctx.input_responses
        if not responses:
            return InputRequiredResult(
                result_type='input_required',
                input_requests={
                    key: ElicitRequest(
                        params=ElicitRequestFormParams(
                            message=message,
                            requested_schema=_CONFIRM_SCHEMA,
                        ),
                    )
                },
            )
        answer = responses.get(key)
        granted = (
            answer is not None
            and getattr(answer, 'action', None) == 'accept'
            and bool((getattr(answer, 'content', None) or {}).get('ok'))
        )
        if not granted:
            raise ToolError(f'Operation cancelled by user: {message}')
        return None

    # Legacy protocol: imperative elicitation round-trip
    result = await ctx.elicit(message, response_type=bool)
    accepted = getattr(result, 'action', None) == 'accept' and bool(getattr(result, 'data', False))
    if not accepted:
        raise ToolError(f'Operation cancelled by user: {message}')
    return None
