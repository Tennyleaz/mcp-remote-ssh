from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import paramiko
from fastmcp import Context
from loguru import logger

from mcp_remote_ssh.config import get_host_key_policy, get_known_hosts_path
from mcp_remote_ssh.server import mcp
from mcp_remote_ssh.server.helpers import DESTRUCTIVE, get_store, resolve_existing_session, run_sync
from mcp_remote_ssh.session import SSHSession

# Serializes known_hosts access across concurrent first-time connections so
# simultaneous TOFU saves cannot clobber each other's entries. Reentrant:
# _apply_host_key_policy acquires it for the load, and _connect holds it
# across the whole policy+connect sequence because paramiko's AutoAddPolicy
# saves new keys to known_hosts DURING connect().
_KNOWN_HOSTS_LOCK = threading.RLock()

_VALID_POLICIES = ('tofu', 'strict')


def _prepare_known_hosts(path: Path) -> None:
    """Ensure the known_hosts file (and its parent dir) exists."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=True)


def _apply_host_key_policy(client: paramiko.SSHClient, policy: str, known_hosts: Path) -> None:
    """Configure host key verification on the client.

    - 'tofu' (default): trust-on-first-use. Unknown keys are accepted once and
      persisted to the known_hosts file; a *changed* key for a known host is
      rejected (paramiko raises BadHostKeyException).
    - 'strict': only hosts already present in known_hosts may connect
      (paramiko RejectPolicy for unknown keys, BadHostKeyException on change).
    """
    with _KNOWN_HOSTS_LOCK:
        _prepare_known_hosts(known_hosts)
        client.load_host_keys(str(known_hosts))
    if policy == 'strict':
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        # AutoAddPolicy persists new keys automatically because load_host_keys()
        # recorded the file as the client's host_keys filename.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # noqa: S507


async def open_ssh_session(
    *,
    host: str,
    username: str,
    port: int = 22,
    password: str = '',
    key_path: str = '',
    pkey: paramiko.PKey | None = None,
    timeout: int = 60,
    host_key_policy: str = '',
    known_hosts_path: str = '',
    allow_agent_fallback: bool = False,
) -> SSHSession:
    """Open an SSH connection and return an unstored SSHSession.

    Header login is the only public path. ``allow_agent_fallback`` stays
    false so missing header credentials never fall back to the agent or
    default key files.
    """
    policy = (host_key_policy or get_host_key_policy()).strip().lower()
    if policy not in _VALID_POLICIES:
        msg = f'host_key_policy must be one of {", ".join(_VALID_POLICIES)}; got {policy!r}'
        raise ValueError(msg)
    known_hosts = Path(known_hosts_path).expanduser() if known_hosts_path else get_known_hosts_path()

    session = SSHSession(host=host, username=username, port=port)

    connect_kwargs: dict[str, Any] = {
        'hostname': host,
        'port': port,
        'username': username,
        'timeout': timeout,
        'allow_agent': False,
        'look_for_keys': False,
    }
    if pkey is not None:
        connect_kwargs['pkey'] = pkey
    elif key_path:
        connect_kwargs['key_filename'] = key_path
        connect_kwargs['look_for_keys'] = True
    elif password:
        connect_kwargs['password'] = password
    elif allow_agent_fallback:
        connect_kwargs['allow_agent'] = True
        connect_kwargs['look_for_keys'] = True
    else:
        msg = 'SSH login requires a password or private key'
        raise ValueError(msg)

    def _connect() -> None:
        try:
            # Hold the known_hosts lock across policy setup AND connect: the
            # AutoAddPolicy save inside connect() must not interleave with another
            # first-time connect's known_hosts write (last writer would silently
            # drop the other's new entry).
            with _KNOWN_HOSTS_LOCK:
                _apply_host_key_policy(session.client, policy, known_hosts)
                session.client.connect(**connect_kwargs)
        except OSError as exc:
            # DNS failures, refused connections, timeouts: name the host so an
            # agent juggling several connections can tell which one failed.
            # Auth and host-key errors keep their specific paramiko types.
            msg = f'Failed to connect to {username}@{host}:{port}: {exc}'
            raise RuntimeError(msg) from exc

    await run_sync(_connect)
    session.touch()
    return session


@mcp.tool(annotations=DESTRUCTIVE)
async def ssh_close_session(ctx: Context) -> str:
    """Close the SSH session bound to the current request headers and release
    its resources (shell and SFTP). WARNING: this kills any running processes
    in the session.

    Returns:
        Confirmation message.
    """
    store = get_store(ctx)
    session = await resolve_existing_session(ctx)
    if session is None:
        return 'No active SSH session for the configured headers.'
    sid = session.session_id
    errors = session.close()
    await store.remove(sid)
    logger.info(f'Closed session {sid} to {session.host}')
    if errors:
        return f'Session to {session.host} closed with warnings: {"; ".join(errors)}'
    return f'Session to {session.host} closed.'
