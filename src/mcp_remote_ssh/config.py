"""Environment-driven gateway settings."""

from __future__ import annotations

import os
from pathlib import Path


def _int_env(name: str, default: int, minimum: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError:
        return default
    return value if value >= minimum else default


def get_idle_ttl() -> int:
    """Seconds of inactivity before a header-derived SSH session is closed.

    ``0`` disables idle reaping. Default is 30 minutes.
    """
    return _int_env('MCP_REMOTE_SSH_IDLE_TTL', 1800, minimum=0)


def get_known_hosts_path() -> Path:
    raw = os.environ.get('MCP_REMOTE_SSH_KNOWN_HOSTS', '').strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / '.ssh' / 'known_hosts'


def get_host_key_policy() -> str:
    policy = os.environ.get('MCP_REMOTE_SSH_HOST_KEY_POLICY', 'tofu').strip().lower() or 'tofu'
    if policy not in ('tofu', 'strict'):
        msg = "MCP_REMOTE_SSH_HOST_KEY_POLICY must be 'tofu' or 'strict'"
        raise ValueError(msg)
    return policy


def get_allowed_hosts() -> set[str] | None:
    """Return the host allowlist, or None when every host is permitted."""
    raw = os.environ.get('MCP_REMOTE_SSH_ALLOWED_HOSTS', '').strip()
    if not raw:
        return None
    return {item.strip().lower() for item in raw.split(',') if item.strip()}


def host_is_allowed(host: str) -> bool:
    allowed = get_allowed_hosts()
    if allowed is None:
        return True
    return host.strip().lower() in allowed
