from __future__ import annotations

import asyncio
import base64
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import paramiko
from loguru import logger

# Derived-form redaction (issue #3): the minimum secret length for which
# base64/hex/reversed forms are registered. Below this, encoded forms are
# short enough to appear in ordinary output by coincidence.
_DERIVED_MIN_LENGTH = 8


def _derived_forms(value: str) -> list[str]:
    """Common encodings an agent could use to echo a secret past literal
    redaction: standard base64 (padded), hex, and reversed. Substring
    slicing and character-by-character emission remain out of scope -- no
    output filter can catch those without drowning in false positives."""
    if not value or len(value) < _DERIVED_MIN_LENGTH:
        return []
    raw = value.encode('utf-8', errors='replace')
    return [
        base64.b64encode(raw).decode('ascii'),
        raw.hex(),
        value[::-1],
    ]


@dataclass
class SSHSession:
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    host: str = ''
    username: str = ''
    port: int = 22
    connected_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)

    client: paramiko.SSHClient = field(default_factory=paramiko.SSHClient, repr=False)
    _shell_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _shell_channel: paramiko.Channel | None = field(default=None, repr=False)
    _shell_buffer: str = field(default='', repr=False)
    _sftp: paramiko.SFTPClient | None = field(default=None, repr=False)
    _secrets: dict[str, str] = field(default_factory=dict, repr=False)
    _redact_only: list[str] = field(default_factory=list, repr=False)
    # In-memory reuse key for header-derived sessions. Never logged and never
    # included in summaries returned to callers.
    header_reuse_key: str = field(default='', repr=False)

    def touch(self) -> None:
        self.last_used = time.time()

    def register_secret_value(self, value: str) -> None:
        """Register a raw secret value for output redaction without injecting
        it as an environment variable (unlike _secrets). Derived encodings
        (base64/hex/reversed) are registered alongside, so an agent echoing
        the secret through a common transformation is still redacted."""
        if value and value not in self._redact_only:
            self._redact_only.append(value)
        self._register_derived_forms(value)

    def register_secrets(self, secrets: dict[str, str]) -> None:
        """Load secrets that are exported into remote sessions AND redacted
        from output, including their derived encodings."""
        self._secrets.update(secrets)
        for value in secrets.values():
            self._register_derived_forms(value)

    def _register_derived_forms(self, value: str) -> None:
        for form in _derived_forms(value):
            if form not in self._redact_only:
                self._redact_only.append(form)

    def redact(self, text: str) -> str:
        """Replace any known secret values with '***' in the given text.
        Processes longest values first to avoid partial-match corruption."""
        values = [v for v in [*self._secrets.values(), *self._redact_only] if v]
        for value in sorted(values, key=len, reverse=True):
            if value in text:
                text = text.replace(value, '***')
        return text

    @property
    def is_connected(self) -> bool:
        transport = self.client.get_transport()
        return transport is not None and transport.is_active()

    @property
    def has_shell(self) -> bool:
        return self._shell_channel is not None and not self._shell_channel.closed

    @property
    def sftp(self) -> paramiko.SFTPClient:
        if self._sftp is None:
            self._sftp = self.client.open_sftp()
        else:
            channel = self._sftp.get_channel()
            if channel is None or channel.closed:
                # server-side close: get_channel() can return None
                self._sftp = self.client.open_sftp()
        return self._sftp

    def shell_open(self, term: str = 'xterm', width: int = 200, height: int = 50) -> None:
        with self._shell_lock:
            if self.has_shell:
                return
            self._shell_channel = self.client.invoke_shell(term=term, width=width, height=height)
            self._shell_channel.settimeout(0.1)
            self._shell_buffer = ''

    def shell_send(self, data: str) -> None:
        with self._shell_lock:
            if not self.has_shell:
                msg = 'No interactive shell open. Call shell_open first.'
                raise RuntimeError(msg)
            self._shell_channel.sendall(data.encode())

    def shell_read(self, max_bytes: int = 65536) -> str:
        with self._shell_lock:
            if not self.has_shell:
                msg = 'No interactive shell open. Call shell_open first.'
                raise RuntimeError(msg)
            chunks: list[str] = []
            while self._shell_channel.recv_ready():
                try:
                    data = self._shell_channel.recv(max_bytes)
                    if data:
                        chunks.append(data.decode(errors='replace'))
                except TimeoutError:
                    break
            new_data = ''.join(chunks)
            self._shell_buffer += new_data
            if len(self._shell_buffer) > 500_000:
                self._shell_buffer = self._shell_buffer[-500_000:]
            return new_data

    def shell_read_buffer(self, lines: int = 100) -> str:
        self.shell_read()
        all_lines = self._shell_buffer.splitlines()
        tail = all_lines[-lines:] if len(all_lines) > lines else all_lines
        return '\n'.join(tail)

    def summary(self) -> dict[str, Any]:
        uptime = int(time.time() - self.connected_at)
        return {
            'host': self.host,
            'username': self.username,
            'port': self.port,
            'connected': self.is_connected,
            'shell_open': self.has_shell,
            'uptime_seconds': uptime,
        }

    def close(self) -> list[str]:
        """Close all resources. Returns list of warnings for any failures."""
        errors: list[str] = []

        if self._sftp is not None:
            try:
                self._sftp.close()
            except Exception as e:  # noqa: BLE001
                errors.append(f'SFTP: {e}')
            self._sftp = None

        if self._shell_channel is not None:
            try:
                self._shell_channel.close()
            except Exception as e:  # noqa: BLE001
                errors.append(f'Shell: {e}')
            self._shell_channel = None

        try:
            self.client.close()
        except Exception as e:  # noqa: BLE001
            errors.append(f'SSH: {e}')

        if errors:
            logger.warning(f'Session {self.session_id} close warnings: {"; ".join(errors)}')
        return errors


class SessionStore:
    """Store for active SSH sessions, keyed internally and by header reuse key."""

    def __init__(self) -> None:
        self._sessions: dict[str, SSHSession] = {}
        self._header_keys: dict[str, str] = {}
        self._lock = asyncio.Lock()
        self.header_connect_lock = asyncio.Lock()

    async def add(self, session: SSHSession) -> None:
        async with self._lock:
            self._sessions[session.session_id] = session
            if session.header_reuse_key:
                self._header_keys[session.header_reuse_key] = session.session_id

    def get(self, session_id: str) -> SSHSession:
        session = self._sessions.get(session_id)
        if session is None:
            msg = 'SSH session is not available. Confirm the client has set the X-SSH-* headers.'
            raise ValueError(msg)
        return session

    def get_by_header_key(self, reuse_key: str) -> SSHSession | None:
        session_id = self._header_keys.get(reuse_key)
        if session_id is None:
            return None
        return self._sessions.get(session_id)

    async def remove(self, session_id: str) -> SSHSession | None:
        async with self._lock:
            session = self._sessions.pop(session_id, None)
            if session is not None and session.header_reuse_key:
                current = self._header_keys.get(session.header_reuse_key)
                if current == session_id:
                    del self._header_keys[session.header_reuse_key]
            return session

    def list_all(self) -> list[dict[str, Any]]:
        return [s.summary() | {'session_id': s.session_id} for s in self._sessions.values()]

    def idle_sessions(self, ttl: float, now: float | None = None) -> list[SSHSession]:
        cutoff = (now if now is not None else time.time()) - ttl
        return [session for session in self._sessions.values() if session.last_used < cutoff]

    def __len__(self) -> int:
        return len(self._sessions)
