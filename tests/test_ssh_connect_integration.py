"""Integration tests for header SSH login against a real in-process SSH server.

Spins up a paramiko server on 127.0.0.1 with a generated host key and
exercises the TOFU host key lifecycle end to end: first-connect trust and
persistence, known-key acceptance, and changed-key rejection.
"""

from __future__ import annotations

import socket
import threading
import time
from unittest.mock import MagicMock

import paramiko
import pytest

from mcp_remote_ssh.server.connection import open_ssh_session
from mcp_remote_ssh.server.execute import ssh_execute
from mcp_remote_ssh.session import SessionStore

PASSWORD = 'test-pass-123'


class _PasswordServer(paramiko.ServerInterface):
    """Server that accepts exactly one user/password pair."""

    def check_auth_password(self, username, password):
        if username == 'root' and password == PASSWORD:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        thread = threading.Thread(target=self._exec, args=(channel, command), daemon=True)
        thread.start()
        return True

    def _exec(self, channel, command):
        channel.sendall(b'hello-from-ssh\n')
        channel.send_exit_status(0)
        # Closing immediately races the client handshake on Windows and
        # surfaces as "Channel closed" before stdout can be read.
        time.sleep(0.2)
        channel.close()


class FakeSSHServer:
    """Minimal paramiko SSH server bound to an ephemeral localhost port."""

    def __init__(self, host_key: paramiko.PKey, port: int = 0):
        self.key = host_key
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', port))
        self.listener.listen(5)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self._stop = threading.Event()
        self._transports: list[paramiko.Transport] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                continue
            transport = paramiko.Transport(conn)
            transport.add_server_key(self.key)
            try:
                transport.start_server(server=_PasswordServer())
            except paramiko.SSHException:
                transport.close()
                continue
            self._transports.append(transport)

    def stop(self):
        self._stop.set()
        self.listener.close()
        for transport in self._transports:
            transport.close()
        self._thread.join(timeout=2)


@pytest.fixture
def server():
    srv = FakeSSHServer(paramiko.ECDSAKey.generate())
    try:
        yield srv
    finally:
        srv.stop()


async def _connect(server, **kwargs):
    return await open_ssh_session(
        host='127.0.0.1',
        username='root',
        password=PASSWORD,
        port=server.port,
        **kwargs,
    )


class TestTofuLifecycle:
    @pytest.mark.asyncio
    async def test_first_connection_trusts_and_persists_key(self, server, tmp_path):
        kh = tmp_path / 'known_hosts'
        session = await _connect(server, known_hosts_path=str(kh))
        try:
            assert session.host == '127.0.0.1'
            content = kh.read_text()
            assert f'[127.0.0.1]:{server.port}' in content
            assert 'ecdsa-sha2' in content
        finally:
            session.close()

    @pytest.mark.asyncio
    async def test_second_connection_with_same_key_succeeds(self, server, tmp_path):
        kh = tmp_path / 'known_hosts'
        first = await _connect(server, known_hosts_path=str(kh))
        first.close()
        second = await _connect(server, known_hosts_path=str(kh))
        try:
            assert second.is_connected
        finally:
            second.close()

    @pytest.mark.asyncio
    async def test_changed_key_is_rejected(self, tmp_path):
        """The core TOFU guarantee: a different key for a known host must fail."""
        kh = tmp_path / 'known_hosts'
        original = FakeSSHServer(paramiko.ECDSAKey.generate())
        try:
            session = await _connect(original, known_hosts_path=str(kh))
            session.close()
        finally:
            original.stop()

        reimaged = FakeSSHServer(paramiko.ECDSAKey.generate(), port=original.port)
        try:
            with pytest.raises(paramiko.BadHostKeyException):
                await _connect(reimaged, known_hosts_path=str(kh))
        finally:
            reimaged.stop()

    @pytest.mark.asyncio
    async def test_wrong_password_fails_authentication(self, server, tmp_path):
        kh = tmp_path / 'known_hosts'
        with pytest.raises(paramiko.AuthenticationException):
            await open_ssh_session(
                host='127.0.0.1',
                username='root',
                password='wrong-password',
                port=server.port,
                known_hosts_path=str(kh),
            )


class TestHeaderLoginIntegration:
    @pytest.mark.asyncio
    async def test_execute_without_session_id_uses_headers(self, server, tmp_path, monkeypatch):
        kh = tmp_path / 'known_hosts'
        monkeypatch.setenv('MCP_REMOTE_SSH_KNOWN_HOSTS', str(kh))
        monkeypatch.setattr('mcp_remote_ssh.header_auth.http_request_available', lambda: True)
        monkeypatch.setattr(
            'mcp_remote_ssh.header_auth.read_request_headers',
            lambda: {
                'x-ssh-host': '127.0.0.1',
                'x-ssh-port': str(server.port),
                'x-ssh-user': 'root',
                'x-ssh-password': PASSWORD,
            },
        )
        store = SessionStore()
        monkeypatch.setattr(
            'mcp_remote_ssh.server.helpers.get_store',
            lambda ctx: store,
        )
        ctx = MagicMock()
        ctx.request_context.lifespan_context.sessions = store

        result = await ssh_execute(ctx, 'echo hi')
        try:
            assert result.exit_code == 0
            assert 'hello-from-ssh' in result.stdout
            assert PASSWORD not in result.stdout
            assert len(store) == 1
        finally:
            for info in store.list_all():
                session = store.get(info['session_id'])
                session.close()
                await store.remove(session.session_id)
