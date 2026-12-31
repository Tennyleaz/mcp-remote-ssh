"""Header-based SSH login and optional API_TOKEN bearer auth."""

from __future__ import annotations

import base64
from typing import Any
from unittest.mock import MagicMock

import paramiko
import pytest
from click.testing import CliRunner

from mcp_remote_ssh import main
from mcp_remote_ssh.header_auth import parse_header_login
from mcp_remote_ssh.http_auth import BearerTokenMiddleware, http_middleware_for_api_token
from mcp_remote_ssh.server.execute import ssh_execute
from mcp_remote_ssh.session import SessionStore, SSHSession

PASSWORD = 'header-secret-pw'
HOST = 'lab.example.com'
USER = 'admin'


def _headers(**overrides: str) -> dict[str, str]:
    headers = {
        'x-ssh-host': HOST,
        'x-ssh-user': USER,
        'x-ssh-password': PASSWORD,
    }
    headers.update({k.lower(): v for k, v in overrides.items()})
    return headers


def _http_ctx(store: SessionStore) -> MagicMock:
    ctx = MagicMock()
    ctx.request_context.lifespan_context.sessions = store
    return ctx


def _wire_exec(stdout: bytes = b'ok\n') -> None:
    """Patch SSHClient so header login never opens a real socket."""

    def fake_connect(self, **kwargs):
        transport = MagicMock()
        transport.is_active.return_value = True
        self.get_transport = lambda: transport  # noqa: ARG005

    def fake_exec(self, command, timeout=None):
        stdin = MagicMock()
        out = MagicMock()
        out.read.return_value = stdout
        out.channel.recv_exit_status.return_value = 0
        err = MagicMock()
        err.read.return_value = b''
        return stdin, out, err

    return fake_connect, fake_exec


@pytest.fixture
def mock_paramiko(monkeypatch):
    fake_connect, fake_exec = _wire_exec(stdout=f'pw={PASSWORD}\n'.encode())
    connects: list[dict[str, Any]] = []

    def tracking_connect(self, **kwargs):
        connects.append(kwargs)
        fake_connect(self, **kwargs)

    monkeypatch.setattr(paramiko.SSHClient, 'connect', tracking_connect)
    monkeypatch.setattr(paramiko.SSHClient, 'exec_command', fake_exec)
    monkeypatch.setattr(paramiko.SSHClient, 'load_host_keys', lambda self, path: None)
    monkeypatch.setattr(paramiko.SSHClient, 'set_missing_host_key_policy', lambda self, policy: None)
    return connects


@pytest.fixture
def http_headers(monkeypatch):
    state = {'headers': _headers(), 'http': True}

    monkeypatch.setattr('mcp_remote_ssh.header_auth.http_request_available', lambda: state['http'])
    monkeypatch.setattr('mcp_remote_ssh.header_auth.read_request_headers', lambda: state['headers'])
    monkeypatch.setattr(
        'mcp_remote_ssh.server.helpers.get_store',
        lambda ctx: ctx.request_context.lifespan_context.sessions,
    )
    return state


class TestHeaderLoginSuccess:
    @pytest.mark.asyncio
    async def test_omitted_session_id_logs_in_from_headers(self, mock_paramiko, http_headers):
        store = SessionStore()
        result = await ssh_execute(_http_ctx(store), 'echo hi')

        assert result.exit_code == 0
        assert len(store) == 1
        assert mock_paramiko[0]['hostname'] == HOST
        assert mock_paramiko[0]['username'] == USER
        assert mock_paramiko[0]['password'] == PASSWORD
        assert mock_paramiko[0]['port'] == 22
        # Header password is registered for output redaction
        assert PASSWORD not in result.stdout
        assert '***' in result.stdout

    @pytest.mark.asyncio
    async def test_reuses_connection_for_same_headers(self, mock_paramiko, http_headers):
        store = SessionStore()
        ctx = _http_ctx(store)
        await ssh_execute(ctx, 'echo one')
        await ssh_execute(ctx, 'echo two')
        assert len(mock_paramiko) == 1
        assert len(store) == 1

    @pytest.mark.asyncio
    async def test_different_credentials_do_not_share_connection(self, mock_paramiko, http_headers):
        store = SessionStore()
        ctx = _http_ctx(store)
        await ssh_execute(ctx, 'echo one')
        http_headers['headers'] = _headers(**{'x-ssh-password': 'other-password'})
        await ssh_execute(ctx, 'echo two')
        assert len(mock_paramiko) == 2
        assert len(store) == 2

    @pytest.mark.asyncio
    async def test_explicit_session_id_skips_headers(self, mock_paramiko, http_headers):
        store = SessionStore()
        session = SSHSession(host='explicit-host', username='root')
        transport = MagicMock()
        transport.is_active.return_value = True
        session.client = MagicMock()
        session.client.get_transport.return_value = transport
        stdin = MagicMock()
        out = MagicMock()
        out.read.return_value = b'explicit\n'
        out.channel.recv_exit_status.return_value = 0
        err = MagicMock()
        err.read.return_value = b''
        session.client.exec_command.return_value = (stdin, out, err)
        await store.add(session)

        result = await ssh_execute(_http_ctx(store), 'echo hi', session.session_id)
        assert result.stdout == 'explicit\n'
        assert mock_paramiko == []

    @pytest.mark.asyncio
    async def test_private_key_header_is_decoded(self, monkeypatch, http_headers):
        key = paramiko.RSAKey.generate(2048)
        from io import StringIO

        buf = StringIO()
        key.write_private_key(buf)
        pem = buf.getvalue()
        http_headers['headers'] = {
            'x-ssh-host': HOST,
            'x-ssh-user': USER,
            'x-ssh-private-key': base64.b64encode(pem.encode()).decode(),
        }

        seen: dict[str, Any] = {}

        def tracking_connect(self, **kwargs):
            seen.update(kwargs)
            transport = MagicMock()
            transport.is_active.return_value = True
            self.get_transport = lambda: transport

        def fake_exec(self, command, timeout=None):
            stdin = MagicMock()
            out = MagicMock()
            out.read.return_value = b'ok\n'
            out.channel.recv_exit_status.return_value = 0
            err = MagicMock()
            err.read.return_value = b''
            return stdin, out, err

        monkeypatch.setattr(paramiko.SSHClient, 'connect', tracking_connect)
        monkeypatch.setattr(paramiko.SSHClient, 'exec_command', fake_exec)
        monkeypatch.setattr(paramiko.SSHClient, 'load_host_keys', lambda self, path: None)
        monkeypatch.setattr(paramiko.SSHClient, 'set_missing_host_key_policy', lambda self, policy: None)
        monkeypatch.setattr(
            'mcp_remote_ssh.server.helpers.get_store',
            lambda ctx: ctx.request_context.lifespan_context.sessions,
        )

        store = SessionStore()
        result = await ssh_execute(_http_ctx(store), 'true')
        assert result.exit_code == 0
        assert 'pkey' in seen
        assert 'password' not in seen


class TestMissingHeaderFailure:
    def test_missing_host_fails_immediately(self):
        with pytest.raises(ValueError, match='X-SSH-Host'):
            parse_header_login({'x-ssh-user': USER, 'x-ssh-password': PASSWORD})

    def test_missing_user_fails_immediately(self):
        with pytest.raises(ValueError, match='X-SSH-User'):
            parse_header_login({'x-ssh-host': HOST, 'x-ssh-password': PASSWORD})

    def test_missing_auth_fails_immediately(self):
        with pytest.raises(ValueError, match='X-SSH-Password or X-SSH-Private-Key'):
            parse_header_login({'x-ssh-host': HOST, 'x-ssh-user': USER})

    @pytest.mark.asyncio
    async def test_tool_call_without_headers_fails(self, http_headers):
        http_headers['headers'] = {}
        store = SessionStore()
        with pytest.raises(ValueError, match='X-SSH-Host'):
            await ssh_execute(_http_ctx(store), 'echo hi')
        assert len(store) == 0

    @pytest.mark.asyncio
    async def test_stdio_without_session_id_fails(self, http_headers):
        http_headers['http'] = False
        store = SessionStore()
        with pytest.raises(ValueError, match='session_id is required'):
            await ssh_execute(_http_ctx(store), 'echo hi')


async def _call_bearer(token: str, headers: list[tuple[bytes, bytes]]) -> tuple[int, bool]:
    reached = {'ok': False}

    async def inner(scope, receive, send):
        reached['ok'] = True
        await send({'type': 'http.response.start', 'status': 204, 'headers': []})
        await send({'type': 'http.response.body', 'body': b''})

    status = {'code': 0}

    async def send(message):
        if message['type'] == 'http.response.start':
            status['code'] = message['status']

    async def receive():
        return {'type': 'http.request', 'body': b'', 'more_body': False}

    app = BearerTokenMiddleware(inner, token=token)
    await app(
        {'type': 'http', 'method': 'POST', 'path': '/mcp', 'headers': headers},
        receive,
        send,
    )
    return status['code'], reached['ok']


class TestBearerToken:
    @pytest.mark.asyncio
    async def test_valid_token_accepted(self):
        code, reached = await _call_bearer('s3cret-token', [(b'authorization', b'Bearer s3cret-token')])
        assert code == 204
        assert reached is True

    @pytest.mark.asyncio
    async def test_missing_token_rejected(self):
        code, reached = await _call_bearer('s3cret-token', [])
        assert code == 401
        assert reached is False

    @pytest.mark.asyncio
    async def test_wrong_token_rejected(self):
        code, reached = await _call_bearer('s3cret-token', [(b'authorization', b'Bearer wrong-token')])
        assert code == 401
        assert reached is False

    def test_token_unset_adds_no_middleware(self, monkeypatch):
        monkeypatch.delenv('API_TOKEN', raising=False)
        assert http_middleware_for_api_token() == []

    def test_empty_token_adds_no_middleware(self, monkeypatch):
        monkeypatch.setenv('API_TOKEN', '   ')
        assert http_middleware_for_api_token() == []

    def test_token_set_adds_middleware(self, monkeypatch):
        monkeypatch.setenv('API_TOKEN', 's3cret-token')
        middleware = http_middleware_for_api_token()
        assert len(middleware) == 1

    @pytest.mark.asyncio
    async def test_token_unset_allows_request_without_authorization(self):
        reached = {'ok': False}

        async def inner(scope, receive, send):
            reached['ok'] = True
            await send({'type': 'http.response.start', 'status': 204, 'headers': []})
            await send({'type': 'http.response.body', 'body': b''})

        status = {'code': 0}

        async def send(message):
            if message['type'] == 'http.response.start':
                status['code'] = message['status']

        async def receive():
            return {'type': 'http.request', 'body': b'', 'more_body': False}

        await inner({'type': 'http', 'headers': []}, receive, send)
        assert status['code'] == 204
        assert reached['ok'] is True


class TestExposeStillRequiredWithApiToken:
    def test_non_loopback_still_refused_when_api_token_set(self, monkeypatch):
        monkeypatch.setenv('API_TOKEN', 's3cret-token')
        result = CliRunner().invoke(main, ['--transport', 'streamable-http', '--host', '0.0.0.0'])
        assert result.exit_code != 0
        assert 'Refusing to bind' in result.output
        assert '--expose' in result.output
