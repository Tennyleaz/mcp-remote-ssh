"""Tests for host key verification policies."""

from __future__ import annotations

from unittest.mock import MagicMock

import paramiko
import pytest

from mcp_remote_ssh.server.connection import _apply_host_key_policy, open_ssh_session


class TestApplyHostKeyPolicy:
    def test_strict_loads_known_hosts_and_rejects_unknown(self, tmp_path):
        client = MagicMock(spec=paramiko.SSHClient)
        _apply_host_key_policy(client, 'strict', tmp_path / 'kh')
        client.load_host_keys.assert_called_once_with(str(tmp_path / 'kh'))
        policy = client.set_missing_host_key_policy.call_args[0][0]
        assert isinstance(policy, paramiko.RejectPolicy)
        assert (tmp_path / 'kh').exists()

    def test_tofu_loads_known_hosts_and_autoadds(self, tmp_path):
        client = MagicMock(spec=paramiko.SSHClient)
        _apply_host_key_policy(client, 'tofu', tmp_path / 'kh')
        client.load_host_keys.assert_called_once_with(str(tmp_path / 'kh'))
        policy = client.set_missing_host_key_policy.call_args[0][0]
        assert isinstance(policy, paramiko.AutoAddPolicy)
        assert (tmp_path / 'kh').exists()

    def test_tofu_creates_missing_parent_dirs(self, tmp_path):
        client = MagicMock(spec=paramiko.SSHClient)
        nested = tmp_path / 'a' / 'b' / 'known_hosts'
        _apply_host_key_policy(client, 'tofu', nested)
        assert nested.exists()

    def test_tofu_persists_new_key_end_to_end(self, tmp_path):
        """A genuinely new key offered to a TOFU client must be written to
        the known_hosts file -- the trust-on-first-use contract."""
        kh = tmp_path / 'known_hosts'
        kh.touch()
        client = paramiko.SSHClient()
        client._transport = MagicMock()  # AutoAddPolicy logs via the transport
        client.load_host_keys(str(kh))
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # noqa: S507

        key = paramiko.ECDSAKey.generate()
        client._policy.missing_host_key(client, 'lab-host.example.com', key)

        content = kh.read_text()
        assert 'lab-host.example.com' in content
        assert 'ecdsa-sha2-nistp256' in content


class TestOpenSshSessionPolicy:
    def _disable_connect(self, monkeypatch):
        monkeypatch.setattr(paramiko.SSHClient, 'connect', lambda self, **kw: None)

    @pytest.mark.asyncio
    async def test_invalid_policy_rejected_before_connect(self, monkeypatch):
        calls = []
        monkeypatch.setattr(paramiko.SSHClient, 'connect', lambda self, **kw: calls.append(kw))
        with pytest.raises(ValueError, match='host_key_policy'):
            await open_ssh_session(host='h', username='root', password='x', host_key_policy='yolo')
        assert calls == []

    @pytest.mark.asyncio
    async def test_default_policy_is_tofu(self, monkeypatch, tmp_path):
        self._disable_connect(monkeypatch)
        loaded = []
        monkeypatch.setattr(paramiko.SSHClient, 'load_host_keys', lambda self, p: loaded.append(p))
        monkeypatch.setattr(paramiko.SSHClient, 'set_missing_host_key_policy', lambda self, p: None)
        await open_ssh_session(
            host='h',
            username='root',
            password='x',
            known_hosts_path=str(tmp_path / 'kh'),
        )
        assert loaded == [str(tmp_path / 'kh')]

    @pytest.mark.asyncio
    async def test_ignore_policy_is_rejected(self, monkeypatch, tmp_path):
        self._disable_connect(monkeypatch)
        with pytest.raises(ValueError, match='host_key_policy'):
            await open_ssh_session(
                host='h',
                username='root',
                password='x',
                host_key_policy='ignore',
                known_hosts_path=str(tmp_path / 'kh'),
            )
