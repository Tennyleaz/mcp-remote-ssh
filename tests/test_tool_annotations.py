"""Every registered tool must declare full MCP tool annotations.

The MCP spec defaults destructiveHint=true when absent, so an unannotated
tool is treated as destructive by clients. All four hints must be set
explicitly on every tool in this server.
"""

from __future__ import annotations

import asyncio

from mcp_remote_ssh.server import mcp

REMOVED_TOOLS = {
    'ssh_connect',
    'ssh_list_sessions',
    'ssh_sudo_execute',
    'ssh_upload_file',
    'ssh_download_file',
    'ssh_load_env_file',
    'ssh_clear_secrets',
    'ssh_start_recording',
    'ssh_stop_recording',
    'ssh_get_transcript',
    'ssh_save_transcript',
    'ssh_forward_port',
    'ssh_list_forwards',
    'ssh_close_forward',
}

KEPT_TOOLS = {
    'ssh_execute',
    'ssh_close_session',
    'ssh_read_remote_file',
    'ssh_write_remote_file',
    'ssh_list_remote_dir',
    'ssh_shell_open',
    'ssh_shell_send',
    'ssh_shell_read',
    'ssh_shell_send_control',
    'ssh_shell_wait',
}


def _all_tools():
    return asyncio.run(mcp.list_tools())


def test_every_tool_has_annotations():
    tools = _all_tools()
    assert tools, 'no tools registered'
    missing = [t.name for t in tools if t.annotations is None]
    assert not missing, f'tools without annotations: {missing}'


def test_every_tool_sets_all_four_hints():
    for tool in _all_tools():
        a = tool.annotations
        assert a.read_only_hint is not None, f'{tool.name}: read_only_hint unset'
        assert a.destructive_hint is not None, f'{tool.name}: destructive_hint unset'
        assert a.idempotent_hint is not None, f'{tool.name}: idempotent_hint unset'
        assert a.open_world_hint is not None, f'{tool.name}: open_world_hint unset'


def test_expected_hints_on_representative_tools():
    tools = {t.name: t.annotations for t in _all_tools()}

    read_only = ['ssh_shell_read', 'ssh_read_remote_file']
    for name in read_only:
        assert tools[name].read_only_hint is True, name

    destructive = ['ssh_close_session', 'ssh_write_remote_file']
    for name in destructive:
        assert tools[name].destructive_hint is True, name

    open_world = ['ssh_execute']
    for name in open_world:
        assert tools[name].open_world_hint is True, name


def test_no_contradictory_hints():
    """A tool must never claim to be read-only AND destructive, and open-world
    tools (arbitrary effect) must not claim to be read-only."""
    for tool in _all_tools():
        a = tool.annotations
        assert not (a.read_only_hint and a.destructive_hint), f'{tool.name}: read-only + destructive'
        if a.open_world_hint:
            assert not a.read_only_hint, f'{tool.name}: open-world but read-only'


def test_gateway_tool_surface():
    names = {t.name for t in _all_tools()}
    assert names == KEPT_TOOLS
    assert names.isdisjoint(REMOVED_TOOLS)


def test_tools_do_not_accept_session_id_or_passwords():
    for tool in _all_tools():
        props = (tool.parameters or {}).get('properties') or {}
        assert 'session_id' not in props, tool.name
        assert 'password' not in props, tool.name
        assert 'sudo_password' not in props, tool.name
        assert 'key_path' not in props, tool.name
