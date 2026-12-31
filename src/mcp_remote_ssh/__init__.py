import asyncio
import sys
from pathlib import Path

import click
from loguru import logger

from mcp_remote_ssh.http_auth import get_api_token, http_middleware_for_api_token

try:
    LOG_DIR = Path.home() / '.mcp_remote_ssh'
    LOG_DIR.mkdir(exist_ok=True)
    logger.add(LOG_DIR / 'log.log', rotation='10 MB')
except Exception as e:  # noqa: BLE001
    logger.error(f'Failed to set up logger directory: {e}')

if sys.platform == 'win32':
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())


_LOOPBACK_HOSTS = {'127.0.0.1', 'localhost', '::1'}


@click.command()
@click.option('--transport', type=click.Choice(['stdio', 'sse', 'streamable-http']), default='stdio')
@click.option('--host', default='127.0.0.1', help='Bind host for SSE / Streamable HTTP (default: loopback only)')
@click.option('--port', default=9810, help='Port to listen on for SSE or Streamable HTTP transport')
@click.option(
    '--expose',
    is_flag=True,
    default=False,
    help='Allow binding a non-loopback host on HTTP transports. WARNING: even with '
    'API_TOKEN set, SSH credentials travel in HTTP headers and a shared bearer token '
    'is not a substitute for TLS or network isolation. Pass --expose only when you '
    'accept that exposure.',
)
def main(
    transport: str,
    host: str,
    port: int,
    expose: bool,
) -> None:
    from mcp_remote_ssh.server import mcp

    if transport == 'stdio':
        asyncio.run(mcp.run_async(transport=transport))
    elif transport in ('sse', 'streamable-http'):
        # Keep --expose required for non-loopback binds even when API_TOKEN is
        # set: the token is a single shared secret, SSH passwords/keys ride in
        # request headers, and plaintext HTTP still leaks both if the port is
        # reachable. API_TOKEN authenticates callers; it does not make a public
        # bind safe on its own.
        if host not in _LOOPBACK_HOSTS and not expose:
            auth_note = (
                'API_TOKEN is set, but a shared bearer token does not replace TLS or network isolation'
                if get_api_token()
                else 'this server executes arbitrary commands and has no auth'
            )
            msg = (
                f'Refusing to bind {host} on the {transport} transport: {auth_note}. '
                'Pass --expose to accept network exposure, or bind a loopback host.'
            )
            raise click.UsageError(msg)
        middleware = http_middleware_for_api_token()
        asyncio.run(
            mcp.run_async(
                transport=transport,
                host=host,
                port=port,
                middleware=middleware or None,
            )
        )


if __name__ == '__main__':
    main()
