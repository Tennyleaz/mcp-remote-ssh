"""Required bearer-token gate for HTTP transports.

Every HTTP request must carry ``Authorization: Bearer <API_TOKEN>``. The
token authenticates access to the MCP server only; it is never mapped to
an SSH account or host.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

from starlette.types import ASGIApp, Receive, Scope, Send

_UNAUTHORIZED_BODY = b'{"error":"unauthorized"}'


def get_api_token() -> str:
    """Return the configured API token, or empty when unset."""
    return os.environ.get('API_TOKEN', '').strip()


def require_api_token() -> str:
    """Return the API token or raise if the HTTP gateway cannot start."""
    token = get_api_token()
    if not token:
        msg = 'API_TOKEN must be set; HTTP transports refuse to start without a bearer token'
        raise ValueError(msg)
    return token


def tokens_match(provided: str, expected: str) -> bool:
    """Constant-time equality for bearer tokens of any length."""
    provided_digest = hashlib.sha256(provided.encode('utf-8')).digest()
    expected_digest = hashlib.sha256(expected.encode('utf-8')).digest()
    return hmac.compare_digest(provided_digest, expected_digest)


def _header_map(scope: Scope) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_name, raw_value in scope.get('headers') or []:
        headers[raw_name.decode('latin-1').lower()] = raw_value.decode('latin-1')
    return headers


class BearerTokenMiddleware:
    """ASGI middleware that requires ``Authorization: Bearer <token>``."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        if not token:
            msg = 'BearerTokenMiddleware requires a non-empty token'
            raise ValueError(msg)
        self.app = app
        self._token = token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        authorization = _header_map(scope).get('authorization', '')
        provided = ''
        if authorization.lower().startswith('bearer '):
            provided = authorization[7:]

        if not tokens_match(provided, self._token):
            await _send_unauthorized(send)
            return

        await self.app(scope, receive, send)


async def _send_unauthorized(send: Send) -> None:
    headers: list[tuple[bytes, bytes]] = [
        (b'content-type', b'application/json'),
        (b'www-authenticate', b'Bearer'),
        (b'content-length', str(len(_UNAUTHORIZED_BODY)).encode('ascii')),
    ]
    await send({'type': 'http.response.start', 'status': 401, 'headers': headers})
    await send({'type': 'http.response.body', 'body': _UNAUTHORIZED_BODY})


def http_middleware_for_api_token() -> list[Any]:
    """Starlette middleware list for ``run_http_async`` / ``http_app``."""
    token = require_api_token()
    from starlette.middleware import Middleware

    return [Middleware(BearerTokenMiddleware, token=token)]
