"""HTTP header-based SSH login for streamable-http / SSE transports.

Credentials travel only in the MCP client's HTTP header config, never in
tool arguments, so they stay out of the LLM context and conversation logs.
This is the only SSH login path.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
from dataclasses import dataclass

import paramiko
from fastmcp.server.dependencies import get_http_headers, get_http_request

# Documented header names. HTTP header lookup is case-insensitive.
HEADER_HOST = 'X-SSH-Host'
HEADER_PORT = 'X-SSH-Port'
HEADER_USER = 'X-SSH-User'
HEADER_PASSWORD = 'X-SSH-Password'  # noqa: S105 -- header name, not a secret
HEADER_PRIVATE_KEY = 'X-SSH-Private-Key'
HEADER_PASSPHRASE = 'X-SSH-Passphrase'  # noqa: S105 -- header name, not a secret

_KEY_CLASSES: tuple[type[paramiko.PKey], ...] = (
    paramiko.Ed25519Key,
    paramiko.ECDSAKey,
    paramiko.RSAKey,
)


@dataclass(frozen=True)
class HeaderLogin:
    """Parsed SSH login material from request headers. Never log this object."""

    host: str
    port: int
    username: str
    password: str
    private_key_pem: str
    private_key_b64: str
    passphrase: str

    def reuse_key(self, mcp_scope: str) -> str:
        """Stable reuse id: MCP client scope + host/port/user + credential hash.

        The digest never includes the raw password or key in logs because
        callers must not log this value alongside secrets; it is only used
        as an in-memory dict key.
        """
        material = '\0'.join(
            (
                mcp_scope,
                self.host,
                str(self.port),
                self.username,
                self.password,
                self.private_key_pem,
                self.passphrase,
            )
        )
        return hashlib.sha256(material.encode('utf-8')).hexdigest()


def http_request_available() -> bool:
    """True when the current tool call is running on an HTTP transport."""
    try:
        get_http_request()
    except RuntimeError:
        return False
    return True


def read_request_headers() -> dict[str, str]:
    """Return current HTTP headers (lowercase names)."""
    return get_http_headers(include={'mcp-session-id'})


def _header(headers: dict[str, str], name: str) -> str:
    return headers.get(name.lower(), '')


def parse_header_login(headers: dict[str, str] | None = None) -> HeaderLogin:
    """Build a HeaderLogin from request headers or raise ValueError.

    Missing host/user or missing auth fails immediately. There is no
    fallback to tool arguments, the SSH agent, or default keys.
    """
    if headers is None:
        headers = read_request_headers()

    host = _header(headers, HEADER_HOST).strip()
    username = _header(headers, HEADER_USER).strip()
    port_raw = _header(headers, HEADER_PORT).strip()
    # Passwords and passphrases are not stripped: surrounding spaces may be
    # part of the secret. Empty after considering the header absent.
    password = _header(headers, HEADER_PASSWORD)
    private_key_b64 = ''.join(_header(headers, HEADER_PRIVATE_KEY).split())
    passphrase = _header(headers, HEADER_PASSPHRASE)

    missing: list[str] = []
    if not host:
        missing.append(HEADER_HOST)
    if not username:
        missing.append(HEADER_USER)
    if missing:
        names = ', '.join(missing)
        msg = (
            f'Header SSH login requires {names}. '
            f'Set {HEADER_HOST} and {HEADER_USER}, plus {HEADER_PASSWORD} or {HEADER_PRIVATE_KEY}.'
        )
        raise ValueError(msg)

    if port_raw:
        try:
            port = int(port_raw)
        except ValueError as exc:
            msg = f'{HEADER_PORT} must be an integer between 1 and 65535'
            raise ValueError(msg) from exc
        if not 1 <= port <= 65535:
            msg = f'{HEADER_PORT} must be an integer between 1 and 65535'
            raise ValueError(msg)
    else:
        port = 22

    has_password = password != ''
    has_key = private_key_b64 != ''
    if has_password and has_key:
        msg = f'Provide either {HEADER_PASSWORD} or {HEADER_PRIVATE_KEY}, not both'
        raise ValueError(msg)
    if not has_password and not has_key:
        msg = f'Header SSH login requires {HEADER_PASSWORD} or {HEADER_PRIVATE_KEY}'
        raise ValueError(msg)
    if passphrase and not has_key:
        msg = f'{HEADER_PASSPHRASE} is only valid together with {HEADER_PRIVATE_KEY}'
        raise ValueError(msg)

    private_key_pem = ''
    if has_key:
        private_key_pem = _decode_private_key(private_key_b64)

    return HeaderLogin(
        host=host,
        port=port,
        username=username,
        password=password,
        private_key_pem=private_key_pem,
        private_key_b64=private_key_b64,
        passphrase=passphrase,
    )


def _decode_private_key(private_key_b64: str) -> str:
    try:
        raw = base64.b64decode(private_key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        msg = f'{HEADER_PRIVATE_KEY} must be standard base64 of the private key file contents'
        raise ValueError(msg) from exc
    try:
        pem = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        msg = f'{HEADER_PRIVATE_KEY} did not decode to a UTF-8 private key file'
        raise ValueError(msg) from exc
    if not pem.strip():
        msg = f'{HEADER_PRIVATE_KEY} decoded to an empty private key'
        raise ValueError(msg)
    return pem


def load_private_key(pem: str, passphrase: str) -> paramiko.PKey:
    """Parse a private key from PEM/OpenSSH text held in memory."""
    password = passphrase or None
    last_password_error: Exception | None = None
    for key_cls in _KEY_CLASSES:
        buf = io.StringIO(pem)
        try:
            return key_cls.from_private_key(buf, password=password)
        except paramiko.PasswordRequiredException as exc:
            last_password_error = exc
        except Exception:  # noqa: BLE001, S112 -- try the next key type; never include key bytes in errors
            continue
    if last_password_error is not None:
        msg = f'{HEADER_PRIVATE_KEY} is encrypted; set {HEADER_PASSPHRASE}'
        raise ValueError(msg) from last_password_error
    msg = f'Unable to parse {HEADER_PRIVATE_KEY} as an SSH private key'
    raise ValueError(msg)


def mcp_client_scope(headers: dict[str, str] | None = None) -> str:
    """Identifier that isolates one MCP HTTP client from another.

    Handshake-era streamable HTTP sends ``mcp-session-id``. The 2026-07-28
    protocol is stateless and has no stable session header; in that case the
    scope is empty and reuse is keyed only by the credential hash, so two
    clients still cannot share a connection unless their SSH headers match.
    """
    if headers is None:
        headers = read_request_headers()
    return _header(headers, 'mcp-session-id').strip()
