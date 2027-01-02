# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.4.x   | Yes       |
| 0.3.x   | Security fixes only |
| 0.2.x   | Security fixes only |
| < 0.2   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in mcp-remote-ssh, please report it responsibly:

1. **Do NOT open a public GitHub issue** for security vulnerabilities.
2. Email the maintainer directly: **mbawa@redhat.com**
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

You should receive an acknowledgement within 48 hours. A fix will be developed privately and released as a patch version before public disclosure.

## Security Model

This MCP server is an HTTP gateway that gives AI agents SSH access to a host selected by the operator. The security design:

- **Header SSH login**: SSH credentials are supplied only in `X-SSH-*` request headers so they never enter tool arguments or the LLM context. Header passwords/passphrases/keys are redacted from tool output
- **Required `API_TOKEN`**: Every HTTP request must present `Authorization: Bearer <API_TOKEN>`. This authenticates the MCP endpoint only; it does not select an SSH account. Non-loopback binds still require `--expose`
- **Secret redaction**: Header secrets are stripped from tool responses (literal match, plus base64/hex/reversed forms for values ≥ 8 characters)
- **Session isolation**: Tools never accept a caller-supplied session id. Each request is bound to the current headers, so one client cannot list or attach to another client's SSH session
- **Host allowlist**: Optional `MCP_REMOTE_SSH_ALLOWED_HOSTS` restricts which hosts the gateway will contact
- **Idle reaping**: Unused SSH sessions are closed after `MCP_REMOTE_SSH_IDLE_TTL`

### Known Limitations

- Redaction cannot catch arbitrary transformations (substring slicing, character-by-character emission)
- TOFU still accepts a MITM on the very first connection to a genuinely new host
- An adversarial LLM that deliberately tries to exfiltrate secrets is out of scope for MCP-layer defenses
- Header credentials are only as safe as the HTTP hop; use TLS and do not log `Authorization` or `X-SSH-*`
- The MCP client must keep header values out of the model context; pasting secrets into chat bypasses this design

## Dependencies

- [Paramiko](https://www.paramiko.org/) — SSH protocol implementation
- [FastMCP](https://github.com/PrefectHQ/fastmcp) — MCP protocol framework

Both are actively maintained with security disclosure processes of their own.
