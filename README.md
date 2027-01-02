# mcp-remote-ssh

MCP server that gives AI agents SSH access to an operator-selected host. SSH usernames and passwords never enter tool arguments, chat transcripts, or the LLM context: the operator sets them as HTTP headers on the MCP client.

This build is an HTTP gateway (`streamable-http` or `sse`). It does not speak stdio.

## Security model

- SSH login comes only from `X-SSH-*` request headers
- `API_TOKEN` is required; every HTTP request must send `Authorization: Bearer <API_TOKEN>`
- Header passwords, passphrases, and private-key material are registered for output redaction and are never written to logs
- Host keys are verified trust-on-first-use by default; a changed key is rejected
- Tool responses are redacted before they reach the LLM

The MCP client must support custom headers and must not inject those header values into the model context. If a user pastes a password into the chat, this protection no longer applies.

## Header-based SSH login

Every tool call uses the current request headers. There is no `session_id` and no `ssh_connect` tool.

| Header | Required | Meaning |
|---|---|---|
| `X-SSH-Host` | yes | Remote hostname or IP |
| `X-SSH-Port` | no | SSH port (default `22`) |
| `X-SSH-User` | yes | SSH username |
| `X-SSH-Password` | one of password/key | Password authentication |
| `X-SSH-Private-Key` | one of password/key | Standard base64 of the private key **file contents** |
| `X-SSH-Passphrase` | no | Passphrase for an encrypted `X-SSH-Private-Key` |

If host/user is missing, or neither password nor private key is present, the tool fails immediately. There is no fallback to tool arguments, the SSH agent, or default key files. Send either `X-SSH-Password` or `X-SSH-Private-Key`, not both.

### Connection reuse

A header-derived SSH connection is created on the first tool call, then reused:

- Reuse key = hash of (`mcp-session-id` if the client sent one) + host + port + user + password/key/passphrase
- The same MCP HTTP client with the same headers reuses one connection
- A different MCP client cannot reuse that connection unless its SSH headers (and `mcp-session-id`, when present) match
- Idle connections are closed after `MCP_REMOTE_SSH_IDLE_TTL` seconds (default 1800; `0` disables reaping)

## HTTP bearer token (`API_TOKEN`)

`API_TOKEN` must be set or the server refuses to start. Every HTTP request must send `Authorization: Bearer <API_TOKEN>`. Comparison is constant-time. A missing or wrong token returns **401**.

`API_TOKEN` only gates access to the MCP HTTP endpoint. It is **not** mapped to any SSH account or host.

`--expose` is still required to bind a non-loopback address. The token is a single shared secret, SSH passwords and keys travel in request headers, and plaintext HTTP would leak both. Bind loopback, or put TLS in front.

## TLS and reverse proxies

SSH credentials in `X-SSH-*` headers and the bearer token are only as safe as the HTTP hop that carries them:

- Prefer loopback (`127.0.0.1`) between the MCP client and this server
- If the server is reached over a network, terminate **TLS** on a reverse proxy (Caddy, nginx, Traefik) and forward to the loopback listener
- Do not publish port 9810 on `0.0.0.0` without TLS
- Configure the proxy to forward `Authorization` and the `X-SSH-*` headers
- Do not record those header values in access logs
- Private keys in `X-SSH-Private-Key` are large; raise the proxy header-size limit if needed

## Host keys

Default policy is TOFU: the first connection to a host trusts and remembers its key in `~/.ssh/known_hosts` (override with `MCP_REMOTE_SSH_KNOWN_HOSTS`); a later connection with a *different* key is rejected.

Set `MCP_REMOTE_SSH_HOST_KEY_POLICY=strict` to allow only hosts already present in known_hosts. Operators of a shared gateway should manage this file so the first caller cannot decide trust for everyone.

Optional `MCP_REMOTE_SSH_ALLOWED_HOSTS` is a comma-separated allowlist. When set, header logins to any other host are refused.

## Installation

Requires **Python 3.11+**.

```bash
uvx mcp-remote-ssh --transport streamable-http --port 9810
```

Set `API_TOKEN` in the environment before starting.

Optional environment variables:

- `API_TOKEN` (required)
- `MCP_REMOTE_SSH_CACHE_TTL` (tool-list cache hint, default 300s)
- `MCP_REMOTE_SSH_MAX_RESPONSE_BYTES` (response cap for unbounded-output tools, default 200000)
- `MCP_REMOTE_SSH_IDLE_TTL` (idle session reap, default 1800s)
- `MCP_REMOTE_SSH_KNOWN_HOSTS` (known_hosts path)
- `MCP_REMOTE_SSH_HOST_KEY_POLICY` (`tofu` or `strict`)
- `MCP_REMOTE_SSH_ALLOWED_HOSTS` (optional host allowlist)

## Client configuration

```json
{
  "mcpServers": {
    "remote-ssh": {
      "url": "http://127.0.0.1:9810/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-API_TOKEN",
        "X-SSH-Host": "lab.example.com",
        "X-SSH-Port": "22",
        "X-SSH-User": "admin",
        "X-SSH-Password": "replace-with-ssh-password"
      }
    }
  }
}
```

Key-based example (`X-SSH-Private-Key` is base64 of the key file, not a path):

```bash
base64 -w0 ~/.ssh/id_ed25519
```

```json
{
  "mcpServers": {
    "remote-ssh": {
      "url": "http://127.0.0.1:9810/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-API_TOKEN",
        "X-SSH-Host": "lab.example.com",
        "X-SSH-User": "admin",
        "X-SSH-Private-Key": "LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K...",
        "X-SSH-Passphrase": "optional-key-passphrase"
      }
    }
  }
}
```

### MCP Inspector (Streamable HTTP)

1. Set `API_TOKEN` and start: `uvx mcp-remote-ssh --transport streamable-http --port 9810`
2. In MCP Inspector choose **Streamable HTTP**, URL `http://127.0.0.1:9810/mcp`
3. Add `Authorization: Bearer <API_TOKEN>` and the `X-SSH-*` headers
4. Call `ssh_execute` with `command` only

## Docker Compose

Copy `.env.example` to `.env`, set a non-empty `API_TOKEN`, then:

```bash
docker compose up --build -d
```

The container listens on `0.0.0.0` and passes `--expose` because that is required inside Docker. Host publishing defaults to `127.0.0.1:9810`. `API_TOKEN` is read from `.env` and injected into the container. `data/` is a local runtime directory and is gitignored.

## Tools

| Tool | Description |
|------|-------------|
| `ssh_execute` | Run a command, returns `{stdout, stderr, exit_code}` |
| `ssh_close_session` | Close the header-bound session and release shell/SFTP |
| `ssh_read_remote_file` | Read a remote text file |
| `ssh_write_remote_file` | Write/append to a remote file |
| `ssh_list_remote_dir` | List directory with metadata |
| `ssh_shell_open` | Open persistent shell (preserves cwd, env, processes) |
| `ssh_shell_send` | Send text (with optional Enter) |
| `ssh_shell_read` | Read current output buffer |
| `ssh_shell_send_control` | Send Ctrl+C, Ctrl+D, etc. |
| `ssh_shell_wait` | Wait for a pattern or output to stabilize |

## Quick start

```text
# Operator sets headers on the MCP client. The agent never sees them.
ssh_execute(command="uname -a")
→ {"stdout": "Linux ...\n", "exit_code": 0}

ssh_read_remote_file(remote_path="/etc/hostname")
ssh_write_remote_file(remote_path="/tmp/note.txt", content="hello")
ssh_list_remote_dir(remote_path="/var/log")

ssh_shell_open()
ssh_shell_send(data="cd /opt && make -j$(nproc)")
ssh_shell_wait(pattern="$ ", timeout=600)
ssh_close_session()
```

## Design

Built on **Paramiko** + **FastMCP** 4.

- Speaks the **2026-07-28 MCP protocol revision** while still serving 2025-era clients
- All tools declare explicit MCP annotations
- `ssh_execute` uses `exec_command()` for structured output with real exit codes
- Header secrets are redacted with longest-first replacement, including base64/hex/reversed forms of values ≥ 8 characters
- Write confirmation (`ssh_write_remote_file`) is client-mediated and is protection against accidental overwrites, not adversarial clients

## License

MIT
