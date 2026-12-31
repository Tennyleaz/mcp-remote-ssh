# mcp-remote-ssh

[![PyPI](https://img.shields.io/pypi/v/mcp-remote-ssh.svg)](https://pypi.org/project/mcp-remote-ssh/)
[![Python](https://img.shields.io/pypi/pyversions/mcp-remote-ssh.svg)](https://pypi.org/project/mcp-remote-ssh/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

MCP server giving AI agents full SSH access -- persistent sessions, structured command output, SFTP file transfer, port forwarding, session transcript recording, and **secret-safe environment variable injection with automatic output redaction**.

## Why this exists

Every other SSH MCP server is missing something: no password auth, no persistent sessions, no SFTP, no port forwarding, or no structured exit codes. This one has all of them -- plus the only MCP-level secret management that prevents AI agents from ever seeing your credentials.

## Secret-Safe Environment Variables

**The problem:** When an AI agent needs to use API tokens, passwords, or keys on a remote server, the standard approach exposes secrets in the LLM's context window. The agent either reads the secret file (now it's in the conversation) or runs `echo $TOKEN` and sees the value in the output.

**The solution:** `ssh_load_env_file` reads secrets from a local file on your machine, injects them into the remote SSH session, and registers them for **automatic output redaction**. The AI agent can use the variables freely -- every tool response is scrubbed before it reaches the LLM.

```text
# Agent calls this -- file is read from YOUR machine, not the remote host
ssh_load_env_file(session_id="abc", file_path="~/.secrets/prod.env")
→ "Loaded 3 variables from local:~/.secrets/prod.env: API_TOKEN, DB_PASS, SECRET_KEY"

# Agent tries to echo the value -- redacted automatically
ssh_execute(session_id="abc", command="echo $API_TOKEN")
→ {"stdout": "***\n", "exit_code": 0}

# Agent dumps the environment -- all secret values scrubbed
ssh_execute(session_id="abc", command="env | grep API_TOKEN")
→ {"stdout": "API_TOKEN=***\n", "exit_code": 0}

# Agent reads a file containing a secret -- also redacted
ssh_read_remote_file(session_id="abc", remote_path="/etc/app/config")
→ "db_password=***\ndb_host=localhost\n"

# Normal commands work perfectly -- no over-redaction
ssh_execute(session_id="abc", command="uname -a")
→ {"stdout": "Linux server 6.1.0 ...", "exit_code": 0}
```

### How it works

```
┌─────────┐         ┌──────────────────────────────┐         ┌─────────────┐
│   LLM   │ ←─JSON─ │   MCP Server (your machine)  │ ──SSH─→ │ Remote Host │
│ (Agent) │         │                              │         │             │
└─────────┘         │  1. Reads ~/.secrets/prod.env│         └─────────────┘
                    │  2. Parses KEY=VALUE pairs   │
                    │  3. Stores values in memory  │
                    │  4. Injects into SSH session │
                    │  5. Redacts ALL tool output  │
                    └──────────────────────────────┘
```

1. **Local file read** -- the env file lives on your machine, never on the remote host
2. **Shell injection via builtins** -- uses `read -r VAR <<< 'value' && export VAR` (no process tree exposure)
3. **Stdin-based exec injection** -- `ssh_execute` feeds secrets via stdin to a bash wrapper, so they never appear in `/proc/*/cmdline`
4. **Automatic redaction** -- every tool response (`ssh_execute`, `ssh_shell_send`, `ssh_shell_read`, `ssh_read_remote_file`) is scrubbed before reaching the LLM
5. **Longest-first matching** -- prevents partial-match corruption (e.g., `abc123` is replaced before `abc`)

### Security properties

| Threat | Mitigated? | How |
|--------|-----------|-----|
| Secret in LLM context window | Yes | Output redaction replaces values with `***`; HTTP clients can keep SSH passwords/keys in `X-SSH-*` headers instead of tool arguments |
| Unauthenticated HTTP callers | Optional | Set `API_TOKEN` so every HTTP request must send `Authorization: Bearer …` |
| Secret in remote process tree (shell) | Yes | Shell builtins (`read`/`export`) don't fork |
| Secret in remote process tree (exec) | Yes | Secrets fed via stdin, never in `/proc/*/cmdline` |
| LLM tries `cat` on the env file | N/A | File is local-only, doesn't exist on remote |
| LLM tries `echo $VAR` | Yes | Output is redacted |
| Encoded/transformed secret (base64/hex/reversed) | Partial | Derived encodings of loaded secrets are also redacted (values ≥ 8 chars); arbitrary transformations (substring slicing, char-by-char) are not — see issue #3 |
| MITM on first SSH connection | Accepted* | TOFU by default — see note below |
| MITM via changed host key | Yes | Changed keys are rejected (`BadHostKeyException`) |
| Sudo password in remote process tree | Yes | Fed to `sudo -S` via stdin, never in `/proc/*/cmdline` |

### Host key policy

`ssh_connect` verifies host keys **trust-on-first-use (TOFU)** by default: the first connection to a host trusts its key and persists it to `~/.ssh/known_hosts` (configurable via `known_hosts_path`); any later connection with a *different* key for that host is rejected as a possible MITM.

| `host_key_policy` | Behavior |
|---|---|
| `tofu` (default) | Trust unknown keys once, persist them, reject changed keys |
| `strict` | Only hosts already in known_hosts may connect |
| `ignore` | Accept any key, no persistence (legacy lab mode) |

For reimaged/ephemeral hosts (Beaker, CI) whose keys change on every provision, pass `host_key_policy='ignore'` — that restores the old zero-friction behavior at the cost of accepting first-connection MITM risk. The remaining TOFU trade-off: a MITM on the very first connection to a genuinely new host is still accepted (as with plain OpenSSH TOFU).

### Env file format

Standard `.env` format:

```bash
# Comments are ignored
API_TOKEN=your-secret-token
DB_PASSWORD="quoted values work"
SECRET_KEY='single quotes too'
export ALSO_WORKS=yes
```

## Session transcripts

Recording is **off by default**. Enable it per session when you need an audit log of what the agent actually ran — useful for bug reproductions and test campaigns.

```text
# Start recording on connect
ssh_connect(host="lab.example.com", username="root", password="...", record=True)

# Or toggle later
ssh_start_recording(session_id="a1b2c3d4")
ssh_execute(session_id="a1b2c3d4", command="uname -a")
ssh_get_transcript(session_id="a1b2c3d4")
→ {"recording": true, "total_entries": 2, "transcript": "[12:01:02] --- connect: lab.example.com ---\n[12:01:05] $ uname -a\nLinux ...\n[exit 0]"}

ssh_save_transcript(session_id="a1b2c3d4", path="/tmp/lab-session.log")
ssh_stop_recording(session_id="a1b2c3d4")
```

- Execute/sudo **output** and shell send/read I/O are secret-redacted before they are recorded
- Closing the session discards the in-memory transcript — `ssh_save_transcript` or `ssh_get_transcript` first

## Installation

Requires **Python 3.11+**.

```bash
uvx mcp-remote-ssh                    # or: pip install mcp-remote-ssh
uvx mcp-remote-ssh[tasks]             # with the MCP Tasks extension (optional)
```

Optional environment variables: `MCP_REMOTE_SSH_CACHE_TTL` (tool-list cache hint, default 300s), `MCP_REMOTE_SSH_MAX_RESPONSE_BYTES` (response cap for unbounded-output tools, default 200000), and `API_TOKEN` (optional HTTP bearer token; see below).

## Modern MCP features

- **Usage instructions** shipped to every connecting client via the handshake
- **Interactive confirmations** before destructive writes (`ssh_write_remote_file`, `ssh_upload_file`) — MRTR on 2026-07-28 clients, elicitation on legacy clients; fails closed. Opt out per call with `confirm=False`. *Trust boundary:* confirmation is client-mediated — a client that auto-accepts elicitations bypasses the human (MRTR on modern clients is the stronger path). Treat the guard as protection against accidental overwrites, not adversarial clients
- **Response limiting** on unbounded-output tools; **structured outputs** (`ExecResult`, `SessionSummary`, `ForwardInfo`) on fixed-shape tools
- **Progress notifications** from `ssh_shell_wait`
- **Tasks extension** (optional `[tasks]` extra): `ssh_shell_wait` can run as a background task on supporting clients

## Configuration

```json
{
  "mcpServers": {
    "remote-ssh": {
      "command": "uvx",
      "args": ["mcp-remote-ssh"]
    }
  }
}
```

## Header-based SSH login (HTTP transports)

On `streamable-http` and `sse`, tools that used to require `session_id` now accept it as optional. When `session_id` is omitted, the server logs in with SSH credentials from the **MCP client's HTTP headers**. Those values never appear in tool arguments, so the LLM and conversation logs do not see them.

The existing `ssh_connect` + explicit `session_id` flow is unchanged. Header login is not available on stdio.

| Header | Required | Meaning |
|---|---|---|
| `X-SSH-Host` | yes | Remote hostname or IP |
| `X-SSH-Port` | no | SSH port (default `22`) |
| `X-SSH-User` | yes | SSH username |
| `X-SSH-Password` | one of password/key | Password authentication |
| `X-SSH-Private-Key` | one of password/key | Standard base64 of the private key **file contents** (no key file needed on the server) |
| `X-SSH-Passphrase` | no | Passphrase for an encrypted `X-SSH-Private-Key` |

If host/user is missing, or neither password nor private key is present, the tool fails immediately. There is no fallback to `ssh_connect` arguments, the SSH agent, or default key files. Send either `X-SSH-Password` or `X-SSH-Private-Key`, not both.

Header passwords, passphrases, and private-key material are registered for the same output redaction used by env-file secrets. Header values are never written to logs or transcripts.

Host keys still use the default **TOFU** policy (`~/.ssh/known_hosts`).

### Connection reuse

A header-derived SSH connection is created on the first tool call that omits `session_id`, then reused:

- Reuse key = hash of (`mcp-session-id` if the client sent one) + host + port + user + password/key/passphrase
- The same MCP HTTP client with the same headers reuses one connection
- A different MCP client cannot reuse that connection unless its SSH headers (and `mcp-session-id`, when present) match
- On the 2026-07-28 protocol there is no stable `mcp-session-id`; reuse is then keyed only by the credential hash, so two clients still cannot share a connection unless their SSH headers match

### MCP Inspector (Streamable HTTP)

1. Start the server: `uvx mcp-remote-ssh --transport streamable-http --port 9810`
2. In MCP Inspector choose **Streamable HTTP**, URL `http://127.0.0.1:9810/mcp`
3. Add custom headers: `X-SSH-Host`, `X-SSH-User`, and `X-SSH-Password` or `X-SSH-Private-Key`
4. If `API_TOKEN` is set, also add `Authorization: Bearer <API_TOKEN>`
5. Call `ssh_execute` with `command` only — omit `session_id`

### JSON client config with headers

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
        "X-SSH-Host": "lab.example.com",
        "X-SSH-User": "admin",
        "X-SSH-Private-Key": "LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K...",
        "X-SSH-Passphrase": "optional-key-passphrase"
      }
    }
  }
}
```

## Optional HTTP bearer token (`API_TOKEN`)

If the `API_TOKEN` environment variable is set, **every** HTTP request to the MCP server must send `Authorization: Bearer <API_TOKEN>`. Comparison is constant-time. A missing or wrong token returns **401**. If `API_TOKEN` is unset or empty, HTTP behaviour is unchanged (no auth), matching previous releases.

`API_TOKEN` only gates access to the MCP HTTP endpoint. It is **not** mapped to any SSH account or host.

`--expose` is still required to bind a non-loopback address even when `API_TOKEN` is set. The token is a single shared secret, SSH passwords and keys travel in request headers, and plaintext HTTP would leak both. Bind loopback, or put TLS in front, rather than treating the token as a substitute for network isolation.

## TLS and reverse proxies

SSH credentials in `X-SSH-*` headers and the optional bearer token are only as safe as the HTTP hop that carries them:

- Prefer loopback (`127.0.0.1`) between the MCP client and this server
- If the server is reached over a network, terminate **TLS** on a reverse proxy (Caddy, nginx, Traefik) and forward to the loopback listener
- Do not publish port 9810 on `0.0.0.0` without TLS
- Configure the proxy to forward `Authorization` and the `X-SSH-*` headers, and to avoid access logs that record those header values

## Docker Compose

Copy `.env.example` to `.env`, adjust values, then:

```bash
docker compose up --build -d
```

The container listens on `0.0.0.0` and passes `--expose` because that is required inside Docker. Host publishing defaults to `127.0.0.1:9810`. `API_TOKEN` is read from `.env` and injected into the container. `keys/` and `data/` are local runtime directories and are gitignored.

## Tools (24)

### Connection

| Tool | Description |
|------|-------------|
| `ssh_connect` | Connect with password, key, or agent auth. Optional `record=True` to start a transcript immediately. Returns `session_id`. On HTTP, later tools may omit `session_id` and log in from `X-SSH-*` headers instead |
| `ssh_list_sessions` | List active sessions |
| `ssh_close_session` | Close a session and release resources |

### Execution

| Tool | Description |
|------|-------------|
| `ssh_execute` | Run a command, returns `{stdout, stderr, exit_code}` |
| `ssh_sudo_execute` | Run with sudo elevation |

### Interactive Shell

| Tool | Description |
|------|-------------|
| `ssh_shell_open` | Open persistent shell (preserves cwd, env, processes) |
| `ssh_shell_send` | Send text (with optional Enter) |
| `ssh_shell_read` | Read current output buffer |
| `ssh_shell_send_control` | Send Ctrl+C, Ctrl+D, etc. |
| `ssh_shell_wait` | Wait for a pattern or output to stabilize |

### Secrets Management

| Tool | Description |
|------|-------------|
| `ssh_load_env_file` | Load secrets from a local env file; values never returned to the LLM |
| `ssh_clear_secrets` | Clear redaction registry (values become visible again) |

### Transcripts

| Tool | Description |
|------|-------------|
| `ssh_start_recording` | Start recording execute/sudo/shell I/O for this session |
| `ssh_stop_recording` | Stop recording; transcript stays available until the session is closed |
| `ssh_get_transcript` | Return the transcript as text or JSONL (`last_n` optional) |
| `ssh_save_transcript` | Write the transcript to a **local** file on the MCP host |

### SFTP

| Tool | Description |
|------|-------------|
| `ssh_upload_file` | Upload local file to remote host |
| `ssh_download_file` | Download remote file to local machine |
| `ssh_read_remote_file` | Read a remote text file |
| `ssh_write_remote_file` | Write/append to a remote file |
| `ssh_list_remote_dir` | List directory with metadata |

### Port Forwarding

| Tool | Description |
|------|-------------|
| `ssh_forward_port` | Create SSH tunnel (local -> remote) |
| `ssh_list_forwards` | List active tunnels |
| `ssh_close_forward` | Close a tunnel |

## Quick start

```text
ssh_connect(host="server.example.com", username="admin", password="secret", record=True)
→ {"session_id": "a1b2c3d4", "connected": true, "recording": true}

ssh_load_env_file(session_id="a1b2c3d4", file_path="~/.secrets/prod.env")
→ "Loaded 2 variables: API_TOKEN, DB_PASS"

ssh_execute(session_id="a1b2c3d4", command="curl -H \"Authorization: Bearer $API_TOKEN\" https://api.example.com")
→ {"stdout": "{\"status\": \"ok\"}", "exit_code": 0}  # token used but never visible

ssh_shell_open(session_id="a1b2c3d4")
ssh_shell_send(session_id="a1b2c3d4", data="cd /opt && make -j$(nproc)")
ssh_shell_wait(session_id="a1b2c3d4", pattern="$ ", timeout=600)

ssh_upload_file(session_id="a1b2c3d4", local_path="config.yaml", remote_path="/etc/app/config.yaml")
ssh_forward_port(session_id="a1b2c3d4", remote_port=5432, local_port=15432)
```

## Design

Built on **[Paramiko](https://www.paramiko.org/)** (SSH) + **[FastMCP](https://github.com/PrefectHQ/fastmcp)** 4 (MCP protocol).

- Speaks the **2026-07-28 MCP protocol revision** (stateless requests, `server/discover`) while still serving 2025-era clients via per-connection version negotiation
- All 24 tools declare explicit MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) — enforced by test, so new tools cannot ship unannotated
- `ssh_execute` uses `exec_command()` for clean structured output with real exit codes
- When secrets are loaded, `ssh_execute` feeds exports via stdin to a `bash` wrapper, then `exec`s the actual command -- secrets never appear in the process tree
- `ssh_sudo_execute` feeds the sudo password to `sudo -S` on the channel's stdin -- it never appears in any command line
- `ssh_shell_*` uses `invoke_shell()` for persistent interactive sessions
- All blocking Paramiko calls run in the thread pool via the shared `run_sync()` helper to stay async
- Shell keeps a 500KB rolling buffer for `shell_read` polling
- Secret redaction uses longest-first string replacement across all output paths, including redaction-only values (e.g. the sudo password) that are never exported as env vars
- Session transcripts are in-memory, off by default, and discarded when the session is closed

## License

MIT
