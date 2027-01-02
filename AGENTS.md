# AGENTS.md

Instructions for AI coding agents working on **mcp-remote-ssh** — an HTTP MCP
gateway (Python, FastMCP 4 / mcp SDK 2, Paramiko) giving AI agents SSH access
with header-only credential injection and output redaction.

## Commands

Package manager is **uv — never pip**.

```bash
uv sync --dev                     # set up the venv
uv run pytest tests/ -q           # run the full suite (all must pass)
uv run ruff check src/ tests/     # lint
uv run ruff format --check src/ tests/
```

To smoke-test the server the way a real MCP client sees it, start it with
`API_TOKEN` set and call it over streamable-http with `Authorization` and
`X-SSH-*` headers.

## Security invariants — never regress these

1. **SSH credentials never appear in tool arguments.** Login comes only from
   `X-SSH-*` headers. Tools must not accept `session_id`, `password`, or
   `key_path`.
2. **Everything is redacted before it reaches the LLM.** `SSHSession.redact()`
   (longest-first replacement) runs on all output paths. Header passwords,
   passphrases, and key material go into the redaction registry.
3. **Host keys are TOFU by default.** Header login persists unknown keys to
   known_hosts and rejects changed keys (`BadHostKeyException`).
   `MCP_REMOTE_SSH_HOST_KEY_POLICY=strict` is the tighter option.
   See `tests/test_host_keys.py` and `tests/test_ssh_connect_integration.py`.
4. **Every tool declares full MCP annotations.** Use the shared constants in
   `server/helpers.py` (`READ_ONLY`, `MUTATING`, `DESTRUCTIVE`, `OPEN_WORLD`,
   `IDEMPOTENT`). `tests/test_tool_annotations.py` fails if a tool ships
   unannotated or with contradictory hints.
5. **HTTP requires `API_TOKEN`.** The server refuses to start without it.

## Architecture

```
src/mcp_remote_ssh/
├── __init__.py            # entrypoint, CLI, required API_TOKEN middleware
├── config.py              # idle TTL, known_hosts, host key policy, allowlist
├── header_auth.py         # X-SSH-* header parsing and private-key decode
├── http_auth.py           # required API_TOKEN bearer gate for HTTP
├── session.py             # SSHSession (state, redaction, shell buffer,
│                          #   SessionStore) — no asyncio here
├── lifespan.py            # FastMCP lifespan: SessionStore + idle reaper
└── server/
    ├── __init__.py        # the FastMCP instance
    ├── helpers.py         # SHARED FACILITIES — use these, don't reinvent:
    │                      #   run_sync(), resolve_session(),
    │                      #   get_connected_session(), get_shell_session(),
    │                      #   annotation constants
    ├── connection.py      # header login / close (host key policy lives here)
    ├── execute.py         # ssh_execute
    ├── shell.py           # interactive shell tools
    └── sftp.py            # remote text file tools
```

Conventions:

- Paramiko is synchronous: **every** blocking call must go through
  `run_sync()` so the event loop is never blocked.
- Tool prologue: `session = await get_connected_session(ctx)` (or
  `get_shell_session` for shell tools). Login is always taken from the
  current request's `X-SSH-*` headers.
- Header login must never log header values, passwords, passphrases, or
  private keys. Register those secrets on the session for output redaction.
- Session lookup errors must not list other clients' session ids.
- Dependency floor: Python 3.11, fastmcp `>=4.2,<5`, paramiko 4.x.
  Import `ToolAnnotations` from `mcp_types` (snake_case fields).
- Versions must stay in sync across `pyproject.toml`, `server.json`, and
  `CHANGELOG.md` (top entry per release).

## Known gotchas

- **The write-confirmation guard is client-mediated and can be fail-open.**
  `request_confirmation` issues the question correctly, but on legacy-era
  connections it uses imperative elicitation — and a client that auto-accepts
  elicitations (Claude Code does in some non-interactive contexts, verified
  live) will bypass the human and the write proceeds. Do not rely on the guard
  as a hard safety interlock; MRTR (modern-protocol clients) is structurally
  stronger because the client must re-invoke the tool with the answer.
- `ResponseLimitingMiddleware` nulls a limited tool's advertised
  `outputSchema` (a truncated response cannot honor a declared schema). The
  limiter in `server/__init__.py` is therefore SCOPED to
  `UNBOUNDED_OUTPUT_TOOLS` — if you add a tool with unbounded output, add it
  to that list; if you add a typed fixed-shape tool, keep it out so it keeps
  its schema.
- FastMCP refuses to START a server that has task-enabled tools but no tasks
  extension registered (validated in the lifespan, not at registration —
  `list_tools()` will not catch it; `tests/test_modern_features.py::
  test_server_lifespan_starts` and a live HTTP boot will). This is why
  `ssh_shell_wait` is decorated `task=TASKS_AVAILABLE` (from helpers), which
  is True only when the `[tasks]` extra is installed.
- `fastmcp` 4.2+ is a meta-package over `fastmcp-slim`; both install into the
  same `fastmcp/` directory. If you ever see
  `ImportError: cannot import name 'FastMCP' from 'fastmcp' (unknown location)`,
  the venv is half-installed — fix with
  `uv sync --reinstall-package fastmcp --reinstall-package fastmcp-slim`.
- In Paramiko 4 only `ECDSAKey` / `RSAKey` have `.generate()`; `Ed25519Key`
  does not.
- `tests/test_ssh_connect_integration.py` runs a real in-process SSH server on
  127.0.0.1. Its listener uses `settimeout(0.2)` + thread join so the port is
  released on stop — copy that pattern if you add servers; a blocked
  `accept()` holds the port forever.

## Git / release rules

- Never commit secrets, never push without the owner's explicit go-ahead.
- Commits and CHANGELOG entries in plain conventional style; every behavior
  change gets a CHANGELOG line under the unreleased version heading.
