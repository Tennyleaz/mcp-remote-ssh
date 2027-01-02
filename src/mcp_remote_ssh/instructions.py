"""Server-level usage instructions for AI agents working WITH this MCP server
(its ssh_* tools), shipped to every connecting client via the MCP handshake."""

USAGE_INSTRUCTIONS = """\
# Remote SSH usage

You have SSH access to the remote host configured by the operator. Login
credentials live only in the MCP client's HTTP headers (`X-SSH-Host`,
`X-SSH-User`, and `X-SSH-Password` or `X-SSH-Private-Key`). Never ask the
user to paste passwords, keys, or passphrases into the chat or into tool
arguments. Never try to read, print, or reconstruct those header values.

## Session lifecycle
The first tool call opens (or reuses) the SSH connection from the current
request headers. Call `ssh_close_session` when finished -- it kills anything
still running in that connection.

## Choosing execution style
- `ssh_execute`: one-shot commands, returns `{stdout, stderr, exit_code}`.
  Each call is an independent channel -- no state (cwd, env) carries over.
  Use this by default.
- `ssh_shell_*`: persistent interactive shell that preserves cwd, env, and
  background processes. Use for multi-step work (cd + build + test), text
  editors, screen/tmux, or anything needing a tty.
- After `ssh_shell_send`, poll with `ssh_shell_read`; use
  `ssh_shell_wait(pattern=...)` for long-running commands instead of sleeping.
- `ssh_shell_send_control(key="c")` interrupts a running shell command.

## Files
- `ssh_read_remote_file` / `ssh_write_remote_file` / `ssh_list_remote_dir`
  for text file operations on the remote host.

## Host keys
Connections verify host keys trust-on-first-use unless the operator set
`MCP_REMOTE_SSH_HOST_KEY_POLICY=strict`.

## Good practice
- Prefer `ssh_execute` over shells for anything scriptable -- structured
  output is more reliable to parse than shell screen output.
- Errors raise with actionable messages. Missing headers mean the operator
  must set `X-SSH-*` on the MCP client; do not ask the user to type secrets
  into the conversation.
"""
