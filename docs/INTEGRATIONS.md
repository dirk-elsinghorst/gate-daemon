# Integrations

gate-daemon is one HTTP daemon with thin adapters per surface. Every surface reaches the same
transport-agnostic scheduler, policy, provenance graph and audit log. Start it with `gate up`
(background), `gate up --install-service` (always on), or `gate-daemon` (foreground). By
default it listens on `http://127.0.0.1:8000`.

| Surface | Endpoint(s) | Wiring |
|---|---|---|
| Claude Code | `/hook/claude/user-prompt`, `/hook/claude/pre-tool`, `/hook/claude/post-tool` | `gate init` (project), `--global`, `--managed` |
| Gemini CLI | `/hook/gemini/before-agent`, `/hook/gemini/before-tool`, `/hook/gemini/after-tool` | `.gemini/settings.json` command hooks |
| MCP gateways | `/ext-authz` | agentgateway `extAuthz` ([recipe](../recipes/agentgateway/)) |
| AuthZEN PDP clients | `/access/v1/evaluation` | AuthZEN 1.0 / COAZ-MCP request shapes |
| Observability | OTLP/HTTP spans | `gate-daemon[otel-otlp]` + `OTEL_EXPORTER_OTLP_ENDPOINT` |
| Coding agents | `skills/gate-daemon/SKILL.md` | [agent skill](#agent-skill), installed by a human |

## Claude Code

### Local project

```bash
uv tool install gate-daemon
gate init                 # gate.yaml + merges hooks into .claude/settings.json
gate lock && chmod 444 gate.yaml .gate.lock
gate up --shadow          # observe first; drop --shadow to enforce
```

`gate init` merges three hooks without touching your other settings or hooks. Re-running it
gives the same file:

- `UserPromptSubmit` → `/hook/claude/user-prompt` (timeout 5, **fail-open**): admits what you
  type as origin `prompt`. If it is missed, `require_origin` only gets stricter.
- `PreToolUse` → `/hook/claude/pre-tool` (timeout 10, `"onFailure": "block"`): the decision.
- `PostToolUse` → `/hook/claude/post-tool` (timeout 10, `"onFailure": "block"`): records the
  result's provenance and labels. A missed post-tool hook would silently drop taint, so it also
  fails closed.

Denials reach the agent as the fixed text `Action blocked by GATE security policy.` `ASK`
becomes Claude Code's native permission prompt, with the full reason shown to you.

### All projects: `--global`

```bash
gate init --global        # ~/.config/gate/gate.yaml + hooks merged into ~/.claude/settings.json
gate lock --config ~/.config/gate/gate.yaml
chmod 444 ~/.config/gate/gate.yaml ~/.config/gate/.gate.lock
gate up --install-service # systemd (Linux) or launchd (macOS), restarts on failure
```

The policy lives outside every repository, so no project can ship a weaker one. `gate up`
resolves `--policy`, `$GATE_CONFIG`, `./gate.yaml`, then `~/.config/gate/gate.yaml`.

### Organization: `--managed`

```bash
gate init --managed --daemon-url http://127.0.0.1:8000
```

This writes `managed-settings.json` for administrators to deploy to Claude Code's OS-wide
managed-settings location. It sets `allowManagedHooksOnly: true`, restricts
`allowedHttpHookUrls` to the daemon, disables file mentions, and carries the same three hooks.
Users cannot remove or override them.

### Cloud sessions

Claude Code sessions that run in a cloud container read the repository's
`.claude/settings.json` like a local session does. Commit the hooks (`gate init --hooks-only`)
and the locked policy, then start the daemon inside the container before the agent runs. For
example, in the environment's setup script:

```bash
uv tool install gate-daemon && gate up --policy gate.yaml
```

Because the tool hooks fail closed, a session whose daemon is not running cannot run tools at
all.

## Agent skill

`skills/gate-daemon/SKILL.md` teaches a coding agent to inspect, explain and dry-run
gate-daemon (why a call was blocked, what a policy does), and to draft commands for you. It
starts with an Agent Workflow Rule: the agent must not edit, unlock or re-lock an existing
`gate.yaml`, edit `.claude/settings.json`, or run `gate down`. The Markdown only steers the
agent; the daemon's `builtin:self-protect` and the `.gate.lock` Policy Lock enforce it. It uses the standard skill
format (YAML frontmatter with `name` and `description`), so any agent that reads skills can
load it.

The wheel ships a copy that matches your installed version. **You** install it, not the agent:

```bash
skill="$(python -c "from gate.bundled_docs import bundled_path; print(bundled_path('skills/gate-daemon/SKILL.md'))")"
mkdir -p .claude/skills/gate-daemon && cp "$skill" .claude/skills/gate-daemon/SKILL.md   # Claude Code
mkdir -p .agents/skills/gate-daemon && cp "$skill" .agents/skills/gate-daemon/SKILL.md   # other agents
```

Use `~/.claude/skills/gate-daemon/` for every project. `.claude/**` is covered by
`builtin:self-protect`, so an agent under GATE cannot install, edit or remove the skill there.
That is intended: the skill's workflow rule only stays honest if the agent cannot rewrite it. The same
`bundled_path()` call returns `docs/CLI.md`, `docs/POLICY.md` and `docs/INTEGRATIONS.md`.

## Gemini CLI

Gemini CLI uses command hooks. `curl -sSf` pipes the hook JSON to the daemon, and on any failure
the command prints a deny decision, so `BeforeTool` always fails closed. Add to
`.gemini/settings.json`:

```json
{"hooks": {
  "BeforeAgent": [{"hooks": [{"type": "command", "command": "out=$(curl -sSf -m 5 -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8000/hook/gemini/before-agent) && printf '%s' \"$out\" || echo '{\"decision\": \"allow\"}'"}]}],
  "BeforeTool": [{"matcher": "*", "hooks": [{"type": "command", "command": "out=$(curl -sSf -m 10 -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8000/hook/gemini/before-tool) && printf '%s' \"$out\" || echo '{\"decision\": \"deny\", \"reason\": \"GATE daemon unreachable\"}'"}]}],
  "AfterTool": [{"matcher": "*", "hooks": [{"type": "command", "command": "out=$(curl -sSf -m 5 -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8000/hook/gemini/after-tool) && printf '%s' \"$out\" || echo '{\"decision\": \"allow\"}'"}]}]
}}
```

`BeforeAgent` admits the prompt (fail-open, like Claude's prompt hook). `BeforeTool` has no
native "ask", so `ASK` is denied with a "requires human approval" reason. `ESCALATE` stops the
agent (`"continue": false`).

## MCP via agentgateway

[agentgateway](https://github.com/agentgateway/agentgateway) proxies MCP traffic. Its `extAuthz`
policy sends every `tools/call` to gate-daemon's `POST /ext-authz`:

- `200` (`X-Gate-Decision: ALLOW`) forwards the call;
- `DENY`, `ASK` and `ESCALATE` return an opaque `403` with `X-Gate-Decision` and
  `X-Gate-Rule-Id`. `ASK` fails closed, because a gateway has no human-approval step;
- `initialize`, `tools/list` and other lifecycle and discovery calls are not evaluated, so a
  tainted session can still list tools while every call stays gated;
- each MCP session (`mcp-session-id`) is its own gate-daemon session, so taint and the Loop
  Breaker follow one conversation;
- if gate-daemon is unreachable, agentgateway's default `failureMode` denies.

Start from the MCP template:

```bash
gate init --template mcp-gateway   # mcp-recipient-origin (DENY), mcp-destructive-ask (ASK)
```

### Docker Compose

[`recipes/agentgateway/docker-compose.yml`](../recipes/agentgateway/docker-compose.yml) runs
both containers:

```bash
cd recipes/agentgateway
gate init --template mcp-gateway --dir ./policy
gate lock --config policy/gate.yaml && chmod 444 policy/gate.yaml policy/.gate.lock
docker compose up -d
```

agentgateway shares gate-daemon's network namespace, and gate-daemon binds loopback only. Only
the MCP port `3000` is published (on `127.0.0.1` by default), so the daemon's unauthenticated
`/trace` routes are never reachable from outside. The policy directory is mounted read-only and
checked against its `.gate.lock` at startup. Optional keys come from your shell or an untracked
`.env` file, never from the Compose file.

### Self-hosted cloud MCP for web apps

Chat apps such as the Claude, ChatGPT, Gemini and Grok web apps can call a remote MCP server
when you add it as a custom connector, where your plan supports it. Put agentgateway and
gate-daemon in front of that server, and every tool call from the chat app is governed by your
policy, provenance and signed audit, wherever the model runs.

1. **Pick a host.** Any container host that runs a Compose file or two services works:
   - **Docker Compose** on a VPS: use the recipe as is, behind a TLS reverse proxy;
   - **Fly.io:** deploy the two images as one app (agentgateway and gate-daemon in the same
     machine, so `127.0.0.1:8000` stays private) and expose only port `3000` over HTTPS;
   - **Railway:** deploy the two services from the recipe. Give gate-daemon no public domain and
     point agentgateway's `extAuthz` host at gate-daemon's private network address.
2. **Authenticate the public endpoint.** Never expose an MCP endpoint without authentication.
   Configure agentgateway's authentication (for example JWT or MCP OAuth) in
   `agentgateway.yaml` before you publish port `3000`. Never publish gate-daemon's port.
3. **Keep the policy immutable.** Bake the locked `gate.yaml` and `.gate.lock` into the image or
   mount them read-only. Store `GATE_AUDIT_HMAC_KEY` and `GATE_AUDIT_SIGNING_KEY` in the host's
   secret manager, never in the Compose file or the image.
4. **Add the connector** in the chat app with the public `https://.../mcp` URL.

There is no `UserPromptSubmit` equivalent through a gateway: gate-daemon never sees the chat
prompt. Nothing is admitted as `prompt`, so `require_origin` rules treat every recipient and URL
by where it was seen in tool results. Use `trusted_read` (via
`identity_admission.read_only_tools`) for your authoritative lookups.

## AuthZEN

`POST /access/v1/evaluation` implements the AuthZEN 1.0 evaluation API for policy enforcement
points that speak AuthZEN, including the COAZ-MCP request shape that MCP gateways send:

```json
{
  "subject": {"type": "user", "id": "alice@corp.example"},
  "action": {"name": "tools/call"},
  "resource": {"type": "tool", "id": "send_email"},
  "context": {"agent": "mcp-client", "session_id": "s-1", "arguments": {"to": "bob@corp.example"}}
}
```

- **Session:** `context.session_id`, then `subject.properties.session_id`, then
  `authzen:<subject.type>:<subject.id>`. **Action:** for `tools/call` the tool is `resource.id`.
  **Payload:** `context.arguments` or `resource.properties.arguments`.
- **Response:** `{"decision": true|false, "context": {"verdict", "rule_id", "reason", "ask",
  "shadow", ...}}`. Only `ALLOW` is `true`. `ASK` adds a `step_up` obligation and `ESCALATE`
  adds `terminate_session`.
- With OpenTelemetry on, an incoming W3C `traceparent` makes the `gate.decision` span a child of
  the gateway's span.

## OpenTelemetry

Every decision can become one metadata-only `gate.decision` span. Its attributes are
`gate.decision`, `gate.rule_id`, `gate.stage`, `gate.unit`, `gate.duration_ms` and
`gate.session_id_hash`; spans never carry arguments, URLs, commands, reasons or keys.

```bash
uv tool install "gate-daemon[otel-otlp]"          # adds the OTLP/HTTP exporter
export OTEL_EXPORTER_OTLP_ENDPOINT=https://otlp.example.com
export OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer <token>"   # read by the exporter only
gate up
```

Turn spans on in the policy (`telemetry: {otel_enabled: true}`), or with `GATE_OTEL_ENABLED=1`.
Export starts only when `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`)
is set; otherwise nothing is sent anywhere. The standard `OTEL_*` variables (service name,
headers, timeouts) are read by the exporter itself. A telemetry failure never changes, delays or
drops a verdict. The plain `gate-daemon[otel]` extra gives spans without OTLP export, for an
in-process provider.

## Always-on OS service

```bash
gate up --install-service --policy ~/.config/gate/gate.yaml           # write + enable
gate up --install-service --platform linux --dry-run                  # preview only
gate down --uninstall-service                                         # disable + remove
```

- **Linux:** a systemd user unit, `~/.config/systemd/user/gate-daemon.service`
  (`Restart=always`), enabled with `systemctl --user enable --now`.
- **macOS:** a launchd agent, `~/Library/LaunchAgents/org.gate-framework.gate-daemon.plist`
  (`RunAtLoad`, `KeepAlive`), loaded with `launchctl load -w`.
- The unit carries only `GATE_CONFIG`, `GATE_HOST`, `GATE_PORT`, `GATE_AUDIT_PATH` and, with
  `--shadow`, `GATE_SHADOW_MODE`. No secret is ever written to it: keys stay in the OS keyring.
- Installing validates the policy and its lock first. After editing the policy, re-lock it and
  run `gate reload`, or restart the service.
- **Native Windows:** not supported. `--install-service` exits `1` and writes nothing. Run
  `gate up` after each login, or run gate-daemon inside WSL2 with `systemd --user`.

## Operating systems

| | Linux | macOS | Native Windows | Windows + WSL2 |
|---|---|---|---|---|
| Daemon, `gate` CLI, Claude Code hooks | Yes | Yes | Yes | Yes |
| `gate up` / `down` / `status` / `reload` | Yes | Yes | Yes | Yes |
| `gate up --install-service` | systemd `--user` | launchd | No (use `gate up` or WSL2) | systemd `--user` |
| Read-only policy | `chmod 444` | `chmod 444` | `attrib +R` (not isolation) | `chmod 444` |

- **Claude Code on native Windows** runs `Bash` tool commands in Git Bash when it is installed,
  and falls back to PowerShell otherwise. GATE's Claude Code hooks are HTTP hooks, so they work
  either way. `builtin:self-protect` matches `C:\repo\gate.yaml` and `C:/repo/gate.yaml` alike,
  including unquoted backslash paths in PowerShell commands.
- **Gemini CLI** hooks above are POSIX shell one-liners (`curl`, `$(...)`). On native Windows,
  run them under Git Bash or WSL2.
- **Claude Code sandboxing and `systemd --user` need WSL2.** Native Windows has neither, so the
  OS/network sandbox that GATE is designed to pair with is only available under WSL2 there.
- **Read-only is not isolation on Windows.** `attrib +R gate.yaml .gate.lock` stops casual
  edits, but any process running as you can clear it. To keep a policy out of an agent's
  reach, give it an NTFS ACL that your agent's account cannot write (`icacls`). POSIX modes such
  as `0444` / `0600` do not isolate users on NTFS. `gate lock` and `gate check` print the right
  hint for each OS.
- `cryptography` is a base dependency on every OS, so signed audit (`gate audit enable`,
  `gate audit pubkey`, `gate verify-audit`) needs no extra. The `[audit-sign]` extra still
  exists for older install commands.
