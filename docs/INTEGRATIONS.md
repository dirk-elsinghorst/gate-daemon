# Integrations

gate-daemon is one HTTP daemon with thin adapters per surface. Every surface reaches the same
transport-agnostic scheduler, policy, provenance graph and audit log. Start it with `gate up`
(background), `gate up --install-service` (always on), or `gate-daemon` (foreground). By
default it listens on `http://127.0.0.1:8000`.

| Surface | Endpoint(s) | Wiring |
|---|---|---|
| Claude Code | `/hook/claude/user-prompt`, `/hook/claude/pre-tool`, `/hook/claude/post-tool` | `gate init` (project), `--global`, `--managed` |
| Gemini CLI | `/hook/gemini/before-agent`, `/hook/gemini/before-tool`, `/hook/gemini/after-tool` | `.gemini/settings.json` command hooks |
| Cursor | `/hook/cursor/prompt`, `/hook/cursor/pre-tool`, `/hook/cursor/post-tool` | `gate init --client cursor` |
| OpenAI Codex CLI | `/hook/codex/prompt`, `/hook/codex/pre-tool`, `/hook/codex/post-tool` | `gate init --client codex` |
| Google Antigravity | `/hook/antigravity/prompt`, `/hook/antigravity/pre-tool`, `/hook/antigravity/post-tool` | `gate init --client antigravity` |
| MCP gateways | `/ext-authz` | agentgateway `extAuthz` ([recipe](../recipes/agentgateway/)) |
| AuthZEN PDP clients | `/access/v1/evaluation` | AuthZEN 1.0 / COAZ-MCP request shapes |
| Observability | OTLP/HTTP spans | `gate-daemon[otel-otlp]` + `OTEL_EXPORTER_OTLP_ENDPOINT` |
| Coding agents | `skills/gate-daemon/SKILL.md` | [agent skill](#agent-skill), installed by a human |

## Claude Code

### Local project

`gate setup` does all of this step by step, with a preview (see
[CLI.md](CLI.md#gate-setup)). By hand:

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

**In plain words:** on your own laptop, `gate init` is enough, and you can remove its hooks again at
any time. In a team of 50 that is the problem: anyone, or any agent, can delete a line in
`.claude/settings.json`. Managed mode writes the hooks into a file that belongs to the
administrator. Claude Code reads it before every user or project setting, and those cannot override
it.

The command writes `managed-settings.json`; your MDM (Intune, Jamf, ...) copies it to:

| OS | Path |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux, WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

Give the file to root or the Administrators group and make it read-only for users. `/status` in
Claude Code shows whether it is active.

| Setting | In the file | Effect |
|---|---|---|
| `allowManagedHooksOnly: true` | yes | Hooks from users, projects and plugins do not run, so none can interfere |
| `allowedHttpHookUrls` | yes | HTTP hooks may only call your daemon |
| `onFailure: "block"` on the tool hooks | yes | No answer from the daemon means no tool call |
| `env.CLAUDE_CODE_DISABLE_FILE_MENTIONS: "1"` | yes | `@file` would read a file without a tool call, so without a hook |
| `permissions.disableBypassPermissionsMode: "disable"` | add it | Nobody can start Claude Code with permission checks off |
| `httpHookAllowedEnvVars` | add it if needed | Names the variables a hook header may contain, for a token that your reverse proxy checks |

#### A daemon on every laptop, or one for all?

**Recommended: one daemon per laptop.** The MDM installs `gate-daemon`, the locked policy, the managed
settings and a login script that starts the daemon. Only the metadata goes to a central place, over
OTLP. The [recipe](HOWTO.md#12-roll-out-to-a-team-with-mdm) has the steps.

`gate init --managed --daemon-url https://gate.corp.example` points every laptop at one central daemon
instead. Know the price:

1. **No TLS and no login built in.** The daemon speaks plain HTTP and trusts whoever reaches it. You
   need a reverse proxy that does both. `/trace` shows recent decisions to anyone, so do not route it.
2. **State is in memory.** Taint, origins and frozen sessions live in one process. Two replicas
   without sticky sessions, or a restart, lose track of what a session has read.
3. **The kill switch is shared.** `gate stop --all` stops all 50 engineers.
4. **An outage stops everyone**, because the hooks fail closed.

#### What managed mode does not stop

| Way around it | Covered? |
|---|---|
| Editing or deleting user and project settings | Yes, they cannot override managed settings |
| Settings from the Claude admin console | Careful: by default Claude Code uses [one managed source](https://code.claude.com/docs/en/server-managed-settings), and the console comes before MDM and the file. If your organization sets any policy there, put the hooks there too |
| A user with local admin rights or `sudo` | No. They can change the file or stop the daemon. Take the rights away, or detect it with MDM and by a missing `gate.daemon.up` |
| Another agent, or a script in a terminal | No. Managed mode covers Claude Code only |
| An MCP tool that needs a company credential | Yes, if only the gateway holds the credential: [agentgateway with gate-daemon](#mcp-via-agentgateway) on a server is the hard boundary, whatever runs on the laptop |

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

**You** install it, not the agent. `gate setup` finds the agents in your home directory
(`~/.claude`, `~/.agents`, `~/.gemini`, `~/.cursor`) and installs the copy that matches your
version, with the three guides it refers to under `references/`:

```bash
gate setup --yes --skill detected   # or --skill claude, --skill gemini, ...
```

Run it again after an upgrade. It never creates an agent's directory, keeps other files in the skill
folder and leaves a linked skill folder alone. For agents that take an upload, build the same folder
as a zip with `python -m gate.skill_pack --out-dir dist`.

To install it for one project only, copy the file from the wheel:

```bash
skill="$(python -c "from gate.bundled_docs import bundled_path; print(bundled_path('skills/gate-daemon/SKILL.md'))")"
mkdir -p .claude/skills/gate-daemon && cp "$skill" .claude/skills/gate-daemon/SKILL.md   # Claude Code
mkdir -p .agents/skills/gate-daemon && cp "$skill" .agents/skills/gate-daemon/SKILL.md   # other agents
```

`.claude/**` is covered by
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

## Cursor, Codex CLI and Antigravity

```bash
gate init --client cursor         # or codex, antigravity; add --global for all projects
gate lock && gate up
```

This merges [`gate hook`](CLI.md#gate-hook) into the agent's hook file and keeps everything else in it.
An existing `gate.yaml` is kept: several agents can share one policy and one daemon.

| | Cursor | Codex CLI | Antigravity |
|---|---|---|---|
| Hook file | `.cursor/hooks.json` | `.codex/hooks.json` | `.agents/hooks.json` |
| **Tested** | Against the published format; **not run live** | **Live** with Codex 0.180.0 on Linux and a scripted model: allow, deny, patches, daemon down | Against the published format; **not run live** |
| `DENY`, `ASK` | Both deny | Both deny | Both deny |
| `ESCALATE` | Denies; the next prompt is refused | Denies; the next prompt, or a running turn after its next tool result, stops | Denies; the turn ends before the next model call |
| If the hook itself fails | Blocks, because GATE sets `failClosed: true` | Blocks from Codex 0.173 on, because GATE sets `onFailure: "block"`. Older versions run the tool | **Runs the tool.** The command therefore denies by itself if `gate` cannot start |
| Before it works | Trust the workspace | Trust the project, then trust each hook in `/hooks` | Trust the workspace |

`ASK` always denies here, with the text "Action requires human approval": Cursor accepts `ask` on
`preToolUse` but does not enforce it, and Codex rejects it. For Antigravity GATE does the same on
purpose, since a remembered "Always Allow" would answer for the human.

**One policy for all.** Each adapter translates tool names, so your rules keep working:

| Policy name | Cursor | Codex | Antigravity |
|---|---|---|---|
| `Bash` | `Shell` | `Bash` | `run_command`, input typed into a task |
| `Read` | `Read` | (Codex reads through its shell) | `read_file` |
| `Write`, `Edit` | `Write`, `Delete` | `apply_patch`, one check per file | `write_file`, `edit_file` |
| `mcp__<server>__<tool>` | MCP tools | MCP tools | `call_mcp_tool` |

Other tools keep the name the agent sends; look it up in `audit.jsonl`. A file deleted by a tool instead
of `rm` counts as `Edit`, so a rule on `rm` does not see it. Session ids get a prefix (`cursor:...`),
and agents may not edit the hook files above (`builtin:self-protect`).

Good to know:

- **Cursor.** The desktop app is now also called Grok Build, and its hook documentation moved there. File
  and event names are unchanged. Its Terminal UI reads the file too but expects other replies; GATE
  does not support it. An MCP call is checked twice: once as `mcp__unknown__<tool>`, since
  `preToolUse` does not name the server, and once with the server's name. Old command-line versions
  were reported to run only the shell events; for them add the same command under
  `beforeShellExecution`. GATE cannot withhold a tool result if the daemon is down at that moment.
- **Codex.** Changing the hook command, for example with another `--daemon-url`, makes Codex ask for
  trust again. Until then the hook **does not run**. Web search runs at the model provider, so no
  hook sees it.
- **Antigravity.** A conversation and its subagents share one session. Only what you type in the main
  conversation counts as origin `prompt`. Tools loaded eagerly arrive as `mcp_<server>_<tool>` and
  become `mcp__<server>_<tool>`: write such a rule as `mcp__slack_.*`.
- The opt-in output sanitizer changes results for Claude Code only.

### Not included yet

| Agent | Why not in 0.3.4 |
|---|---|
| GitHub Copilot CLI, VS Code | It has [`preToolUse` hooks](https://docs.github.com/en/copilot/reference/hooks-reference) with allow, deny and ask, but two spellings of the same event with different fields. Needs its own adapter and a live test |
| Windsurf (Cascade) | Its [hooks](https://docs.windsurf.com/windsurf/cascade/hooks) block only through exit code `2`, not through a JSON reply, so `gate hook` does not fit as it is |
| OpenCode | Extended by JavaScript or TypeScript plugins inside its process, not by a hook file |
| Agent Plugins 1.1.0 | The [portable format](https://agent-plugins.org/schemas/1.1.0/hooks.schema.json) is new. In Antigravity it fails open and cannot be set to block, so the native files are safer today |

## MCP via agentgateway

[agentgateway](https://github.com/agentgateway/agentgateway) proxies MCP traffic. Its `extAuthz`
policy sends every `tools/call` to gate-daemon's `POST /ext-authz`:

- `200` (`X-Gate-Decision: ALLOW`) forwards the call;
- `DENY`, `ASK` and `ESCALATE` return an opaque `403` with `X-Gate-Decision` and
  `X-Gate-Rule-Id`. `ASK` fails closed, because a gateway has no human-approval step;
- `initialize`, `tools/list` and other lifecycle and discovery calls are not evaluated, so a
  tainted session can still list tools while every call stays gated;
- each MCP session (`mcp-session-id`) is its own gate-daemon session, so the Loop Breaker and
  `gate stop --session` follow one conversation;
- only the request is checked: tool results do not pass through gate-daemon, so rules and probes on
  results, and the labels they set, do not apply here;
- if gate-daemon is unreachable, agentgateway's default `failureMode` denies.

agentgateway sends the bare tool name (`send_email`). Choose the policy by what your client sends:

- **A standalone gateway (no prompts):** use the recipe's
  [`policy/gate.yaml`](../recipes/agentgateway/policy/gate.yaml). It checks bare and `mcp__...` names
  with a recipient allowlist, a URL allowlist, an amount ceiling and a block on destructive tools. Put
  in your domain and tool names first.
- **A client that also sends prompts:** `gate init --template mcp-gateway`. `mcp-recipient-origin`
  (`DENY`) covers `mcp__...` names and refuses every recipient and URL without a prompt.
  `mcp-destructive-ask` (`ASK`) covers both kinds of names. The end of the file holds a disabled
  allowlist rule for bare names.

### Docker Compose

[`recipes/agentgateway/docker-compose.yml`](../recipes/agentgateway/docker-compose.yml) runs
both containers:

```bash
cd recipes/agentgateway
# First edit policy/gate.yaml: your domain, your tool names.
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

There is no `UserPromptSubmit` equivalent through a gateway: gate-daemon sees neither the chat prompt
nor the tool results. Nothing is ever admitted, so `require_origin` rules refuse every recipient and
URL they check. That is why the recipe's policy uses allowlists on the arguments
([more](HOWTO.md#6-guard-mcp-servers-and-other-agents)).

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

The daemon can export three metadata-only signals over OTLP (`http/protobuf`). None of them ever
carries arguments, URLs, commands, prompts, reasons or keys, and a telemetry failure never changes,
delays or drops a verdict or an audit line.

| Signal | Content |
|---|---|
| Traces | One `gate.decision` span per decision: `gate.decision`, `gate.rule_id`, `gate.stage`, `gate.unit`, `gate.duration_ms`, `gate.session_id_hash` |
| Metrics | `gate.daemon.up`, `gate.decisions.total`, `gate.decision.duration` (ms), `gate.sessions.active`, `gate.sessions.tainted`, `gate.sessions.frozen`. Never a session id |
| Logs | One `gate.decision` record per `audit.jsonl` line: `seq`, `entry_digest`, `policy_sha256`, `decision`, `stage`, `rule_id`, `session_id_hash`. `entry_digest` is the digest the next audit line must chain to, so logs kept elsewhere also reveal a truncated local audit. One `gate.security` record per human stop, resume or unfreeze (`ERROR`) and per rejected admin request (`WARN`), without the operator or the reason |

### View it locally

```bash
uv tool install "gate-daemon[otel-otlp]"          # adds the OTLP/HTTP exporter
gate telemetry init --target grafana-lgtm         # Grafana with the GATE dashboard (needs Docker)
gate reload
```

`init` prints the `docker compose` command that starts Grafana on `http://127.0.0.1:3000`, and
`gate telemetry status` shows it again, with the one that stops it. Without
Docker, `gate telemetry enable --target aspire|otel-tui|otel-desktop-viewer` points the daemon at a
lighter viewer. Neither command changes `gate.yaml` or its lock: the target is stored in
`<config_dir>/telemetry.json`.

Give each daemon its own `--instance` name when several share a viewer. In the dashboard:

- a daemon that was killed sends no final `gate.daemon.up = 0` (always the case for `gate down` on
  Windows), so treat a missing series as down;
- `gate.sessions.active` counts the sessions held in memory, so it grows until a restart.

### Send it to a collector

```bash
gate telemetry enable --target otlp --endpoint https://otlp.example.com --header-secret Authorization
gate reload
```

The header's value is prompted for and stored in the OS keyring, bound to that endpoint. On a
headless machine, export `GATE_TELEMETRY_HEADER_SECRET`, or use the standard variables, which always
take precedence over `telemetry.json`:

```bash
export GATE_OTEL_ENABLED=1                        # or telemetry: {otel_enabled: true} in the policy
export OTEL_EXPORTER_OTLP_ENDPOINT=https://otlp.example.com
export OTEL_EXPORTER_OTLP_HEADERS="authorization=Bearer <token>"   # read by the exporter only
gate up
```

`telemetry.json` is not covered by the Policy Lock. Whoever can edit it can redirect the metadata
above, but not a secret stored in the keyring; a secret in `GATE_TELEMETRY_HEADER_SECRET` has no such
protection. With telemetry on but no target and no `OTEL_EXPORTER_OTLP_*ENDPOINT`, nothing is sent
anywhere. The plain `gate-daemon[otel]` extra gives spans without OTLP export, for an in-process
provider.

Every signal carries `service.instance.id`, `gate.mode` (`enforce` or `shadow`), `gate.lockdown`,
`gate.policy_sha256` and, if the policy has one, its
[`system:` block](POLICY.md#optional-describe-the-governed-system).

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
  run `gate reload`, which restarts the service. `gate status` and `gate check` warn while the
  service has not loaded the current policy or telemetry settings.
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
