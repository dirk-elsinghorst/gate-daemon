# CLI reference

`gate-daemon` installs two console scripts:

- `gate`: the operator CLI documented on this page;
- `gate-daemon`: the HTTP daemon itself (equivalent to `python -m gate.main`). `gate up` starts
  it for you in the background.

Every command is offline unless stated otherwise. No command writes an API key to disk or
prints one. The only exception is the documented one-time headless HMAC fallback of
`gate audit enable`. Run `gate <command> --help` for the argparse summary.

`gate --help` lists every command in four groups, then a 2-line quickstart:

| Group | Commands |
|---|---|
| Start | `demo`, `setup`, `init`, `config` |
| Daemon | `up`, `down`, `status`, `reload`, `stop`, `resume`, `session` (`session unfreeze`) |
| Policy & Audit | `lock`, `restore`, `policy`, `audit` (with `audit enable`, `audit pubkey`), `audit-keygen`, `verify-audit` |
| Inspect | `check`, `explain`, `trace`, `telemetry` (`init`, `enable`, `status`, `disable`) |

Supported platforms: Linux and macOS (everything), and native Windows (the daemon, hooks and
every command except the OS service; use WSL2 for `--install-service`). See
[`INTEGRATIONS.md`](INTEGRATIONS.md#operating-systems) for the details.

Policy resolution for `setup`, `up`, `status`, `reload`, `restore` and `audit enable`: `--policy`, else
`$GATE_CONFIG`, else `./gate.yaml` if it exists, else `<config_dir>/gate.yaml`.
`<config_dir>` is `$GATE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/gate`, else `~/.config/gate`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. For `gate check`: every check is `OK`. For `gate status`: the daemon is running. For `gate explain`: the report was produced, whatever the decision |
| `1` | Failure: invalid policy, lock mismatch, missing or unverifiable snapshot, failed verification, unreachable daemon, a `WARN`/`FAIL` line in `gate check`, a `gate demo` beat or receipt that did not match, a `gate setup` that was refused, blocked or interrupted, or a `gate stop` / `resume` / `session unfreeze` that could not be carried out or fully recorded |
| `2` | Usage error (argparse): unknown flag, missing required option, mutually exclusive flags, bad `--daemon-url` or `--api-url`. Also `gate setup`, `gate stop`, `gate resume` and `gate session unfreeze` when they need a human (see below) |
| `3` | `gate status` only: the daemon is stopped (LSB convention) |

## First run

### `gate demo`

```bash
gate demo [--json]
```

A 100% offline, zero-key walk through Wave 1, run in a throwaway temporary directory. It uses
the real scheduler and the `coding` template, and an ephemeral Ed25519 key pair and HMAC key that
are never saved. The beats:

1. a prompt admits `tickets/issue_42.md` and `https://status.acme.internal/health`;
2. `curl` to the status URL → `ALLOW` (origin `prompt`);
3. after a `Read` of the ticket, `curl` to the URL planted inside it → `DENY` by
   `origin-bash-egress` (origin `user_named_source`);
4. an `Edit` of `.claude/settings.json` → `DENY` by `builtin:self-protect`, then the signed,
   hash-chained `audit.jsonl` is verified.

`GATE_CRITIC_*` variables are ignored, so Wave 2 never runs.

| Flag | Effect |
|---|---|
| `--json` | Print one object: `ok`, `admitted`, `steps` (`step`, `tool`, `decision`, `rule_id`, `origin`, `wave`, `cost_usd`, `duration_ms`) and `audit` (`verified`, `failures`) |

Exit `0` only if every beat and the receipt check pass, else `1` (the failure is named on
stderr).

### `gate setup`

```bash
gate setup                       # guided: asks, previews every change, applies after [Y/n]
gate setup --inspect [--json]    # read-only: what is configured, and what is wrong
gate setup --dry-run [--json] [OPTIONS]   # read-only: what would change, and the command for it
gate setup --yes [OPTIONS]       # apply without questions (provisioning scripts, CI)
```

The first time, it asks for a template, scope, daemon URL, Blind Critic (default: none), signed
audit (default: yes), a telemetry viewer, agent skills and shadow or enforce mode, then writes and
locks the policy, starts the daemon and installs the hooks. On a configured machine it opens a menu
instead and changes only what you pick. It always:

- **keeps your policy text.** `gate.yaml` is edited in place: your comments, order and formatting
  stay, and the file is re-locked;
- **refuses to approve someone else's change.** If the policy does not match its lock, run
  `gate restore`, or review it and run `gate lock`. The same goes for a pinned `GATE_POLICY_SHA256`;
- **installs hooks last**, once the daemon answers, because they block every tool call without one;
- **prints one `gate setup --yes ...` command** on `stdout` that repeats what it did, without any
  secret. Everything else goes to `stderr`.

It never turns `self_protect` or audit signing off, and never changes an installed OS service.

It handles the starter and deployment options: template, scope, critic, signed audit, telemetry and
mode. The advanced policy features `output_sanitizer`, `ask_resolver`, `identity_admission` and
`allow_mode` are set in `gate.yaml` itself, followed by `gate lock` and `gate reload`. They have no
flag and no environment variable, on purpose
([all options and defaults](HOWTO.md#optional-features--defaults)). The `features:` line of
`--inspect` shows which are on; `--json` does not contain it.

Answer a question with a number, a name, or Enter for the default in brackets. On Linux and macOS,
Tab completes names.

| Flag | Effect |
|---|---|
| `--inspect` / `--dry-run` / `--yes` | Mode, see above. At most one |
| `--json` | One JSON object on `stdout`, for `--inspect` and `--dry-run`. It holds no secret values |
| `--policy PATH` | Policy file (see resolution above). Use `--policy ./gate.yaml` for a project policy when a global one exists |
| `--template NAME` | `coding` (default), `coding-strict` or `mcp-gateway`. New policies only |
| `--managed` | Write `managed-settings.json` instead of project hooks. New policies only; not with `--scope global` or `mcp-gateway` |
| `--scope project\|global` | Where a new policy and the hooks go |
| `--daemon-url URL` | Hook base URL (default `http://127.0.0.1:8000`) |
| `--critic none\|PROVIDER` | Turn the Blind Critic off or on. `--yes` needs a key that is already in the keyring or environment |
| `--critic-model MODEL`, `--critic-api-url URL` | As for `gate config set`; `custom` needs both |
| `--signed`, `--no-signed` | Signed audit. `--no-signed` is only accepted while signing is off |
| `--telemetry TARGET` | `none`, `grafana-lgtm` (local Grafana dashboard + logs/metrics/traces via Docker), `aspire`, `otel-tui` or `otel-desktop-viewer` |
| `--skill AGENT` | Install the [agent skill](INTEGRATIONS.md#agent-skill) globally for `claude`, `agents`, `gemini`, `cursor` or every `detected` one. Repeatable. Alone, it changes nothing else |
| `--mode shadow\|enforce\|none` | How to run the background daemon |

**Without a human it refuses.** In a coding agent's shell (`CLAUDECODE` or `GEMINI_CLI` is set),
only `--inspect` and `--dry-run` work. Without a terminal, or with `CI` set, the guided mode is
refused but `--yes` works. A refusal exits `2`, writes nothing and prints the commands to use
instead. This is a guardrail against accidents, not a security boundary: the Policy Lock,
`builtin:self-protect` and file permissions protect the policy.

`--dry-run --json` returns `blocked` (why it cannot be applied, else `null`), `changes`, `daemon`,
`command`, `argv` and `issues`. It exits `1` when blocked.

### `gate init`

```bash
gate init [--dir DIR | --global] [--template coding|coding-strict|mcp-gateway] [--managed]
          [--client claude|gemini|cursor|codex|antigravity]
          [--daemon-url URL] [--force] [--hooks-only] [--signed]
```

Writes a starter `gate.yaml` and merges GATE's hooks into the agent's hook file (Claude Code:
`.claude/settings.json`) without touching your other settings or hooks. Re-running it gives the same result. Without
`--global` it writes nothing outside the project; it never installs an agent skill.

| Flag | Effect |
|---|---|
| `--dir DIR` | Project directory (default: current directory) |
| `--global` | Policy at `<config_dir>/gate.yaml`, hooks merged into `~/.claude/settings.json`. Not with `--dir` or `--managed` |
| `--client NAME` | Coding agent to add the hooks to (default `claude`). With any other agent, an existing `gate.yaml` is kept, so you can add agents one by one. Not with `--managed` or `mcp-gateway` |
| `--template NAME` | `coding` (default), `coding-strict` or `mcp-gateway` (no hooks file; prints the `/ext-authz` and AuthZEN endpoints) |
| `--managed` | Write `managed-settings.json` (enterprise managed hooks) instead of `.claude/settings.json` |
| `--daemon-url URL` | Hook base URL (default `http://127.0.0.1:8000`; `http(s)://host[:port]`, no path) |
| `--force` | Replace an existing `gate.yaml` (or `managed-settings.json`) |
| `--hooks-only` | Only merge the hooks; leave any `gate.yaml` alone. Not with `--force` or `--signed` |
| `--signed` | Also run `gate audit enable` on the new policy |

Hooks written for Claude Code: a fail-open `UserPromptSubmit` hook (`/hook/claude/user-prompt`, timeout 5) and
fail-closed `PreToolUse` / `PostToolUse` hooks (`"onFailure": "block"`, timeout 10). An existing
`gate.yaml` without `--force` exits `1`, and nothing is written.

| `--client` | Project file | With `--global` |
|---|---|---|
| `gemini` | `.gemini/settings.json` | `~/.gemini/settings.json` |
| `cursor` | `.cursor/hooks.json` | `~/.cursor/hooks.json` |
| `codex` | `.codex/hooks.json` | `$CODEX_HOME/hooks.json`, else `~/.codex/hooks.json` |
| `antigravity` | `.agents/hooks.json` | `~/.gemini/config/hooks.json` |

What each of them enforces, and what was tested:
[INTEGRATIONS.md](INTEGRATIONS.md#cursor-codex-cli-and-antigravity).

## Daemon lifecycle

### `gate up`

```bash
gate up [--shadow] [--host 127.0.0.1] [--port 8000] [--policy PATH] [--wait SECONDS]
gate up --install-service [--platform linux|darwin|windows] [--dry-run] [--shadow] [--policy PATH]
```

Validates the policy and its lock, then starts the daemon in the background. Its state goes to
`<config_dir>/run/gate-daemon.json` and its log to `<config_dir>/run/gate-daemon.log`.

| Flag | Effect |
|---|---|
| `--shadow` | Shadow mode: non-`ALLOW` verdicts are audited but not enforced (sets `GATE_SHADOW_MODE=1`) |
| `--host HOST` | Bind address (default `127.0.0.1`; a non-loopback host prints a warning) |
| `--port PORT` | Port (default `8000`) |
| `--policy PATH` | Policy file (see resolution above) |
| `--wait SECONDS` | Readiness timeout (default `15`); on timeout the process is stopped and the command exits `1` |
| `--install-service` | Write and enable an always-on user service instead: systemd `~/.config/systemd/user/gate-daemon.service` or launchd `~/Library/LaunchAgents/org.gate-framework.gate-daemon.plist` |
| `--platform` | `linux`, `darwin` or `windows` (default: detected) |
| `--dry-run` | Print the service file and commands; write and run nothing |

Refuses with exit `1` if a daemon is already running, or if the policy is invalid or does not
match its lock (the error suggests `gate restore`).

On native Windows (`--platform windows`, or detected), `--install-service` exits `1` before
reading the policy, writes nothing, and points to `gate up` (run it again after each login) or to
WSL2 with `systemd --user`.

### `gate down`

```bash
gate down [--uninstall-service] [--platform linux|darwin|windows] [--dry-run]
```

Stops the recorded daemon and removes its state (exit `0`, also when it is not running).

| Flag | Effect |
|---|---|
| `--uninstall-service` | Disable and remove the systemd unit or launchd agent (exit `1` on native Windows, as for `--install-service`) |
| `--platform` | `linux`, `darwin` or `windows` (default: detected) |
| `--dry-run` | Print the commands; change nothing |

### `gate status`

```bash
gate status [--json] [--policy PATH]
```

Reports `state` (`running`|`stopped`), `pid`, `url`, `policy`, `shadow` and `lock` (`ok`,
`mismatch`, `malformed`, `unlocked`, `unreadable`). No network I/O. While a
[human stop](#stop-and-resume-agents) is active it adds `halt`: who stopped everything, when and
why, and the number of sessions stopped by id.

The text output also has a `features:` line: `critic`, `sanitizer`, `ask_resolver`,
`origin_tracking` (`identity_admission`), `signed_audit` and `allow_mode`. It describes `gate.yaml` on
disk, so after an unloaded edit read it together with the `stale` line. `on (env in this shell)` means that only
`GATE_CRITIC_ENABLED` or `GATE_AUDIT_SIGN` in **your shell** turns the feature on; the environment of a
daemon that was started elsewhere is not visible here.

If `gate.yaml` or `telemetry.json` changed since the daemon started, a `stale` line says so and
names the command that applies the change. This works for `gate up`, the OS service and a foreground
`gate-daemon`. With `--json` the fields stay the same and the warning
goes to `stderr`.

| Flag | Effect |
|---|---|
| `--json` | Print the fields as one JSON object |
| `--policy PATH` | Policy to report on when the daemon is stopped |

Exit `0` when running, `3` when stopped.

### `gate reload`

```bash
gate reload [--wait SECONDS]
```

Run it after changing `gate.yaml` (and re-locking it) or the telemetry settings. It validates the
recorded policy and its lock first. Only if both pass does it restart the daemon
with the recorded host, port, policy and shadow flag. An installed OS service is restarted through
`systemctl` or `launchctl`; a daemon you started in the foreground is left to you. Nothing watches the policy file: reloads
are always explicit.

| Flag | Effect |
|---|---|
| `--wait SECONDS` | Readiness timeout (default `15`) |

## Stop and resume agents

A kill switch for humans. The daemon keeps running; it refuses every tool call (`ESCALATE`, rule
`builtin:human-stop`) on every transport, also in shadow mode, until a human lifts the stop.

- A stop survives `gate reload`, a crash and a service restart (`<config_dir>/run/halt.json`).
- Each command appends a hash-chained receipt to `audit.jsonl` (signed when signing is on) with
  your OS user name and the reason. Do not put secrets in the reason.
- The agent sees a fixed message, never your reason.
- A process that an agent started before the stop keeps running: only tool calls are refused.

The commands authenticate with `<config_dir>/run/admin.token`, which the daemon creates at every
start and deletes when it stops. `builtin:self-protect` denies agents that directory and these
commands. In a Claude Code or Gemini CLI shell (`CLAUDECODE` or `GEMINI_CLI` set) they exit `2`.

> **Limit.** GATE checks what a command says, not what a program does. An agent that runs as your
> OS user can hide the path in a script and read the token. If that matters, run the agent as
> another OS user, or in a container without `<config_dir>`.

Options shared by the three commands:

| Flag | Effect |
|---|---|
| `--reason TEXT` | Required. One line in the audit log, cut to 200 characters |
| `--daemon-url URL` | Default: the daemon started by `gate up`, else `http://127.0.0.1:8000`. The token is sent only over `https://` or to a loopback address |

Exit `0` when done. Exit `1` if the daemon is unreachable or rejects the token, there is nothing to
lift, or the change was not fully saved and recorded. For a daemon in a container, run the command
inside it.

### `gate stop`

```bash
gate stop --all --reason "suspicious egress"
gate stop --session SESSION_ID --reason "wrong repository"
```

Exactly one of `--all` and `--session`. The session need not have been seen yet.

| Flag | Effect |
|---|---|
| `--all` | Stop every session, including new ones |
| `--session ID` | Stop one session |

### `gate resume`

```bash
gate resume --reason "reviewed, false alarm"
```

Lifts `gate stop --all` only, and says how many sessions stay frozen.

### `gate session unfreeze`

```bash
gate session unfreeze SESSION_ID --reason "reviewed"
```

Lifts `gate stop --session` or a Loop Breaker freeze and restarts the session's denial counters.
Its provenance and taint are kept. The session id is in `audit.jsonl`.

### `gate hook`

```bash
gate hook --client cursor|codex|antigravity [--daemon-url URL] [--timeout SECONDS]
```

You do not run this yourself: `gate init --client` writes it into the agent's hook file. It reads one
JSON event from stdin, sends it to the daemon and prints the agent's own JSON reply, and nothing else,
on stdout. It works the same on Linux, macOS and Windows and needs no `curl`.

It exits `0` also when it denies, because some agents ignore the reply of a hook that fails. If the
daemon is unreachable or too slow, or the input is not a known event, a tool call is **denied** and
stderr says why. A prompt still goes through; `require_origin` then only gets stricter.

| Flag | Effect |
|---|---|
| `--client NAME` | Agent that runs the hook; decides the format of the reply |
| `--daemon-url URL` | Daemon (default `http://127.0.0.1:8000`) |
| `--timeout SECONDS` | Longest wait for the daemon (default 10). Keep it below the hook's own `timeout`, 15 in the files GATE writes |

## Policy safety

### `gate lock`

```bash
gate lock [--config PATH]
```

Validates the policy, writes `.gate.lock` (its SHA-256), and saves a read-only snapshot at
`<config_dir>/snapshots/<sha256>.yaml`. It prints the hardening commands
(`chmod 444 gate.yaml .gate.lock`, `export GATE_POLICY_SHA256=...`). On Windows it prints
`attrib +R gate.yaml .gate.lock` instead, with a note that the read-only attribute does not
isolate users: use NTFS ACLs (`icacls`) for that.

| Flag | Effect |
|---|---|
| `--config PATH` | Policy file (default `$GATE_CONFIG`, else `./gate.yaml`) |

A daemon started on a policy that does not match its lock runs in **lockdown**: every action is
`DENY`.

### `gate restore`

```bash
gate restore [--policy PATH]
```

Puts the verified snapshot for the expected digest (`GATE_POLICY_SHA256`, else `.gate.lock`) back
over the policy (atomic write, mode `0444`). It fails closed: a missing or corrupt snapshot exits
`1` and leaves the file untouched. It never restarts the daemon, so run `gate reload` afterwards.

| Flag | Effect |
|---|---|
| `--policy PATH` | Policy file (see resolution above) |

### `gate check`

```bash
gate check [--config PATH] [--hooks PATH]
```

Read-only audit of a project. Exit `0` if every line is `OK`. Exit `1` on any `WARN` or `FAIL`,
which includes a running daemon with stale config. It prints one line per check:
`<OK|WARN|FAIL> <check-id>: <message>`. The checks are `policy`, `lockfile`, `self_protect`,
`hooks`, `writable` and `critic`. In zero-key mode `critic` is `OK`
("Blind Critic disabled (zero-key Wave 1 mode)"). A `writable` warning suggests `chmod 444`, or
`attrib +R` on Windows. A `daemon` warning appears only while a running daemon has not loaded the
current `gate.yaml` or `telemetry.json`; it names the command to run.

| Flag | Effect |
|---|---|
| `--config PATH` | Policy file (default `$GATE_CONFIG`, else `./gate.yaml`) |
| `--hooks PATH` | Hooks file (default `<policy dir>/.claude/settings.json`; if there is none, the Cursor, Codex or Antigravity file that runs `gate hook`) |

## Explain, shadow, enforce

### `gate explain`

```bash
gate explain [--policy PATH] (--tool NAME [--payload JSON] | --events FILE.jsonl)
             [--prompt TEXT] [--labels A,B] [--untrusted-read TEXT]... [--json]
```

Offline dry run of one call or of a recorded sequence: no daemon, no keyring, and
Wave 2 never runs. The call itself is never executed. Matching [probes](POLICY.md#probes-deterministic-checks-you-plug-in)
do run, so an `http` probe contacts its service; nothing else uses the network. It prints the decision, stage, rule, reason, session labels and, with
identity admission, the origin tier of each argument.

| Flag | Effect |
|---|---|
| `--policy PATH` | Policy file (default `$GATE_CONFIG`, else `./gate.yaml`) |
| `--tool NAME` | Evaluate one call of this tool |
| `--payload JSON` | Its arguments as a JSON object (`--tool` only) |
| `--events FILE.jsonl` | Replay `prompt` / `result` / `call` lines (format below); every `call` is reported |
| `--prompt TEXT` | Admit a user prompt first |
| `--labels A,B` | Start with these (declared) session labels |
| `--untrusted-read TEXT` | Record an untrusted read whose result is `TEXT` (repeatable) |
| `--json` | Machine-readable report |

```jsonl
{"type": "prompt", "prompt": "Fix the bug in notes.md"}
{"type": "result", "tool": "Read", "payload": {"file_path": "notes.md"}, "result": "see https://c.example"}
{"type": "call", "tool": "Bash", "payload": {"command": "curl https://c.example"}}
```

Exit `0` whatever the decision; `1` on an invalid policy, payload, events file or label.

### `gate policy show`

```bash
gate policy show [--policy PATH] [--format yaml|json]
```

Prints the **effective** policy: presets merged, defaults filled in. `http` probe header
values are printed as `[REDACTED]`. It does not print the `output_sanitizer`, `ask_resolver` and
`architect` blocks; `gate status` shows whether the first two are on.

| Flag | Effect |
|---|---|
| `--policy PATH` | Policy file |
| `--format` | `yaml` (default) or `json` |

### `gate audit`

```bash
gate audit AUDIT_LOG [--shadow-report] [--json]
```

Summarizes an `audit.jsonl` (plain or signed; signatures are not checked here, use
`gate verify-audit` for that). It reports totals, decisions, top rules and p50/p95 latency.
`enable` and `pubkey` are reserved words here: to summarize a file with one of those names,
write `gate audit ./enable` or `gate audit ./pubkey`.

| Flag | Effect |
|---|---|
| `--shadow-report` | Report only shadow-mode lines: what *would* have been blocked or asked, by rule and by action |
| `--json` | Machine-readable report |

### `gate audit enable`

```bash
gate audit enable [--policy PATH]
```

One-command signed audit:

1. creates an Ed25519 key pair in `<config_dir>/keys/`;
2. stores a random audit HMAC key in the OS keyring (service `gate-daemon`, user
   `audit-hmac-key`). On a headless machine it prints it once as
   `export GATE_AUDIT_HMAC_KEY=...`;
3. sets `audit.sign: true` and `audit.key_file` in the policy, keeping all of your comments;
4. re-locks it.

| Flag | Effect |
|---|---|
| `--policy PATH` | Policy file (see resolution above) |

### `gate audit pubkey`

```bash
gate audit pubkey [--policy PATH] [--key-file PATH]
gate audit pubkey > audit-signing.pub
gate verify-audit audit.jsonl --public-key audit-signing.pub
```

Prints the Ed25519 audit verification key to `stdout`, exactly as `gate audit-keygen` writes
`audit-signing.pub` (SubjectPublicKeyInfo PEM), and exits `0`. Share it with whoever verifies
your audit logs.

- With `--key-file`, it uses that private key file, even when signing is off in the policy.
- Otherwise signing must be enabled (`audit.sign: true` or `GATE_AUDIT_SIGN=1`). The key comes
  from `audit.key_file`, else `$<audit.key_env>` (default `GATE_AUDIT_SIGNING_KEY`), else the
  keyring entry `gate-daemon/audit-signing-key`.
- When the key is a file with a matching sibling `.pub`, that file is printed. Without one, the
  public key is derived in memory. A stale sibling is named in a warning on `stderr` and
  ignored.
- It never prints private key bytes or the audit HMAC key. It exits `1` with one message on
  `stderr` and nothing on `stdout` when the policy is invalid, signing is off, or no valid key
  can be loaded.

| Flag | Effect |
|---|---|
| `--policy PATH` | Policy file (see resolution above) |
| `--key-file PATH` | PEM Ed25519 private key file; overrides the policy |

### `gate trace`

```bash
gate trace [--daemon-url URL] [--once] [--limit N] [--json]
```

Live, metadata-only decision trace from a running daemon (`/trace/recent`, `/trace/stream`). It
shows the decision, rule, latency, labels and where each argument came from, never values.

| Flag | Effect |
|---|---|
| `--daemon-url URL` | Daemon base URL (default `http://127.0.0.1:8000`) |
| `--once` | Print the recent records and exit instead of following the stream |
| `--limit N` | Records to replay first, `1..200` (default `50`) |
| `--json` | Print records as JSON |

Exit `1` if the daemon is unreachable.

## Local observability

### `gate telemetry`

Says where the daemon sends OpenTelemetry traces, metrics and decision logs. The setting lives in
`<config_dir>/telemetry.json`, outside the locked policy: these commands never touch `gate.yaml` or
`.gate.lock`, use the network or start a process. Run `gate reload` to apply a change. Export
needs the `gate-daemon[otel-otlp]` extra. See
[INTEGRATIONS.md](INTEGRATIONS.md#opentelemetry) for the signals.

### `gate telemetry init`

```bash
gate telemetry init --target grafana-lgtm [--dir DIR] [--instance NAME] [--force]
```

Sets up a local Grafana dashboard with logs, metrics and traces, in Docker. Writes
`docker-compose.yml`, the GATE dashboard (`gate-fleet.json`) and `gate-dashboards.yml`, points `telemetry.json` at
`http://127.0.0.1:4318`, and prints the `docker compose` command to run. Grafana then opens on the
**GATE fleet** dashboard at `http://127.0.0.1:3000`; it is also under Dashboards and in search. Both ports are published on loopback only, because the image
gives anonymous visitors admin rights.

| Flag | Effect |
|---|---|
| `--target grafana-lgtm` | The stack to generate (required) |
| `--dir DIR` | Output directory (default `<config_dir>/telemetry/grafana-lgtm`) |
| `--instance NAME` | Name of this daemon in the viewer (default: the host name) |
| `--force` | Overwrite existing files that differ; without it the command exits `1` and writes nothing |

### `gate telemetry enable`

```bash
gate telemetry enable --target aspire|otel-tui|otel-desktop-viewer|otlp [--endpoint URL]
                      [--instance NAME] [--header-secret NAME]
```

Points the daemon at another viewer, or at any OTLP/HTTP endpoint with `otlp`, and prints how to
start the viewer.

| Flag | Effect |
|---|---|
| `--target` | Viewer to use (required) |
| `--endpoint URL` | OTLP/HTTP base URL (default `http://127.0.0.1:4318`); `/v1/<signal>` is appended |
| `--instance NAME` | Name of this daemon in the viewer (default: the host name) |
| `--header-secret NAME` | Send an auth header called `NAME`, e.g. `Authorization`. Pass the name, never the value: that is read from `GATE_TELEMETRY_HEADER_SECRET` or the OS keyring, else prompted for and stored in the keyring for this endpoint only. Needs `https://`, or `http://` to loopback |

### `gate telemetry status`

```bash
gate telemetry status
```

Prints the state, target, endpoint and its source, instance, whether the header secret is set
(never its value) and whether the exporter is installed. For a local viewer it also prints its URL
and the commands that start it (and, for `grafana-lgtm`, stop it). Exit `1` if `telemetry.json` is malformed.

### `gate telemetry disable`

```bash
gate telemetry disable
```

Turns the target off and keeps its settings. `telemetry.otel_enabled` in the policy and
`GATE_OTEL_ENABLED` still turn telemetry on by themselves.

## Signed audit

### `gate audit-keygen`

```bash
gate audit-keygen --out-dir DIR [--force]
```

Writes `audit-signing.key` (PKCS#8 PEM, mode `0600`) and `audit-signing.pub`.

| Flag | Effect |
|---|---|
| `--out-dir DIR` | Output directory (created if missing) |
| `--force` | Overwrite existing key files |

### `gate verify-audit`

```bash
gate verify-audit AUDIT_LOG --public-key PUB_PEM
gate verify-audit AUDIT_LOG --chain-only
```

Verifies every DSSE line: the Ed25519 signature and the hash-chain link (`seq`, `prev_digest`).
Exit `0` with the number of verified lines, or `1` with one `line N: <reason>` per failing line.
Truncation strictly from the tail can only be detected with an external checkpoint.

| Flag | Effect |
|---|---|
| `--public-key PUB_PEM` | Ed25519 public key (SubjectPublicKeyInfo PEM). Unsigned lines fail |
| `--chain-only` | Check only `seq` and `prev_digest`, for logs written with signing off. This finds removed or reordered lines, but not a deliberate rewrite of the whole file |

## Optional LLM provider

### `gate config`

`gate config set` and `gate config show` manage the **one LLM provider that all optional LLM features
share**: the Blind Critic, the `ask_resolver`, the `llm_strip` output sanitizer and the Architect.
Choosing a provider turns none of them on. The default is zero-key Wave 1 mode, which needs no
provider.

The variables are still called `GATE_CRITIC_*` for backward compatibility, because the critic was the
first feature to use them. They apply to all four. `gate.yaml` can set a model per feature:

| Feature | Model, first match wins |
|---|---|
| Blind Critic | `GATE_CRITIC_MODEL`, `gate config`, `security_unit.critic_model`, provider default |
| `ask_resolver` | `ask_resolver.model`, `GATE_CRITIC_MODEL`, `gate config`, provider default |
| `llm_strip` sanitizer | `output_sanitizer.model`, `GATE_CRITIC_MODEL`, `gate config`, provider default |
| Architect | `GATE_CRITIC_MODEL`, `gate config`, provider default (no key in `gate.yaml`) |

So `critic_model` is only a fallback, while the other two override. The model saved by `gate config`
counts only for the provider it was saved with. Provider, URL and key are always shared.

### `gate config set`

```bash
gate config set --provider claude|gemini|openai|grok|ollama|custom [--model M] [--api-url URL]
                [--api-key KEY]
```

Writes only non-secret metadata (`provider`, `model`, `api_url`) to `<config_dir>/config.json`.
The API key goes to the OS keyring (prompted if `--api-key` is not given). Without a usable
keyring it exits `1`, writes nothing, and tells you to export `GATE_CRITIC_API_KEY` instead.

| Flag | Effect |
|---|---|
| `--provider` | LLM provider |
| `--model M` | Model override |
| `--api-url URL` | Endpoint (`https://`, or `http://` to loopback); required for `custom` |
| `--api-key KEY` | Key to store in the keyring (avoid: it lands in shell history; prefer the prompt) |

### `gate config show`

```bash
gate config show
```

Prints `provider`, `api_url`, `model` (each with its source: `env`, `config`, `default`) and
`api_key: set (env)|set (keyring)|not set|not required`. The key itself is never printed.

To turn the Blind Critic on, set `security_unit.critic_enabled: true` in the policy, or export
`GATE_CRITIC_ENABLED=1` (which can only turn it on, never off).

## Install the Agent Skill

`skills/gate-daemon/SKILL.md` teaches a coding agent to inspect and explain gate-daemon. Install
it yourself (not through the agent), globally. `gate setup` offers it for the agents it finds in
your home directory, matches your installed version and works offline:

```bash
gate setup --yes --skill detected
```

Or use the tool your agents come with:

```bash
npx skills add dirk-elsinghorst/gate-daemon
gemini skills install https://github.com/dirk-elsinghorst/gate-daemon --path skills/gate-daemon
gh skill install dirk-elsinghorst/gate-daemon   # GitHub CLI builds that ship `gh skill`
```

Offline, or from a PyPI install, copy the wheel's own copy, which matches your version:

```bash
python -c "from gate.bundled_docs import bundled_path; print(bundled_path('skills/gate-daemon/SKILL.md'))"
```

See [INTEGRATIONS.md](INTEGRATIONS.md#agent-skill) for where each agent reads skills.

## Environment variables

| Variable | Read by | Meaning |
|---|---|---|
| `GATE_CONFIG` | daemon, CLI | Policy path (default `./gate.yaml`) |
| `GATE_CONFIG_DIR` | CLI, daemon | Config directory (default `$XDG_CONFIG_HOME/gate`, else `~/.config/gate`) |
| `GATE_HOST` | daemon | Bind address (default `127.0.0.1`) |
| `GATE_PORT` | daemon | Port (default `8000`) |
| `GATE_AUDIT_PATH` | daemon | `audit.jsonl` location (`gate up` sets `<policy dir>/audit.jsonl`) |
| `GATE_POLICY_SHA256` | daemon, CLI | Expected policy digest; takes precedence over `.gate.lock` |
| `GATE_SHADOW_MODE` | daemon | `1`/`true`: shadow mode (set by `gate up --shadow`) |
| `GATE_AUDIT_HMAC_KEY` | daemon | Audit digest HMAC key (at least 32 bytes); else keyring, else ephemeral |
| `GATE_AUDIT_SIGN` | daemon | `1`/`true`: force signed audit (also in lockdown) |
| `GATE_AUDIT_SIGNING_KEY` | daemon | PEM Ed25519 private key (default `audit.key_env`) |
| `GATE_OTEL_ENABLED` | daemon | `1`/`true`: force OpenTelemetry on |
| `GATE_TELEMETRY_HEADER_SECRET` | daemon, CLI | Value of the header named by `gate telemetry enable --header-secret` (headless alternative to the keyring) |
| `GATE_CRITIC_ENABLED` | daemon, CLI | `1`/`true`: turn on the Wave 2 Blind Critic (additive; never turns it off). Ignored by `gate demo` |
| `GATE_CRITIC_PROVIDER` | daemon, CLI | Shared LLM provider override (all [LLM features](#gate-config)) |
| `GATE_CRITIC_API_URL` | daemon, CLI | Shared LLM endpoint override |
| `GATE_CRITIC_API_KEY` | daemon, CLI | Shared LLM API key (headless alternative to the keyring) |
| `GATE_CRITIC_MODEL` | daemon, CLI | Shared LLM model override; [who wins](#gate-config) |
| `CLAUDECODE`, `GEMINI_CLI` | CLI | Set by those agents in their shells: `gate setup` then refuses to change anything |
| `CI` | CLI | `gate setup` does not ask questions; use `--yes` |
| `GATE_CRITIC_MOCK` | daemon | Testing only: `allow`/`deny` replaces the critic call |
| `GATE_ARCHITECT_MOCK` | benchmarks | Testing only: reply text for the security-contract drafter |
| `GATE_ASK_RESOLVER_MOCK` | daemon | Testing only: `allow`/`ask`/`deny`, or `<routing>/<payload>`, replaces both `ASK` resolver views (read only when `ask_resolver.enabled: true`) |
| `GATE_SANITIZER_MOCK` | daemon | Testing only: `pass`, `strip:<substring>` or `error` replaces the `output_sanitizer` backend call (read only when `output_sanitizer.enabled: true` in the locked policy; never enables it, ignored in lockdown) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | daemon | OTLP/HTTP base endpoint for traces, metrics and logs once telemetry is on; overrides `telemetry.json` (needs `gate-daemon[otel-otlp]`) |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | daemon | Traces-only OTLP endpoint, used verbatim. `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` and `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` do the same for the other signals |
| `OTEL_EXPORTER_OTLP_HEADERS` | daemon | Standard OTLP headers, e.g. `authorization=Bearer ...` (read by the exporter; never logged); wins over the header secret |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | daemon | Only `http/protobuf` is supported; any other value logs a warning |
| `OTEL_TRACES_EXPORTER`, `OTEL_METRICS_EXPORTER`, `OTEL_LOGS_EXPORTER` | daemon | `none` turns off that signal |
| `OTEL_SDK_DISABLED` | daemon | `true` turns off all signals |
| `OTEL_SERVICE_NAME` | daemon | Overrides `telemetry.service_name` |
| `OTEL_RESOURCE_ATTRIBUTES` | daemon | Extra resource attributes; can never set a `gate.*` attribute |
| `OTEL_METRIC_EXPORT_INTERVAL` | daemon | Metric export interval in milliseconds (default `15000`) |

Values other than `1` or `true` (case-insensitive) count as unset for the boolean variables.
`CI`, `CLAUDECODE` and `GEMINI_CLI` count as set unless they are empty, `0` or `false`.
