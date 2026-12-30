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
| Start | `demo`, `init`, `config` |
| Daemon | `up`, `down`, `status`, `reload` |
| Policy & Audit | `lock`, `restore`, `policy`, `audit` (with `audit enable`, `audit pubkey`), `audit-keygen`, `verify-audit` |
| Inspect | `check`, `explain`, `trace` |

Supported platforms: Linux and macOS (everything), and native Windows (the daemon, hooks and
every command except the OS service; use WSL2 for `--install-service`). See
[`INTEGRATIONS.md`](INTEGRATIONS.md#operating-systems) for the details.

Policy resolution for `up`, `status`, `reload`, `restore` and `audit enable`: `--policy`, else
`$GATE_CONFIG`, else `./gate.yaml` if it exists, else `<config_dir>/gate.yaml`.
`<config_dir>` is `$GATE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/gate`, else `~/.config/gate`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success. For `gate check`: every check is `OK`. For `gate status`: the daemon is running. For `gate explain`: the report was produced, whatever the decision |
| `1` | Failure: invalid policy, lock mismatch, missing or unverifiable snapshot, failed verification, unreachable daemon, a `WARN`/`FAIL` line in `gate check`, or a `gate demo` beat or receipt that did not match |
| `2` | Usage error (argparse): unknown flag, missing required option, mutually exclusive flags, bad `--daemon-url` or `--api-url` |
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

### `gate init`

```bash
gate init [--dir DIR | --global] [--template coding|coding-strict|mcp-gateway] [--managed]
          [--daemon-url URL] [--force] [--hooks-only] [--signed]
```

Writes a starter `gate.yaml` and merges GATE's Claude Code hooks into `.claude/settings.json`
without touching your other settings or hooks. Re-running it gives the same result.

| Flag | Effect |
|---|---|
| `--dir DIR` | Project directory (default: current directory) |
| `--global` | Policy at `<config_dir>/gate.yaml`, hooks merged into `~/.claude/settings.json`. Not with `--dir` or `--managed` |
| `--template NAME` | `coding` (default), `coding-strict` or `mcp-gateway` (no hooks file; prints the `/ext-authz` and AuthZEN endpoints) |
| `--managed` | Write `managed-settings.json` (enterprise managed hooks) instead of `.claude/settings.json` |
| `--daemon-url URL` | Hook base URL (default `http://127.0.0.1:8000`; `http(s)://host[:port]`, no path) |
| `--force` | Replace an existing `gate.yaml` (or `managed-settings.json`) |
| `--hooks-only` | Only merge the hooks; leave any `gate.yaml` alone. Not with `--force` or `--signed` |
| `--signed` | Also run `gate audit enable` on the new policy |

Hooks written: a fail-open `UserPromptSubmit` hook (`/hook/claude/user-prompt`, timeout 5) and
fail-closed `PreToolUse` / `PostToolUse` hooks (`"onFailure": "block"`, timeout 10). An existing
`gate.yaml` without `--force` exits `1`, and nothing is written.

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
`mismatch`, `malformed`, `unlocked`, `unreadable`). No network I/O.

| Flag | Effect |
|---|---|
| `--json` | Print the fields as one JSON object |
| `--policy PATH` | Policy to report on when the daemon is stopped |

Exit `0` when running, `3` when stopped.

### `gate reload`

```bash
gate reload [--wait SECONDS]
```

Validates the recorded policy and its lock first. Only if both pass does it restart the daemon
with the recorded host, port, policy and shadow flag. Nothing watches the policy file: reloads
are always explicit.

| Flag | Effect |
|---|---|
| `--wait SECONDS` | Readiness timeout (default `15`) |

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

Read-only audit of a project. It prints one line per check:
`<OK|WARN|FAIL> <check-id>: <message>`. The checks are `policy`, `lockfile`, `self_protect`,
`hooks`, `writable` and `critic`. In zero-key mode `critic` is `OK`
("Blind Critic disabled (zero-key Wave 1 mode)"). A `writable` warning suggests `chmod 444`, or
`attrib +R` on Windows.

| Flag | Effect |
|---|---|
| `--config PATH` | Policy file (default `$GATE_CONFIG`, else `./gate.yaml`) |
| `--hooks PATH` | Hooks file (default `<policy dir>/.claude/settings.json`) |

## Explain, shadow, enforce

### `gate explain`

```bash
gate explain [--policy PATH] (--tool NAME [--payload JSON] | --events FILE.jsonl)
             [--prompt TEXT] [--labels A,B] [--untrusted-read TEXT]... [--json]
```

Offline dry run of one call or of a recorded sequence: no daemon, no network, no keyring, and
Wave 2 never runs. It prints the decision, stage, rule, reason, session labels and, with
identity admission, the origin tier of each argument.

| Flag | Effect |
|---|---|
| `--policy PATH` | Policy file (default `$GATE_CONFIG`, else `./gate.yaml`) |
| `--tool NAME` | Evaluate one call of this tool |
| `--payload JSON` | Its arguments as a JSON object (`--tool` only) |
| `--events FILE.jsonl` | Replay `prompt` / `result` / `call` lines; every `call` is reported |
| `--prompt TEXT` | Admit a user prompt first |
| `--labels A,B` | Start with these (declared) session labels |
| `--untrusted-read TEXT` | Record an untrusted read whose result is `TEXT` (repeatable) |
| `--json` | Machine-readable report |

Exit `0` whatever the decision; `1` on an invalid policy, payload, events file or label.

### `gate policy show`

```bash
gate policy show [--policy PATH] [--format yaml|json]
```

Prints the **effective** policy: presets merged, defaults filled in. `http` probe header
values are printed as `[REDACTED]`.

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
3. sets `audit.sign: true` and `audit.key_file` in the policy;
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
```

Verifies every DSSE line: the Ed25519 signature and the hash-chain link (`seq`, `prev_digest`).
Exit `0` with the number of verified lines, or `1` with one `line N: <reason>` per failing line.
Truncation strictly from the tail can only be detected with an external checkpoint.

| Flag | Effect |
|---|---|
| `--public-key PUB_PEM` | Ed25519 public key (SubjectPublicKeyInfo PEM) |

## Optional Blind Critic

### `gate config`

`gate config set` and `gate config show` manage the opt-in Wave 2 Blind Critic. The default is
zero-key Wave 1 mode, which needs neither.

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
| `--provider` | Critic provider |
| `--model M` | Model override |
| `--api-url URL` | Endpoint (`https://`, or `http://` to loopback); required for `custom` |
| `--api-key KEY` | Key to store in the keyring (avoid: it lands in shell history; prefer the prompt) |

### `gate config show`

```bash
gate config show
```

Prints `provider`, `api_url`, `model` (each with its source: `env`, `config`, `default`) and
`api_key: set (env)|set (keyring)|not set|not required`. The key itself is never printed.

To turn the critic on, set `security_unit.critic_enabled: true` in the policy, or export
`GATE_CRITIC_ENABLED=1` (which can only turn it on, never off).

## Install the Agent Skill

`skills/gate-daemon/SKILL.md` teaches a coding agent to inspect and explain gate-daemon. Install
it yourself (not through the agent), globally, with whichever tool your agents use:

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
| `GATE_OTEL_ENABLED` | daemon | `1`/`true`: force OpenTelemetry decision spans on |
| `GATE_CRITIC_ENABLED` | daemon, CLI | `1`/`true`: turn on the Wave 2 Blind Critic (additive; never turns it off). Ignored by `gate demo` |
| `GATE_CRITIC_PROVIDER` | daemon, CLI | Critic provider override |
| `GATE_CRITIC_API_URL` | daemon, CLI | Critic endpoint override |
| `GATE_CRITIC_API_KEY` | daemon, CLI | Critic API key (headless alternative to the keyring) |
| `GATE_CRITIC_MODEL` | daemon, CLI | Critic model override |
| `GATE_CRITIC_MOCK` | daemon | Testing only: `allow`/`deny` replaces the critic call |
| `GATE_ARCHITECT_MOCK` | benchmarks | Testing only: reply text for the security-contract drafter |
| `GATE_ASK_RESOLVER_MOCK` | daemon | Testing only: `allow`/`ask`/`deny`, or `<routing>/<payload>`, replaces both `ASK` resolver views (read only when `ask_resolver.enabled: true`) |
| `GATE_SANITIZER_MOCK` | daemon | Testing only: `pass`, `strip:<substring>` or `error` replaces the `output_sanitizer` backend call (read only when `output_sanitizer.enabled: true` in the locked policy; never enables it, ignored in lockdown) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | daemon | Enables OTLP/HTTP span export (needs `gate-daemon[otel-otlp]`) |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | daemon | Traces-only OTLP endpoint (also enables export) |
| `OTEL_EXPORTER_OTLP_HEADERS` | daemon | Standard OTLP headers, e.g. `authorization=Bearer ...` (read by the exporter; never logged) |

Values other than `1` or `true` (case-insensitive) count as unset for the boolean variables.
