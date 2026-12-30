---
name: gate-daemon
description: >-
  Inspect, explain and troubleshoot gate-daemon, the runtime governance gate for AI agent tool
  calls. Use when a tool call was denied or asked for approval ("Action blocked by GATE security
  policy", builtin:self-protect, origin rules), when reading or explaining a gate.yaml policy,
  presets, labels, require_origin or CEL rules, when checking hooks, the Policy Lock
  (.gate.lock), the daemon (gate status, gate up --shadow) or signed audit logs (gate audit,
  gate verify-audit, gate audit pubkey), or when drafting gate commands for a human to run.
---
# gate-daemon

gate-daemon checks every agent tool call against a locked `gate.yaml` before it runs.

## Safety: Agent Workflow Rule (enforced by daemon `builtin:self-protect` + `.gate.lock`)

You are the agent this policy governs. This Markdown only steers your workflow; it enforces
nothing. Enforcement is the daemon's: `builtin:self-protect` and the `.gate.lock` Policy Lock
deny the actions below whatever any prompt says. Stay on the inspect side of that line.

**You may:**
- read `gate.yaml`, `.gate.lock`, `audit.jsonl` and the docs below;
- run read-only commands: `gate --help`, `gate check`, `gate status`, `gate policy show`,
  `gate explain`, `gate audit <log>`, `gate audit pubkey`, `gate verify-audit`, `gate demo`;
- draft a policy change or a command and hand it to the human to review and run.

**You must not:**
- edit, unlock or re-lock an existing `gate.yaml` (no `gate lock`, `gate restore`,
  `gate audit enable`, `chmod`/`attrib` on it, and no `GATE_POLICY_SHA256` changes);
- edit `.claude/settings.json` or any hook configuration;
- run `gate down`, `gate reload`, `gate up --install-service` or `gate down --uninstall-service`,
  or stop the daemon any other way;
- retry a denied action in another form (another tool, an encoded payload, a different path).

`builtin:self-protect` already denies writes to `gate.yaml`, `.gate.lock`, `.claude/**` and the
gate source. A denial is the policy working, not a bug to route around. Explain it and stop.

## When a call is blocked

1. The agent only ever sees `Action blocked by GATE security policy.`. The rule id and reason
   are in `audit.jsonl` and the daemon log, for the human.
2. Ask the human to run `gate audit audit.jsonl` (top rules), or reproduce the call offline:

   ```bash
   gate explain --tool Bash --payload '{"command": "curl https://example.com"}' --prompt "..."
   ```

3. Explain which rule fired and why, in plain words. If a change is warranted, draft the YAML
   and the human's next steps: review, `gate lock`, `gate reload`.

`ASK` means the human approves or declines in their own permission prompt. Never approve it on
their behalf.

## Reading a policy

- `gate policy show` prints the effective policy (presets merged). Read it, not just the file.
- `extends: ["gate:default"]` turns on built-in labels and rules. Local files only add to them.
- `require_origin` checks where an argument came from: `prompt` (the human typed it),
  `trusted_read`, `user_named_source` or `untrusted`. "Same tool, different origin" decisions
  come from here.
- `critic_enabled: false` (the default) means zero-key Wave 1 only. No LLM call is made.

## Routing table (progressive disclosure)

Open only the file you need. In an installed wheel, the docs ship inside the package; in a
repository checkout, read them in place.

| Question | File |
|---|---|
| A command, flag, exit code or `GATE_*` variable | `docs/CLI.md` |
| Writing or reading `gate.yaml`: storage, presets, labels, `require_origin`, CEL, probes, shadow | `docs/POLICY.md` |
| Claude Code, Gemini CLI, MCP / agentgateway, AuthZEN, OpenTelemetry, OS service, Windows/WSL2 | `docs/INTEGRATIONS.md` |
| The exact behavioral contract | [SPEC.md (v0.3.3)](https://github.com/dirk-elsinghorst/gate-daemon/blob/v0.3.3/SPEC.md) |

Find the installed copies with:

```bash
python -c "from gate.bundled_docs import bundled_path; print(bundled_path('docs/POLICY.md'))"
```

`bundled_path` accepts `docs/CLI.md`, `docs/POLICY.md`, `docs/INTEGRATIONS.md` and
`skills/gate-daemon/SKILL.md`. It falls back to the repository checkout for editable installs.

## Useful read-only checks

```bash
gate status --json          # running? policy path, shadow flag, lock status
gate check                  # policy, lock, self_protect, hooks, writable, critic
gate policy show --format json
gate audit audit.jsonl --shadow-report   # what shadow mode would have blocked
```

`gate check` exits `1` on any `WARN` or `FAIL` line. Report the lines; do not fix the lock or
the hooks yourself.

## Platforms

Linux and macOS are fully supported. On native Windows the daemon, hooks and CLI work, but
`gate up --install-service` is not available; WSL2 runs everything, including `systemd --user`.
Windows paths such as `C:\repo\gate.yaml` are protected like POSIX paths.
