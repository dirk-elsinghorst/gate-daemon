# FAQ

Short answers about `gate-daemon` 0.3.4. For recipes see [HOWTO.md](HOWTO.md); for every option see
[CLI.md](CLI.md).

## What GATE does

### How is this different from a blocklist or a firewall?

A blocklist sees the command. A firewall sees the connection. GATE also knows **where each argument
came from** and what the session has read. `curl https://a.example` can be fine when you typed the
URL, and denied when a web page or ticket supplied it. It works best together with a sandbox and a
firewall, which limit what an allowed command can reach.

### Does it stop every prompt injection?

No. It limits what an injected agent can *do* through tools. It does not judge the text the agent
writes to you, and an obfuscated command can pass a rule that matches text. Pair it with an OS or
container sandbox and least-privilege credentials. [SECURITY.md](../SECURITY.md) lists what is in and
out of scope.

### Why does the Blind Critic not see the conversation?

Because the conversation is where an attack hides. An instruction planted in a page would try to
persuade the critic as well. It gets only the tool name, the sanitized arguments, the active labels
a short trail of recent actions, and where the arguments came from. The price is that it cannot judge whether an action fits your
request. The separate, opt-in [`ask_resolver`](POLICY.md#optional-the-two-view-ask-resolver) does
that, and it needs a prompt you trust.

### Do I need an API key?

No. All rules, labels, origins and probes run locally, without an LLM.

### Is `gate config` only for the Blind Critic?

No. It chooses the one LLM provider for all optional LLM features: Blind Critic, `ask_resolver`,
`llm_strip` sanitizer and Architect. The `GATE_CRITIC_*` names are kept for backward compatibility.
`ask_resolver.model` and `output_sanitizer.model` in `gate.yaml` win over it;
`security_unit.critic_model` applies only if nothing else names a model.
[Full order](CLI.md#gate-config).

### Which optional features are on by default?

Only origin tracking (`identity_admission`). Critic, sanitizer, `ask_resolver`, telemetry and
`auto_approve` are off in every template and in the agentgateway recipe. Signed audit is off there too,
but a first `gate setup` turns it on unless you pass `--no-signed`. `gate status` prints a `features:`
line. [Full table: defaults, switches, variables](HOWTO.md#optional-features--defaults).

### Why is there no flag or variable for `ask_resolver` and `output_sanitizer`?

Because they change the risk, not only the operation. `ask_resolver` lets an LLM approve an `ASK` that
a human would have answered. `output_sanitizer` rewrites what the agent reads, and your rules can accept
its `sanitized` origin. So only `gate.yaml` can turn them on, where `.gate.lock` covers the change
and a reviewer sees it. A variable would bypass both. `GATE_CRITIC_ENABLED` and `GATE_AUDIT_SIGN` do exist, because they can
only add a check or a signature, never remove one. Recipes:
[`ask_resolver`](POLICY.md#optional-the-two-view-ask-resolver),
[`output_sanitizer`](POLICY.md#optional-the-output-sanitizer).

### Does the daemon use the Architect?

No. In 0.3.4 it is a Python library that the AgentDojo benchmark uses. No endpoint or hook calls it, so
there is no switch you are missing. The daemon validates an `architect:` block in `gate.yaml` but does
nothing with it.

### How much does it slow the agent down?

The rules take about 1 to 2 ms per call. Probes add their own run time, up to their `timeout_ms`. The
Blind Critic adds one LLM call for the tools you route to it. `gate audit audit.jsonl` shows your own
p50 and p95. For Cursor, Codex and Antigravity add about 0.1 s per hook to start `gate hook`.

## Operating it

### Why is everything blocked after `gate down`?

The hooks fail closed: without a daemon nobody can check a call, so Claude Code blocks it. That also
holds in shadow mode. Start it with `gate up`. To work without GATE, a human removes the hooks from
`.claude/settings.json`.

### I changed `gate.yaml` and nothing happened

The daemon never reloads by itself. `gate status` and `gate check` tell you when the running daemon
has not loaded the current file. Then:

```bash
gate lock && gate reload
```

### Why does `gate check` exit with 1 when the daemon works?

It exits `1` on any `WARN` or `FAIL` line, for example for a writable policy or a daemon that has not
loaded the current config. That makes it usable in CI. Read the lines; each one names the fix.

### Should I commit `.gate.lock`?

You can, and for a team policy, containers or cloud sessions you should: then every checkout verifies
the same policy. It holds only the hash of `gate.yaml`. The snapshot that `gate restore` needs stays on
the machine that ran `gate lock`. Someone who can change both files can also change the hash, so where
that matters set `GATE_POLICY_SHA256` in the daemon's environment. If Git changes line endings on
Windows, the hash no longer matches; add `gate.yaml text eol=lf` to `.gitattributes`.

### How do I change a locked policy?

`chmod 644 gate.yaml` (Windows: `attrib -R gate.yaml`), edit, `gate lock`, make it read-only again,
`gate reload`. `gate setup` does all of that for the settings it knows and keeps your comments.

### An agent session is frozen. What now?

Either someone ran `gate stop`, or the Loop Breaker saw too many denials. Look at the reasons with
`gate audit audit.jsonl`, take the session id from `audit.jsonl`, then:

```bash
gate session unfreeze SESSION_ID --reason "reviewed"
```

### Which coding agents work?

Claude Code and Gemini CLI, and since 0.3.4 Cursor, OpenAI Codex CLI and Google Antigravity
(`gate init --client NAME`). Codex was tested live with a scripted model; Cursor and Antigravity only
against their published formats. The [table](INTEGRATIONS.md#cursor-codex-cli-and-antigravity) says what
each of them can enforce.

### Can one daemon serve several agents?

Yes, that is the normal set-up. Run `gate init --client ...` once per agent. All of them use the same
policy, log and dashboard, and each conversation is a session of its own. The new adapters put the
agent's name in front of the id (`cursor:...`, `codex:...`, `antigravity:...`), so equal ids never mix.
What one agent has read does not taint another.
[Recipe](HOWTO.md#11-protect-several-agents-on-one-laptop).

### When do I want several daemons?

When projects need separate policies, logs or kill switches. Give each its own `GATE_CONFIG_DIR` (state
and provider), `GATE_CONFIG` (policy), port and `GATE_AUDIT_PATH`. One audit file must never have two
writers: the hash chain would break.
[Recipe](HOWTO.md#11-protect-several-agents-on-one-laptop).

### Should each engineer run Grafana, or the team one?

| | Good for | Set-up |
|---|---|---|
| Local `grafana-lgtm` | One person; nothing leaves the laptop | `gate telemetry init --target grafana-lgtm` |
| Shared Grafana, Grafana Cloud, Elastic, Datadog, Dynatrace | A team | Every daemon sends to one `OTEL_EXPORTER_OTLP_ENDPOINT`, or `gate telemetry enable --target otlp --endpoint URL` |

On a shared dashboard pick a daemon with **Service** and **Instance**. Set the names with
`OTEL_SERVICE_NAME` and `--instance`; the instance is the host name otherwise. Only metadata is sent
([what exactly](#what-leaves-my-machine)).

### Which systems does `gate init --managed` protect?

Claude Code on machines where an administrator installs the file. It stops users and agents from
removing the hooks, but not someone with admin rights, and no other agent. For a hard boundary keep the
credentials in a gateway.
[Details and bypass table](INTEGRATIONS.md#organization---managed).

### Which operating systems work?

Linux and macOS fully. On native Windows the daemon, hooks and CLI work, with three limits: no
`gate up --install-service` (run `gate up` after login), no Tab completion in `gate setup`, and
`attrib +R` protects against accidents only. WSL2 has none of these limits.
[INTEGRATIONS.md](INTEGRATIONS.md#operating-systems) has the full table.

## Data and audit

### What leaves my machine?

By default, nothing.

| If you turn on | It sends | It never sends |
|---|---|---|
| Telemetry to a remote endpoint | Tool-call decisions, rule ids, timings, counts, hashes of the session id and policy, the instance name (your **host name** unless you set `--instance`), and the optional `system:` block | Prompts, arguments, URLs, commands, file contents, the plain session id |
| Blind Critic | To the provider you chose: the tool name, arguments with their long strings replaced, active labels, the origins of arguments, and recent actions with their targets (file paths, URLs without a query) | The prompt, tool results |
| `ask_resolver` or `output_sanitizer` | To the same kind of provider: your prompt, plus the arguments or the tool output under review | Output of sessions that hold `SECRET` or `PII` |
| An `http` probe | The matching arguments or result, to the URL in your policy | |

The local Grafana stack runs on your machine and listens on loopback only.

### What is in `audit.jsonl`?

One line per decision: tool, decision, rule, reason, session id, time, and a short target: a file path,
a URL without its query, or the program name with a keyed hash of the command. No prompts, contents or
full commands. Paths and URLs can still be sensitive, so treat the file as internal.

### How are sessions kept apart?

Labels, origins, the Loop Breaker and freezes belong to one session, and one session never sees another's
state. It lives in the daemon's memory, so a restart starts it afresh; only human stops survive.

The **log** is shared: one daemon writes all sessions, in order, to one `audit.jsonl`, because one chain
is easier to verify than fifty. Filter it by `session_id`. Telemetry carries only `session_id_hash`.

Calls without an id share a fallback session: `ext-authz:default` behind a gateway, `codex:default` and
so on for the agents. One frozen client then freezes the others, so have your gateway send an id.

### What can `gate verify-audit` not detect?

Missing lines at the **end** of the file: a shorter chain is still a valid chain. An outside copy closes
that gap. If you export logs, Loki or your vendor holds the `seq` and `entry_digest` of every line, and
you can compare them with the last local line
([how](HOWTO.md#8-watch-decisions-and-handle-an-incident)). With `--chain-only` it also cannot detect
a file that was rewritten completely, which is why signing exists.

## What is not in 0.3.4

- **Scanning MCP tool results behind a gateway.** `/ext-authz` and the AuthZEN endpoint get the tool
  name and arguments only, no prompts and no results, so a gateway policy uses allowlists and limits
  ([how](HOWTO.md#6-guard-mcp-servers-and-other-agents)). The hooks of the coding agents do see
  both.
- **Asking a human through a gateway.** `ASK` is refused there; AuthZEN clients get a `step_up`
  obligation they can act on.
- **A check on whether an action fits the task** (an "alignment" gate), or on the agent's final answer
  (a `Stop` hook). These are ideas, not features, and have no date.
- **GitHub Copilot, Windsurf and OpenCode**
  ([why](INTEGRATIONS.md#not-included-yet)).
- **A Windows service**, and sessions shared between several daemons.
