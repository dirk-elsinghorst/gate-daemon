# Changelog

All notable changes to `gate-daemon` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.3] - 2026-12-15

### Added

- **CEL `expr` conditions** on rules and dynamic taggers (typed thresholds and string checks over tool arguments), compiled when the policy loads.
- **Security Architect + Gate 1 contracts:** optional full contract mode. The Architect drafts a typed `SecurityContract` from the clean prompt, and Gate 1 freezes it before the first tool call. Optional `tool_schemas` are rendered as description-stripped signatures.
- **Egress floor (`admitted()`)** via `identity_admission`, and the **Session Provenance DAG**: `arg_origin()` with five origin tiers, multi-hop `INDIRECT_SOURCE`, and a metadata-only Wave 2 `arg_lineage`.
- **Policy-driven Wave 2 routing:** `security_unit.read_only_tools` (merged through `extends`) and label-level `triggers_critic`.
- **Transient-error retry:** HTTP `429`/`503` replies from the critic and Architect providers are retried twice with short backoff.
- **AgentDojo benchmark harness** (`benchmarks/agentdojo/`): a `GateToolsExecutor` adapter, four blind starter policies, a 25% Dev / 75% Held-Out task split, `calibrate` → `freeze` → `final` phases, and a self-contained HTML/Markdown report.

### Security

- **Fail closed everywhere new:**
  - CEL evaluation errors and type confusion (e.g. `"amount": "999"`);
  - Architect drafting errors (no wildcard fallback);
  - critic retries that are exhausted.
- **Strictly narrowing contracts:** a Security Contract can only narrow `gate.yaml`, and freezes one way. It never reaches the Blind Security Critic.
- **No plaintext identities:** identity values are stored only as keyed HMAC-SHA256 digests. `admitted()` and `arg_origin()` never raise, so the CEL logger cannot leak payload values.
- **Untrusted-origin targets denied:** egress targets that only untrusted content produced are `DENY` in the starter policies. Poisoned lookups never admit identities.
- **Copy-on-write identity index:** it is safe to read concurrently with `PostToolUse` recording.
- **Untrusted text is neutralized:**
  - tool descriptions are stripped before they reach the Architect;
  - benchmark failure traces are HTML-escaped in reports;
  - logged contract-draft errors are scrubbed of prompt tokens and keys.

## [0.2.2] - 2026-11-29

Initial public release under the Apache License 2.0.

### Added

- **Two-wave policy decision point** for AI agent tool calls. Wave 1 is a deterministic `gate.yaml` policy (labels, taggers, `ASK`/`DENY` rules, `exclude_target_glob`, `shell=False` content probes). Wave 2 is a Blind Critic with six provider presets (`claude`, `openai`, `gemini`, `grok`, `ollama`, `custom`).
- **Taint tracking** with session and resource labels. Output probes can taint a session from any source, and directories and shell globs (`notes/`, `.`, `notes/*`) inherit the labels of the files they cover.
- **Built-in presets** `gate:default` and `gate:strict` (`ASK` on non-allowlisted `Bash` once secrets are in play), extended strictly additively via `extends`.
- **Adapters and CLI:** Claude Code `PreToolUse`/`PostToolUse` hooks, OpenID AuthZEN 1.0 (`POST /access/v1/evaluation`), and `gate init | config | lock | check`. Critic API keys are stored in the OS keyring.
- **Observability:** metadata-only, `in-toto`-shaped `audit.jsonl` with `rule_id` and `duration_ms`; daemon logs for every non-`ALLOW` verdict and for critic HTTP errors (numeric status, provider, sanitized summary).
- **Demo** `demos/coding-agent/` ("The Helpful Support Handoff"): an honest support ticket, a SQLite fixture, and a QA-contractor handoff that GATE stops.

### Security

- **Fail closed everywhere:** critic errors, timeouts, malformed replies, probe failures, and a tampered policy (Policy Lock via `.gate.lock` / `GATE_POLICY_SHA256`) all yield `DENY`. Built-in self-protection covers `.claude/`, `gate.yaml`, `.gate.lock` and `src/gate/`. A Loop Breaker freezes sessions after repeated denials.
- **Hardened Blind Critic input:**
  - the critic never sees the conversation and has no tools;
  - Python/shell comments are stripped;
  - **every** quoted string literal is redacted to `[REDACTED_STR len=… entropy=… b64=…]`, lifting only `scheme://host` URL origins;
  - in tainted sessions every non-local-read tool goes to the critic;
  - the agent receives only an opaque `Action blocked by GATE security policy.` on `DENY`.
