# Changelog

All notable changes to `gate-daemon` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-15

### Added

- **Per-tool `max_calls`** in `SecurityContract` (rule `contract:max-calls`), counted on final `ALLOW` verdicts per session.
- **Configurable Architect resilience:** an optional `architect:` block (`max_retries`, `retry_backoff_ms`, `timeout_s`, `on_failure: deny | policy_only`).
- **Multi-transport PIP probes:** `subprocess`, in-process `plugin` (entry-point group `gate.probes`) and read-only `http` probes behind one cached, timeout-bounded interface, plus `expr`-gated probes that run only when their CEL condition holds.
- **Gateway and agent interop:**
  - AuthZEN 1.0 Obligations for `ASK` / `ESCALATE` and COAZ-MCP request shapes on `/access/v1/evaluation`;
  - `POST /ext-authz` for HTTP external-authorization gateways (MCP lifecycle methods pass unevaluated), with the `recipes/agentgateway/` recipe;
  - `gate init --managed` (Claude Code `managed-settings.json`);
  - Gemini CLI `BeforeTool` / `AfterTool` hooks (`/hook/gemini/before-tool`, `/hook/gemini/after-tool`).
- **Signed audit logs:** optional `audit:` block; with `audit.sign: true` every line is an Ed25519-signed DSSE envelope around an `in-toto` Statement v1. New `gate audit-keygen` and `gate verify-audit` commands. Optional extra `gate-daemon[audit-sign]`.
- **OpenTelemetry decision spans:** optional `telemetry:` block and `gate-daemon[otel]` extra. One metadata-only `gate.decision` span per decision, nested under an incoming W3C `traceparent` on `/ext-authz` and `/access/v1/evaluation`.

### Changed

- **Audit log format (breaking for log consumers):**
  - the subject digest key is now `hmac-sha256` (keyed) instead of `sha256`, and command digests in `target_summary` read `cmd hmac-sha256:…`;
  - every predicate adds `seq` (1-based) and `prev_digest` (`null`, then `sha256:<hex>` of the previous line), forming a hash chain;
  - `predicateType` is now `https://gate-framework.org/attestations/decision/v1`.
- The audit HMAC key comes from `GATE_AUDIT_HMAC_KEY`, then the OS keyring, then an ephemeral per-process key (digests then differ across restarts).
- Nested `url` / `uri` fields in critic payloads are reduced to `scheme://host` (previously only top-level `url` was sanitized).
- `gate init` writes `policy_version: "0.3.0"`.

### Security

- **Tamper-evident audit:** `gate verify-audit` reports every tampered, unsigned, foreign-key, deleted, reordered or spliced line. Truncation strictly from the tail still needs an external checkpoint.
- **Fail-closed signing bind:** with `audit.sign: true`, the daemon refuses to start if `cryptography` is missing or the signing key is absent or invalid. Keys are never logged or written.
- **Policy-Lock lockdown trust boundary:** a hash-mismatched `gate.yaml` is never parsed, not even for `audit:` / `telemetry:`. In lockdown, signing and spans come only from `GATE_AUDIT_SIGN` / `GATE_OTEL_ENABLED`.
- **SSRF guard on HTTP probes** (checked on the literal URL host when the policy loads; no DNS resolution): link-local, unspecified, cloud-metadata and ambiguous numeric hosts are always refused; loopback needs `allow_loopback: true`; URLs must be fixed (no templates) and carry no credentials. Probe headers and payload or result content are never logged.
- **Metadata-only spans:** no payload values, URLs, commands, reasons, label descriptions, raw session ids or keys. Tracer failures never change a verdict.
- **Fail-closed transports:** malformed AuthZEN / `ext-authz` requests are denied unevaluated, and Gemini CLI `BeforeTool` denies when the daemon is unreachable.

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
