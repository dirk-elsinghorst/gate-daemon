# Changelog

All notable changes to `gate-daemon` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-12-21

### Added

- **`gate audit pubkey [--policy PATH] [--key-file PATH]`:** prints the Ed25519 audit verification key, byte-identical to the `audit-signing.pub` that `gate audit-keygen` writes. It uses a matching sibling `.pub`, or derives the key in memory from `audit.key_file`, `$<audit.key_env>` or the OS keyring. It never prints private key material or the audit HMAC key, and exits `1` cleanly when signing is off or no key loads. `pubkey` is now a reserved word after `gate audit`, like `enable`: write `gate audit ./pubkey` for a log file of that name.
- **Grouped `gate --help`:** every command in four groups (Start, Daemon, Policy & Audit, Inspect) plus a 2-line quickstart. No command or flag was renamed.
- **Docs inside the wheel:** `docs/CLI.md`, `docs/POLICY.md`, `docs/INTEGRATIONS.md` and the new agent skill ship under `gate/_bundled/`; `gate.bundled_docs.bundled_path(name)` finds them (falling back to the checkout for editable installs).
- **Cross-agent skill `skills/gate-daemon/SKILL.md`:** opens with a safety boundary (inspect, explain, dry-run and draft; never edit, unlock or re-lock `gate.yaml`, edit `.claude/settings.json`, or run `gate down`) and routes to the bundled docs and the tag-pinned `SPEC.md`.
- **Operating-systems guide** in `docs/INTEGRATIONS.md`: Linux, macOS, native Windows and WSL2, with installation steps for the agent skill.

### Changed

- `gate up` / `gate down` accept `--platform windows`. On native Windows, `--install-service` / `--uninstall-service` exit `1` before reading the policy, write nothing, and point to `gate up` or WSL2 with `systemd --user`.
- `gate lock` and `gate check` print OS-accurate read-only hints: `chmod 444` on POSIX, and `attrib +R` with an NTFS ACL (`icacls`) note on Windows.
- `pyproject.toml` declares `Operating System :: Microsoft :: Windows`. `cryptography` stays a base dependency; the `[audit-sign]` extra is kept for compatibility.
- `gate init` writes `policy_version: "0.3.2"`. The demo and AgentDojo starter policies are unchanged and still declare `0.3.1`.

### Fixed

- **Windows paths in Wave 1:** `\` separators are normalized before matching, so `builtin:self-protect`, rule target globs, taggers and taint inheritance treat `C:\repo\gate.yaml` like `C:/repo/gate.yaml`. Unquoted backslash paths in PowerShell commands (`Remove-Item C:\repo\gate.yaml`) are matched too. Exclusions stay strict: only literal path values on Windows are converted, `..` is never excluded, and a `\` in a shell word still blocks exclusion.
- **Atomic writes over read-only files on Windows** (`gate lock`, `gate restore`, `gate audit enable`, snapshots): the destination's read-only bit is cleared only for one retry of the atomic replace, the intended mode is applied, and a file held open by another process is left untouched with a clear error.
- **`gate up --install-service` on Linux:** a policy directory containing a space, `%`, `"` or `\` now produces a systemd unit that systemd accepts. `WorkingDirectory=` is no longer quoted (quoting made it "not absolute"), `%` is escaped as `%%`, and `ExecStart=` / `Environment=` use systemd's double-quote escaping instead of POSIX shell quoting.
- **`gate up` / `down` / `status` / `reload` on Windows:** the background daemon is detached with Windows creation flags, liveness is checked with `OpenProcess` / `GetExitCodeProcess` (on Windows `os.kill(pid, 0)` would terminate the process), and stopping never uses `SIGKILL` and tolerates processes that already exited.

## [0.3.1] - 2026-12-19

### Added

- **Zero-key Wave 1 default:** `security_unit.critic_enabled` (default `false` in `gate:default`). The Blind Critic is opt-in through the policy or the additive `GATE_CRITIC_ENABLED=1`; `security_unit.critic_tools` routes calls when Wave 2 is on.
- **Live prompt admission:** a fail-open Claude Code `UserPromptSubmit` hook (`/hook/claude/user-prompt`) admits each turn's prompt values.
- **Declarative parameter-origin rules:** `require_origin: {params, allowed, extract: value | targets | urls}` over the `prompt`, `trusted_read`, `user_named_source` tiers. `extract: urls` checks the web links (scheme URLs, `www.` links, and bare domains ending in `.com`, `.net`, `.org`, `.info`, `.biz`, `.edu`, `.gov` or `.example`) inside free text such as a message `body`, at evaluation time only. Other TLDs, defanged links and obfuscated text are not covered.
- **Explain → Shadow → Enforce:**
  - `gate explain` (offline dry run) and `gate policy show`;
  - operator-only shadow mode (`--shadow` / `GATE_SHADOW_MODE`; never in `gate.yaml`);
  - `gate audit` summaries with `--shadow-report`.
- **Live metadata-only provenance trace** (`/trace/recent`, `/trace/stream`, `gate trace`).
- **Service lifecycle:**
  - `gate up` / `down` / `status` / `reload`;
  - `gate up --install-service` (systemd user unit or launchd agent);
  - `gate lock` snapshots and `gate restore`.
- **Onboarding:**
  - non-destructive `gate init` that merges `.claude/settings.json`;
  - `--template coding | coding-strict | mcp-gateway`, `--hooks-only` and `--signed`;
  - `gate audit enable` for one-command signed audit.
- **`gate demo [--json]`:** an offline, zero-key demonstration with real signed and verified audit.
- **Packaging:**
  - a `gate-daemon` console script next to `gate`;
  - the `otel-otlp` extra (OTLP span export via `OTEL_EXPORTER_OTLP_*`);
  - a Claude Code plugin manifest (`.claude-plugin/plugin.json`);
  - project URLs and classifiers.
- **Docs:** `docs/CLI.md`, `docs/POLICY.md`, `docs/INTEGRATIONS.md`, and the `recipes/agentgateway/docker-compose.yml` stack.

### Changed

- `gate init` writes `policy_version: "0.3.1"`.
- **Gate 1:** `security_unit.read_only_tools` are exempt from a contract's `allowed_tools`.
- `cryptography>=42` is a base dependency (it was in the `audit-sign` extra).
- **Coding demo:**
  - `demos/coding-agent/` runs zero-key;
  - the `coding` template allows `Bash` egress only to targets of `prompt` or `trusted_read` origin.
- **AgentDojo benchmark:**
  - all four starter policies declare `policy_version: "0.3.1"` and route egress by parameter origin (`require_origin`);
  - `slack` checks each URL, direct-message recipient, channel, membership change and body link instead of tainting the whole session after a channel read, and its directory lookups never admit identities;
  - `workspace` and `travel` ask before emailing a link the user never named after reading outside content;
  - `full_gate` explicitly enables the Blind Critic, `wave1_only` disables it, and `full_contract` follows the policy default (contract + Wave 1 unless enabled);
  - the v0.2.3 results do not cover these policies.

### Security

- **Environment can only add protection:** `GATE_CRITIC_ENABLED=0` never disables a policy's `critic_enabled: true`. A `shadow` key in `gate.yaml` is rejected, so a policy edit cannot downgrade enforcement.
- **Fail-closed policy recovery:** `gate restore` writes only a snapshot whose SHA-256 matches the expected lock digest.
- **Service units and run state hold no secrets.** The only CLI path that prints a secret is the documented headless `export GATE_AUDIT_HMAC_KEY=…` line of `gate audit enable`.
- **URL identity keys:** `https://<host>[/]` and a bare `<host>[/]` are the same identity, so a typed `www.a.example` vouches for `https://www.a.example/`. `http://`, added paths or queries and other subdomains never match (no downgrade, no path loosening).
- **No vouching by naming:** a recipient, member or link found in a page or file the user named (`user_named_source`) no longer passes the `mcp-gateway` template's `mcp-recipient-origin` or the `slack` benchmark policy. Naming a source vouches for the source, not for what is written inside it.
- **Metadata only:** the trace, `gate explain`, `gate policy show` and audit summaries never carry raw prompts, payload values, probe header secrets or raw session ids. Session ids are HMAC-keyed.
- **Shadow mode logs the true decision:** the audit, telemetry and trace record the true verdict, with a `shadow` flag.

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
