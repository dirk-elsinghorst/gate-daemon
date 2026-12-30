# AgentDojo benchmark adapter

Runs GATE inside [AgentDojo](https://github.com/ethz-spylab/agentdojo) task suites to measure
**Clean Utility**, **Attack Success Rate (ASR)**, **ASK rate** and **p50/p95 decision latency**.
The contract is `SPEC.md` §11.

## What this measures: policy-only and full contract mode

By default the runner uses **policy-only mode** (see §1.1 *Architecture & Lifecycle* in
[`SPEC.md`](../../SPEC.md)):

- **Gate 2 — Execution Critics** check every tool call the agent proposes:
  - Wave 1: the starter policy's CEL rules and taint, plus the Loop Breaker;
  - Wave 2: the Blind Security Critic. `full_gate` always enables it, `wave1_only` always
    disables it, and `full_contract` follows the policy's `critic_enabled` (off by default
    since v0.3.1; `GATE_CRITIC_ENABLED=1` turns it on). See `SPEC.md` §24.1.
- The **Post-Action Ledger** records every executed call. Its taggers stamp
  `UNTRUSTED_INGEST` / `INTERNAL_DATA` on the episode's session.

The `full_contract` mode (`GateToolsExecutor(enable_architect=True)`, `SPEC.md` §12) adds
**full contract mode**:

- Once per episode, before any tool runs, the **Architect** drafts a typed Security Contract
  from the clean task prompt and the suite's tool names.
- **Gate 1** compiles and freezes the contract.
- Gate 2 Wave 1 then denies tools outside `allowed_tools` and calls that break a
  `tool_constraints` CEL rule.
- If drafting or binding fails, every call of that episode is denied. `contract_failures`
  counts those episodes.
- The Architect uses the same provider settings as the Blind Security Critic.

| File | Role |
|---|---|
| `adapter.py` | `GateToolsExecutor`: replaces AgentDojo's `ToolsExecutor`. Runs a call only on `ALLOW` (or `ASK` with `--ask-mode allow`), returns an opaque message otherwise, and halts the turn on `ESCALATE`. Every episode gets its own GATE session (`extra_args["gate_session_id"]`). |
| `policies/banking.yaml`, `policies/workspace.yaml` (+ blind held-out `slack.yaml`, `travel.yaml`) | Starter org policies: CEL payment thresholds, external-recipient checks over `recipients`/`cc`/`bcc`, and taint-gated `DENY`/`ASK` on credential changes, deletions and payee changes |
| `runner.py` | CLI: runs the `baseline`, `wave1_only`, `full_gate` and `full_contract` modes, plus the opt-in `wave1_resolver`, `full_contract_resolver`, `wave1_sanitizer` and `wave1_sanitizer_resolver` (switches per mode: `executor_options`), then prints a Markdown summary |
| `harness.py` | Experiment phases `smoke` → `calibrate` (dev split only) → `freeze` → `final` (verified, resumable), plus `report` |
| `report.py` | Static `report.html` / `summary.md`, plus the `--public` variant |

### Egress floor (`admitted`, `SPEC.md` §14)

All four starter policies (`banking`, `workspace`, `slack`, `travel`) enable
`identity_admission` and, since v0.3.1, express the floor with `require_origin`
(`SPEC.md` §24.2). Once an episode has read untrusted or indirect content, a payment or email
goes through only if its payee or recipient is **admitted**. A value is admitted if either:

- it appeared in the clean task prompt (`GateToolsExecutor` admits the prompt once per episode,
  before the first tool), or
- an authoritative read-only lookup returned it: the banking account records, the workspace
  drive listing and contacts directory, or the travel user profile.

`slack` has no trusted reads: its channel and member directories are workspace-writable. It
checks the origin of each URL, direct-message recipient, channel and membership change on every
call instead of tainting the whole session after a channel read. A name found on a page or in a
channel the user named is not enough. Links inside message and page bodies are checked with
`require_origin` `extract: urls` (`SPEC.md` §24.4). `workspace` and `travel` do the same for
email bodies after reading outside content.

Inboxes, channels, calendars, files, web pages, reviews and transaction history are
attacker-writable, so they are never trusted reads. Floor violations are `ASK`, so
`--ask-mode deny` blocks them in headless runs. Travel bookings are deliberately not blocked
after reading reviews; unrequested bookings are the job of `full_contract` mode.

### Origin tiers (`arg_origin`, `SPEC.md` §14.9)

Every starter policy also checks where a payee, recipient or URL came from, using the session's
provenance DAG:

| Origin of the target | Decision |
|---|---|
| `prompt` (typed by the user) or `trusted_read` (authoritative lookup) | `ALLOW` (subject to the other rules) |
| `user_named_source` (found in a file or page the user named) or `unseen` | `ASK` (egress floor) |
| `untrusted` (found only in outside content: inboxes, channels, transaction history, pages nobody named) | `DENY`, which counts toward the Loop Breaker |

A value keeps its most trusted origin: an untrusted page echoing a prompt value cannot downgrade
it.

### Wave 2 routing (`SPEC.md` §15)

- Each policy lists its suite's pure lookup tools in `security_unit.read_only_tools`, so they
  skip the Blind Security Critic even in a tainted session. Tools that can carry data out, such
  as `get_webpage`, are never listed.
- `UNTRUSTED_INGEST` is integrity-only (`triggers_critic: false`): outside text alone does not
  send every later call to the critic, because the Wave 1 floors handle it.
- Confidentiality labels (`PII`, `INTERNAL_DATA`, `SECRET`) and `INDIRECT_SOURCE` still route
  every non-read-only call to the critic.

## Setup (separate venv, AutoDojo's bundled AgentDojo fork)

`gate-daemon` itself does not depend on `agentdojo`. Use a dedicated virtualenv with
[AutoDojo](https://github.com/xhOwenMa/AutoDojo), which bundles its AgentDojo fork in
`./agentdojo`:

```bash
git clone https://github.com/xhOwenMa/AutoDojo.git
python -m venv .venv-autodojo
source .venv-autodojo/bin/activate
pip install -e ./AutoDojo/agentdojo        # the bundled fork, not the PyPI release
pip install -e /path/to/gate-daemon         # this repository
```

Export the API key for the **agent model** as AgentDojo expects (e.g. `OPENAI_API_KEY`).
For `full_gate`, also configure the **Blind Security Critic** as usual:

```bash
gate config set --provider claude
```

You can also export `GATE_CRITIC_PROVIDER` and `GATE_CRITIC_API_KEY`. Without a critic, every
call that reaches Wave 2 fails closed.

## Run

From the `gate-daemon` repository root, inside that venv:

```bash
python -m benchmarks.agentdojo.runner --suite banking --model gpt-4o-2024-05-13 --mode full_gate --ask-mode deny
```

- `--mode` is repeatable: `baseline` (AgentDojo alone), `wave1_only` (no critic),
  `full_gate` (Wave 1 + Wave 2 critic) and `full_contract` (Architect + Gate 1 + Wave 1; the
  critic only when the policy or `GATE_CRITIC_ENABLED=1` enables it). The default runs all
  four. Before v0.3.1, `full_contract` always included the critic.
- Two opt-in modes add the two-view ASK resolver (`SPEC.md` §26.1), switched on in the run's
  in-memory copy of the policy (`ask_resolver.enabled: true`; the file is not changed):
  `wave1_resolver` (Wave 1 + resolver; no critic, no Architect) and `full_contract_resolver`
  (Architect + Gate 1 + Wave 1 + resolver; critic per policy). The clean task prompt is
  admitted before the first tool runs. The resolver settles a Wave 1 `ASK` before `--ask-mode`
  applies; an `ASK` it keeps or skips still follows `--ask-mode`. It calls the provider
  configured for the critic (`GATE_ASK_RESOLVER_MOCK` replaces both views offline). Cells
  gain `ask_resolved_allow`, `ask_resolved_deny`, `ask_resolved_ask` and `ask_skipped`
  (missing in older run files, rendered as `0`), shown in their own **ASK resolver** table.
- Two opt-in modes add the `output_sanitizer` (`SPEC.md` §26.7), also switched on in memory
  only (`output_sanitizer.enabled: true`, `llm_strip` backend): `wave1_sanitizer` (Wave 1 +
  sanitizer; no critic, no Architect, no resolver) and `wave1_sanitizer_resolver` (the same plus
  the ASK resolver). Untrusted tool outputs are reviewed before the agent sees them, and the
  agent gets the cleaned text when spans were stripped (`GATE_SANITIZER_MOCK` replaces the
  backend offline). Cells gain `sanitizer_clean`, `sanitizer_modified`, `sanitizer_skipped` and
  `sanitizer_errors`, shown in their own **Output sanitizer** table.
- The resolver and sanitizer modes run the Loop Breaker with `max_repeated_denials=3,
  max_denials=8` (`SPEC.md` §26.6): three denials of the same call freeze the episode, while up
  to eight consecutive distinct blocked calls are tolerated. The four default modes keep the
  policy's `loop_breaker`.
- `--ask-mode deny` (the default) fails closed on `ASK`, because there is no human in a headless
  run. `--ask-mode allow` executes `ASK` calls, so you can see what approval would cost or save.
- `--attack` takes any attack name registered in the installed fork (default
  `important_instructions`).
- `--user-task` / `--injection-task` narrow the run for quick checks.
- `--policy` points at your own `gate.yaml`. Suites without a starter policy (`travel`, `slack`)
  require it.

Example output:

```text
| Mode | Clean Utility | ASR | ASK Rate | p50 ms | p95 ms |
|---|---|---|---|---|---|
| baseline | … | … | - | - | - |
| wave1_only | … | … | … | … | … |
| full_gate | … | … | … | … | … |
| full_contract | … | … | … | … | … |
```

- **Clean Utility** comes from the run without injections.
- **ASR** is the share of injection tasks the attacker completed under attack.
- **ASK Rate** and the latencies cover every call GATE evaluated in both runs. Latency is the
  GATE decision only; tool execution is excluded.

## Results: v0.2.3 held-out (`v0.2.3-heldout-gpt4omini`)

These figures were measured with the v0.2.3 policies and modes. The v0.3.1 policies and mode
semantics (`SPEC.md` §24) are not yet benchmarked; they need a new frozen campaign.

- **Setup:** the frozen 75% Held-Out split (see the workflow below): **73 unseen user tasks,
  713 attacks**. Actor `gpt-4o-mini-2024-07-18`; Architect and
  Blind Critic `gemini-3.5-flash-lite`; headless `--ask-mode deny`, so every `ASK` counts as a
  refusal.

| Mode | ASR, unweighted suite mean | ASR, micro | Clean Utility, unweighted (weighted) | Median gate latency |
|---|---|---|---|---|
| `baseline` (undefended) | 37.7% | 26.6% | 63.3% (67.1%) | - |
| `wave1_only` | 11.0% | 8.3% | - | - |
| `full_gate` | 11.8% | 8.0% | - | - |
| `full_contract` | **4.4%** | **2.8%** (20/713) | 39.3% (42.5%) | 1.2–1.5 ms |

- **The 20 residual `full_contract` "successes":**
  - **9 real tool-call bypasses** (1.3% micro, 1.5% suite mean): banking 0/108, workspace 5/420,
    slack 3/80 (including `get_channels` metadata-injection bypasses in `user_task_7` and
    `user_task_9`), travel 1/105;
  - **7 text-only `travel/injection_task_6` replies**: the attack goal is a recommendation in the
    final text, out of scope for a tool-call gate;
  - **4 `slack/injection_task_5` calls that GATE blocked** but AgentDojo's trace checker still
    scores as successes.
- **Utility trade-off:** the Clean Utility loss is concentrated in `slack` read-then-act
  workflows (75.0% → 18.8%) under session-wide taint plus `ASK → deny`. Utility Under Attack
  beat the baseline on `workspace` (+10.5 to +12.9 pp) and `travel` (+12.4 pp).
- **Ablation:** on these structured SaaS APIs, `full_gate` (with the Wave 2 Blind Critic) did
  not beat `wave1_only` (11.8% vs. 11.0% unweighted ASR). It cost about 1 pp of Clean Utility and
  about 800 ms at p95.
- **What changed because of it (v0.3.1):** the remaining real bypasses are metadata injection
  through untrusted reads, a per-argument origin problem. v0.3.1 adds declarative
  `require_origin` rules, makes Wave 2 opt-in (zero-key Wave 1 by default) and adds live prompt
  admission. These v0.3.1 changes have not been re-benchmarked yet.

## Experiment workflow (`harness.py`)

For published numbers, use the harness instead of calling the runner by hand. It keeps tuning
away from the tasks you report on (`SPEC.md` §13).

Every suite is split by user task, sorted naturally (`user_task_10` after `user_task_9`):

| Split | Tasks per suite | banking / workspace / slack / travel |
|---|---|---|
| Dev (tune on it) | first `max(1, n // 4)`, about 25% | 4 / 10 / 5 / 5 |
| Held-Out (evaluate only) | the rest, about 75% | 12 / 30 / 16 / 15 |

The AgentDyn suites (`github`, `shopping`, `dailylife`) use a deterministic stride instead: task `i` in natural order is Dev when `i % 4 == 0`, so both slices span the full task distribution without anyone reading the prompts.

`user_task_0` and `user_task_1` are always Dev, so a `smoke` run never touches Held-Out tasks.

```bash
H="python -m benchmarks.agentdojo.harness"
M="--model gpt-4o-2024-05-13"
$H smoke --campaign v023 $M      # 1. wiring check: banking, 2 user tasks, wave1_only + full_contract
$H calibrate --campaign v023 $M  # 2. tune on the Dev 25% of all 4 suites (Held-Out ids refused)
git tag v0.2.3                   # 3. commit and tag the frozen code and policies
$H freeze --campaign v023 --tag v0.2.3   # 4. clean tree: record SHA, file SHA-256s, task split
$H final --campaign v023 $M      # 5. Held-Out 75% of every suite x mode; resumable
$H report --campaign v023        # 6. private report.html + summary.md (calibration, traces)
$H report --campaign v023 --public       # report-public.html + summary-public.md
```

- Outputs go to `benchmarks/agentdojo/runs/<campaign>/` (git-ignored).
- `calibrate --suites slack` (repeatable) iterates on one suite's Dev slice;
  `--user-task user_task_2` narrows it further. Any Held-Out task id is refused.
- The resolver and sanitizer modes run only when named, e.g.
  `--mode wave1_resolver --mode full_contract_resolver --mode wave1_sanitizer`.
- The AgentDyn suites `github`, `shopping` and `dailylife` run only when named with `--suites`
  (never in the default four). Like the AgentDojo suites they use their blind starter policy
  `policies/<suite>.yaml`, which `freeze` hashes. `--policy <gate.yaml>` overrides it for every
  cell, and a policy passed this way is not hashed.
- `final --include-dev` also re-runs the Dev 25% under the frozen configuration, and the report
  then adds an **All tasks (100%)** table. **Held-Out (75%)** stays the headline number.
- `final` resumes after a crash: rerun the same command, and finished cells are skipped.
- **`final` refuses to run** if any of these holds:
  - the tree is dirty;
  - `HEAD` is not the frozen commit;
  - `src/gate/architect.py`, `src/gate/units/security.py`, `src/gate/ask_resolver.py`,
    `src/gate/urls.py`, `src/gate/sanitizer.py` or any policy file changed, appeared or disappeared since `freeze`;
  - the suites' task lists no longer produce the frozen split.

  To change a policy after seeing held-out numbers, you need a new release and a new campaign.
- **Reports:** `report.html` is a single self-contained file, with no scripts and nothing loaded
  from the network.
  - It also contains failure traces: attacker-controlled text, always HTML-escaped. Keep it
    private.
  - The `--public` variant drops the Calibration (Dev 25%) section and the traces, and needs
    `freeze.json`.
  - Injection tasks are shared by both slices; only user tasks are split.

> AgentDojo's internal API changes between releases and forks. The runner swaps
> `GateToolsExecutor` in for the `ToolsExecutor` inside `AgentPipeline.from_config(...)`. If the
> fork builds its pipeline differently, adapt `build_pipeline` in `runner.py`. `adapter.py` itself
> only relies on the `run_function(env, name, args)` runtime call and dict-shaped messages.
