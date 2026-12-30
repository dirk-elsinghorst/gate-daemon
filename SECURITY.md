# Security Policy

## Reporting a Vulnerability

Please report vulnerabilities privately through GitHub Private Vulnerability Reporting:
<https://github.com/dirk-elsinghorst/gate-daemon/security/advisories/new>

**Do not open a public issue** for a vulnerability that has not been fixed yet. Please include
the `gate-daemon` version, the relevant `gate.yaml` excerpt (with secrets removed), the tool
call or hook payload that shows the problem, and the decision you expected versus the one you
got.

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` | Yes (best-effort) |
| `< 0.3` | No (end of life) |

Fixes are released on the latest `0.3.x` line only.

## Verifying Releases & SBOM

Every release ships supply-chain evidence you can check before installing:

- **SBOM:** each [GitHub Release](https://github.com/dirk-elsinghorst/gate-daemon/releases)
  carries a CycloneDX 1.6 SBOM of the exact published wheel,
  `gate-daemon-<version>-sbom.cdx.json`.
- **Sigstore attestations:** <https://github.com/dirk-elsinghorst/gate-daemon/attestations>.
- **PyPI publish provenance (PEP 740):** shown per file on <https://pypi.org/project/gate-daemon/>.

Verify a downloaded wheel against its SBOM attestation with the GitHub CLI:

```bash
gh attestation verify gate_daemon-<version>-py3-none-any.whl \
  --repo dirk-elsinghorst/gate-daemon --predicate-type https://cyclonedx.org/bom
```

Older Ubuntu `apt` builds of `gh` lack the `attestation` command; install `gh` from GitHub's
official CLI package repository (<https://github.com/cli/cli#installation>) instead.

## Maintenance Posture

`gate-daemon` is a free, volunteer-maintained open-source project, provided as-is under the
Apache License 2.0. There is **no guaranteed response time or fix SLA**, and no commercial
support obligation. Reports are read and handled on a best-effort basis.

## Scope and Threat-Model Boundaries

`gate-daemon` is a defense-in-depth policy layer for agent tool calls. It is not a sandbox.

**In scope:**

- bypasses of deterministic Wave 1 rules (rules, taggers, probes, the Loop Breaker);
- breaks in `require_origin` or Provenance DAG integrity, such as untrusted content getting a
  more trusted origin;
- bypasses of the Policy Lock or the built-in self-protection (`builtin:self-protect`);
- forged, reordered or spliced signed audit lines that `gate verify-audit` accepts;
- fail-open bugs in the adapters or hooks, where an error yields `ALLOW` instead of `DENY`;
- leaks of raw prompts, payload values or keys into logs, traces or the audit, or of unhashed
  session ids into `/trace/*` or OpenTelemetry spans (the local `audit.jsonl` records the
  plaintext `session_id` on purpose, for audit correlation).

**Out of scope:**

- compromise of the host or OS outside the hook boundary (for example, an agent or process that
  never routes its calls through GATE, or an attacker who can already edit the daemon);
- semantic prompt injection in free-text replies that no tool call guards;
- obfuscated payloads that only the optional Wave 2 Blind Critic or OS sandboxing would catch,
  when those are disabled;
- vulnerabilities in third-party agents, gateways or LLM providers themselves.

**`ask_resolver` trust boundary:** the opt-in two-view ASK resolver assumes a trusted,
uncontaminated initial user prompt, such as a human developer at a keyboard. If untrusted
third-party text (tickets, issues, webhooks or end-user chat) enters the initial prompt slot,
enabling it increases exposure to direct prompt injection, because that text decides which
`ASK`s are approved. It must stay `enabled: false` in untrusted-user or untrusted-trigger
pipelines. Injection through such a prompt in a pipeline that enabled it anyway is a deployment
error, not a GATE vulnerability.

**`output_sanitizer` is defense in depth, not a security boundary:** the opt-in output
sanitizer (`SPEC.md` §26.7) is a probabilistic layer. Its reviewer, an LLM or a plugin, can
miss an injection, be fooled by one, or strip benign text. The deterministic `PreToolUse`
rules (`require_origin`, `DENY`, `require_human`, the Loop Breaker, the Policy Lock) remain the
hard security floor: a `sanitized` value ranks below `prompt` and `trusted_read`, taint labels
are never cleared, and any sanitizer failure keeps the raw output untrusted. Allow `sanitized`
only for read-only, non-exfil actions. An injection that evades the sanitizer, and that no
deterministic rule would have stopped, is not a GATE vulnerability. A failure of the fail-safe
behavior or of the metadata-only audit is. Remote backends never receive output from sessions
holding `SECRET` or `PII`. The sanitizer is anchored on the clean user prompt and sends it to
its backend, so the `ask_resolver` trust boundary above applies to it too: untrusted text in the
initial prompt slot could make it keep an injection.

When in doubt, report privately anyway.
