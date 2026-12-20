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

When in doubt, report privately anyway.
