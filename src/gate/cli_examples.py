"""Examples and exit-code notes shown at the end of ``gate <command> --help`` (``SPEC.md`` §30.1).

Every line of ``EXAMPLES`` is a complete command; the tests parse all of them and run those of
``gate explain``.
"""

from __future__ import annotations

from typing import Final

__all__ = ["EXAMPLES", "METAVARS", "NOTES", "epilog"]

EXAMPLES: Final[dict[str, tuple[str, ...]]] = {
    "config": (
        "gate config set --provider gemini",
        "gate config show",
    ),
    "config set": (
        "gate config set --provider gemini   # asks for the API key",
        "gate config set --provider ollama --model qwen3:8b",
        "gate config set --provider custom --model my-model --api-url https://llm.example.com/v1/chat/completions",
    ),
    "setup": (
        "gate setup",
        "gate setup --inspect",
        "gate setup --dry-run --telemetry grafana-lgtm --mode shadow",
        "gate setup --yes --scope global --mode enforce",
    ),
    "init": (
        "gate init",
        "gate init --template coding-strict --signed",
        "gate init --global --client cursor   # or codex, antigravity, gemini",
        "gate init --template mcp-gateway --dir ./policy",
    ),
    "lock": (
        "gate lock",
        "gate lock --config ~/.config/gate/gate.yaml",
    ),
    "check": (
        "gate check",
        "gate check --config ~/.config/gate/gate.yaml --hooks ~/.claude/settings.json",
    ),
    "audit-keygen": ("gate audit-keygen --out-dir ./audit-keys",),
    "verify-audit": (
        "gate verify-audit audit.jsonl --public-key audit-signing.pub",
        "gate verify-audit audit.jsonl --chain-only",
    ),
    "explain": (
        """gate explain --tool Bash --payload '{"command": "rm -rf src"}'""",
        """gate explain --tool WebFetch --payload '{"url": "https://a.example"}'"""
        """ --prompt "read https://a.example" """.rstrip(),
        """gate explain --tool Bash --payload '{"command": "curl https://b.example"}'"""
        """ --untrusted-read "https://b.example" """.rstrip(),
        "gate explain --events session.jsonl",
    ),
    "policy": ("gate policy show",),
    "policy show": (
        "gate policy show",
        "gate policy show --policy ~/.config/gate/gate.yaml --format json",
    ),
    "audit": (
        "gate audit audit.jsonl",
        "gate audit audit.jsonl --shadow-report",
        "gate audit enable",
        "gate audit pubkey",
    ),
    "audit enable": (
        "gate audit enable",
        "gate audit enable --policy ~/.config/gate/gate.yaml",
    ),
    "audit pubkey": (
        "gate audit pubkey > audit-signing.pub",
        "gate audit pubkey --key-file ./audit-keys/audit-signing.key",
    ),
    "trace": (
        "gate trace",
        "gate trace --once --limit 20 --json",
    ),
    "telemetry": (
        "gate telemetry init --target grafana-lgtm",
        "gate telemetry enable --target otel-tui",
        "gate telemetry status",
    ),
    "telemetry init": (
        "gate telemetry init --target grafana-lgtm",
        "gate telemetry init --target grafana-lgtm --dir ./grafana --instance laptop",
    ),
    "telemetry enable": (
        "gate telemetry enable --target aspire",
        "gate telemetry enable --target otlp --endpoint http://127.0.0.1:4318",
        "gate telemetry enable --target otlp --endpoint https://otlp.example.com"
        " --header-secret Authorization",
    ),
    "up": (
        "gate up --shadow",
        "gate up",
        "gate up --install-service --policy ~/.config/gate/gate.yaml",
    ),
    "down": (
        "gate down",
        "gate down --uninstall-service",
    ),
    "status": (
        "gate status",
        "gate status --json",
    ),
    "reload": (
        "gate reload   # after `gate lock` or `gate telemetry enable`",
        "gate reload --wait 60",
    ),
    "stop": (
        'gate stop --all --reason "suspicious egress"',
        'gate stop --session SESSION_ID --reason "wrong repository"',
    ),
    "resume": ('gate resume --reason "reviewed, false alarm"',),
    "session": ('gate session unfreeze SESSION_ID --reason "reviewed"',),
    "session unfreeze": ('gate session unfreeze SESSION_ID --reason "reviewed"',),
    "hook": (
        "gate hook --client cursor",
        "gate hook --client codex --daemon-url http://127.0.0.1:8100 --timeout 5",
    ),
    "restore": (
        "gate restore",
        "gate restore --policy ~/.config/gate/gate.yaml",
    ),
    "demo": (
        "gate demo",
        "gate demo --json",
    ),
}
#: Facts that no option text can carry, shown before the examples.
NOTES: Final[dict[str, str]] = {
    "explain": """\
Events file, one JSON object per line; every "call" is reported:
  {"type": "prompt", "prompt": "Fix the bug in notes.md"}
  {"type": "result", "tool": "Read", "payload": {"file_path": "notes.md"}, "result": "see https://c.example"}
  {"type": "call", "tool": "Bash", "payload": {"command": "curl https://c.example"}}""",  # noqa: E501
    "check": """\
Exit code: 0 if every line is OK, 1 on any WARN or FAIL, including a running daemon
that has not loaded the current config (stale).""",
    "setup": """\
Interactive `gate setup` already previews every change before writing;
--dry-run, --inspect and --json are mainly for scripts and coding agents.

Setup handles the template, scope, critic, signed audit, telemetry and mode. Set output_sanitizer,
ask_resolver, identity_admission and allow_mode in gate.yaml, then run `gate lock` and
`gate reload`. They have no environment variable, on purpose.""",
    "hook": """\
`gate init --client` puts this command into the agent's hook file. It reads one JSON event from
stdin, prints the agent's JSON reply and exits 0. Without an answer from the daemon it denies.""",
    "session": "The session id is in audit.jsonl.",
    "session unfreeze": "The session id is in audit.jsonl.",
}
#: Option destination -> placeholder for its value.
METAVARS: Final[dict[str, str]] = {
    "api_key": "KEY",
    "api_url": "URL",
    "config": "PATH",
    "daemon_url": "URL",
    "dir": "DIR",
    "endpoint": "URL",
    "header_secret": "NAME",
    "hooks": "PATH",
    "host": "ADDRESS",
    "instance": "NAME",
    "key_file": "PATH",
    "labels": "A,B",
    "limit": "N",
    "model": "NAME",
    "out_dir": "DIR",
    "payload": "JSON",
    "policy": "PATH",
    "port": "PORT",
    "prompt": "TEXT",
    "public_key": "PATH",
    "reason": "TEXT",
    "tool": "NAME",
}


def epilog(command: str) -> str | None:
    """Return the text after the options of ``gate <command> --help``.

    Parameters
    ----------
    command : str
        Command path without ``gate``, e.g. ``"telemetry init"``.

    Returns
    -------
    str or None
        Notes and examples, or ``None`` if the command has neither.
    """
    parts = [NOTES[command]] if command in NOTES else []
    if command in EXAMPLES:
        parts.append("\n".join(["Examples:", *(f"  {line}" for line in EXAMPLES[command])]))
    return "\n\n".join(parts) or None
