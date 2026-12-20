# Recipe: gate-daemon behind agentgateway

[agentgateway](https://github.com/agentgateway/agentgateway) proxies MCP traffic. With the
`extAuthz` policy in [`agentgateway.yaml`](agentgateway.yaml), every `tools/call` is checked by
gate-daemon before it reaches the MCP server.

```
MCP client ──► agentgateway :3000 ──(tools/call only)──► gate-daemon :8000 /ext-authz
                     │                                        │
                     │◄──────── 200 ALLOW / 403 opaque ───────┘
                     ▼
              MCP server :3001/mcp
```

## Run it with Docker Compose (two containers)

[`docker-compose.yml`](docker-compose.yml) runs gate-daemon and agentgateway together.
agentgateway shares gate-daemon's network namespace, so this `agentgateway.yaml` works
unchanged. gate-daemon listens on loopback only; just the MCP port `3000` is published.

```bash
cd recipes/agentgateway
gate init --template mcp-gateway --dir ./policy     # policy/gate.yaml (no hooks file)
gate lock --config policy/gate.yaml                 # policy/.gate.lock, checked at startup
chmod 444 policy/gate.yaml policy/.gate.lock
docker compose up -d
```

- Point `targets[0].mcp.host` in `agentgateway.yaml` at your MCP server (from inside the
  container, the host is usually `http://host.docker.internal:3001/mcp`).
- Optional keys (`GATE_AUDIT_HMAC_KEY`, `GATE_AUDIT_SIGNING_KEY`, `OTEL_EXPORTER_OTLP_HEADERS`)
  are read from your shell or an untracked `.env` file next to the Compose file, never from the
  Compose file itself.
- Audit decisions persist in the `gate-audit` volume (`/data/audit.jsonl`).
- To deploy it publicly (Fly.io, Railway, a VPS) for Claude, ChatGPT, Gemini or Grok web apps,
  see [`docs/INTEGRATIONS.md`](../../docs/INTEGRATIONS.md#self-hosted-cloud-mcp-for-web-apps).

## Run it without containers

1. Start gate-daemon with your policy (it listens on `127.0.0.1:8000`):

   ```bash
   uv tool install gate-daemon
   gate up --policy policy/gate.yaml
   ```

2. Start an MCP server with Streamable HTTP on `http://127.0.0.1:3001/mcp`, or change
   `targets[0].mcp.host` in `agentgateway.yaml` to point at yours.

3. Start agentgateway with this recipe:

   ```bash
   agentgateway -f recipes/agentgateway/agentgateway.yaml
   ```

4. Point your MCP client at `http://127.0.0.1:3000/mcp`.

## What gate-daemon receives and returns

agentgateway sends, for each `tools/call`:

```json
{"tool_name": "send_email", "arguments": {"to": "..."}, "session_id": "<mcp.sessionId or empty>"}
```

| gate-daemon verdict | HTTP | Effect in agentgateway |
|---|---|---|
| `ALLOW` | `200`, `X-Gate-Decision: ALLOW` | the call is forwarded |
| `DENY`, `ASK`, `ESCALATE` | `403`, `X-Gate-Decision`, `X-Gate-Rule-Id` | the opaque `403` goes back to the client |

- `ASK` fails closed: a gateway has no human-approval step.
- The `403` body is always `{"error": "Action blocked by GATE security policy."}`. The full verdict
  is in gate-daemon's `audit.jsonl` and log.
- Each MCP session is its own gate-daemon session, so taint labels and the Loop Breaker follow
  one conversation. The body carries `default(mcp.sessionId, "")`; when that is empty,
  gate-daemon uses the forwarded `mcp-session-id` header. Requests with neither share the
  `ext-authz:default` session.
- `initialize`, `tools/list` and other lifecycle calls never reach gate-daemon here
  (`has(mcp.tool)`), and if they are sent to `/ext-authz` anyway they are allowed without
  evaluation.
- If gate-daemon is unreachable, agentgateway's default `failureMode` (deny) refuses the call.

## Check it without an MCP client

```bash
curl -si http://127.0.0.1:8000/ext-authz \
  -H 'Content-Type: application/json' \
  -d '{"tool_name": "list_files", "arguments": {}, "session_id": "demo"}'
```

See `SPEC.md` §18.2 for the full request and response contract.
