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

## Run it

1. Start gate-daemon with your policy (it listens on `127.0.0.1:8000`):

   ```bash
   pip install -e .
   GATE_CONFIG=gate.yaml python -m gate.main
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
