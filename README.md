# Forge by FoundryNet — Industrial Machine Intelligence

The cross-manufacturer industrial MCP server. Talk to any CNC, robot, or industrial
machine in natural language — machine identity, telemetry normalization across 52
vendor packs in 20 verticals, plain-English automation, and tamper-evident work records.

Hosted MCP over Streamable HTTP. 43 tools wrap the Forge v1 API: provision a stable machine
identity, normalize raw OEM telemetry into a canonical schema, query operational history,
parse and activate plain-English automations, predict failures (TimesFM), score fleet health,
and record every state-changing action as a verifiable, tamper-evident work record.

- **Website:** https://foundrynet.io/?utm_source=github&utm_medium=readme&utm_campaign=forge-mcp-readme
- **Docs:** https://foundrynet.io/docs?utm_source=github&utm_medium=readme&utm_campaign=forge-mcp-readme · **Free key:** https://foundrynet.io/signup?utm_source=github&utm_medium=readme&utm_campaign=forge-mcp-readme
- **MCP endpoint (Streamable HTTP):** `https://mcp.foundrynet.io/mcp`
- **Legacy SSE endpoint (still served):** `https://mcp.foundrynet.io/sse`
- **Health:** `https://mcp.foundrynet.io/health`
- **Server card:** `https://mcp.foundrynet.io/.well-known/mcp/server-card.json`

## What it does

It normalizes raw OEM telemetry from **18 manufacturer families** into one canonical
vocabulary with thousands of confirmed field mappings — so an agent writes against one set
of field names whether the machine is a Fanuc CNC, a KUKA arm, or a Universal Robots cobot.
On top of that it turns plain-English instructions into structured automations (review then
activate), and records every state-changing action as a tamper-evident work record.

## Architecture

Pure HTTP proxy. Every tool is a thin wrapper around `https://forge.foundrynet.io/v1/*`.
No state, no shared imports with `forge-prod` — separate Railway service, separate
dependencies (`fastmcp` + `httpx`).

```
Claude Desktop / agent
        │ Streamable HTTP (/mcp) — or legacy SSE (/sse)
        │ Authorization: Bearer <the CALLER's Forge API key>
        ▼
  foundrynet-mcp on Railway
        │ gate: validate key → tier → cap → bind caller
        │ HTTPS, Authorization: Bearer <the SAME caller's key>
        │        X-Forge-Caller-Key-Id: <their forge_api_keys.id>
        ▼
  forge.foundrynet.io/v1/*  — scopes every row to that caller
```

**Tenancy.** The upstream call is made as the CALLER, not as this server. It used
to be made with the server's own `FOUNDRYNET_API_KEY` for every caller, with no
caller named: forge-prod scopes rows to the authenticated key's owner, so every
MCP tenant read and wrote inside one shared Forge account — and `fleet_oee`,
`shift_report`, `list_agents` and `prediction_accuracy` take no machine argument,
so they returned that whole account. The upstream hop now REFUSES to run when it
cannot name the caller: there is no fallback, because the only fallback is the
shared key. OAuth access tokens carry a key id but not a key, so they cannot be
presented upstream and are refused on tool calls with
`tenant_context_unavailable`.

`POST /a2a/tasks` and `GET /a2a/agents` go through the same gate function
(`gating.enforce_call`) as `tools/call`, by skill→tool mapping. They previously
authenticated the caller and then dispatched with no tier check, no cap and no
payment gate, which made the A2A route a free pass to the paid inference tools.

## Tests and the release gate

```
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest pytest-asyncio
.venv/bin/python -m pytest tests/ -q        # 229 checks
scripts/release_gate.sh                     # tree, deps, import, suite, version
```

The suite drives the real ASGI app over real Streamable HTTP through the real
gate; only Supabase and the upstream hop are substituted, and the upstream
substitute RECORDS requests, because what identity this server presents to
forge-prod is the thing most worth asserting. `tests/test_rest_mcp_parity.py`
measures free-tier parity against forge-prod's own `_endpoint_to_billing_meter`,
read out of its source at test time rather than copied.

CI runs the whole tree on every push and pull request
(`.github/workflows/release-gate.yml`, pinned to `ubuntu-24.04`): measured
**223 passed, 6 skipped, 229 collected** in 2m04s. The 6 skips are the checks
that read forge-prod's `api.py` off the local disk — 5 parity plus the
cost-ledger single-writer check — and they skip loudly, with their reason
printed, because forge-prod is a separate private repo and is not on the runner.
A visible skip beats a green tick over a check that was quietly dropped.

## Deploying

```
cd ~/forge-mcp && git checkout main && git pull --ff-only && ./deploy.sh
```

Never `railway up` by hand. `deploy.sh` does seven things in order, and five of
them exist because of a specific way a deploy has gone wrong:

1. refuses a dirty tree or a branch that is not `main` — `railway up` uploads
   the WORKING TREE, so with uncommitted changes no commit describes what ships;
2. runs `scripts/release_gate.sh` and refuses if it is red. There is no override
   flag, deliberately;
3. takes a deploy lock (`~/.forge-mcp-deploy.lock`, atomic `mkdir`) so two
   concurrent deploys cannot race on the upload and on the verification;
4. refuses if `railway up` would archive the wrong directory. It archives the
   CLOSEST LINKED project directory from `~/.railway/config.json`, walking UP —
   not `$PWD`. This directory once inherited `$HOME`'s link, which names a
   DIFFERENT SERVICE;
5. runs `stamp_build.py`, which writes `build_info.json` (commit, dirty state,
   `content_hash` over the uploaded file set, build time);
6. `railway up --service 162115b7-…` — the id is explicit, because a bare
   `railway up` resolves the service from that same ancestor link;
7. polls `https://mcp.foundrynet.io/health` until `build.commit_short` AND
   `build.content_hash` both equal the stamp it just wrote, then asserts the
   status. Railway reporting SUCCESS only means the upload and build succeeded —
   a crash-looping new container leaves the OLD one serving and the deploy looks
   fine. `content_hash` is checked as well as the commit because `railway up`
   uploads a *tree*: the same commit with a different tree is a different
   deployment.

`/health` carries a `build` block using the same key names as forge-prod's, so
one verifier reads both services. When `build_info.json` is absent it says so in
words — `build_info.json absent — deploy did not run stamp_build.py`, with
`commit`, `content_hash` and `built_at` present and null — because a null that
looks like a missing field is indistinguishable from a stamped build.

## Tools (43)

**Free** tools work on any key, including the free API key (within its rate limits). **Pro** tools need a metered key with a payment method. A Charge of "none" means no per-call fee; every call still counts against the key's rate limit. Generated from `gating.py` (`FREE_TOOLS` / `ALL_TOOLS`) and its `TOOL_COSTS`; `tests/test_rest_mcp_parity.py` pins those to forge-prod.

| Group | Tool | Tier | Charge |
|---|---|---|---|
| Identity & data | `identify_machine` | Free | none |
| Identity & data | `normalize_telemetry` | Free | $0.30 / 1,000 readings |
| Identity & data | `query_machine_history` | Free | none |
| Identity & data | `get_coverage` | Free | none |
| Identity & data | `correct_mapping` | Free | none |
| Records & proofs | `forge_list_machines` | Free | none |
| Records & proofs | `forge_list_fields` | Free | none |
| Records & proofs | `forge_get_records` | Free | none |
| Records & proofs | `forge_get_proof` | Free | none |
| Records & proofs | `forge_verify_chain` | Free | none |
| Records & proofs | `forge_attest_readings` | Pro | $0.25 / 1,000 readings |
| Records & proofs | `verify_record` | Pro | none |
| Automation | `create_automation` | Free | none |
| Automation | `activate_automation` | Free | none |
| Automation | `list_automations` | Free | none |
| Automation | `disable_automation` | Pro | none |
| Automation | `delete_automation` | Pro | none |
| Automation | `restore_automation` | Pro | none |
| Automation | `query_webhook_history` | Free | none |
| Automation | `forge_register_webhook` | Pro | none |
| Alerts | `set_alert` | Free | none |
| Alerts | `list_alerts` | Free | none |
| Alerts | `delete_alert` | Free | none |
| Alerts | `alert_history` | Free | none |
| Guardrails | `check_guardrail` | Free | none |
| Guardrails | `list_guardrails` | Free | none |
| Operations | `calculate_oee` | Free | none |
| Operations | `fleet_oee` | Free | none |
| Operations | `energy_consumption` | Free | none |
| Operations | `shift_report` | Free | none |
| Prediction & diagnostics | `predict` | Pro | $3.00 / call |
| Prediction & diagnostics | `predict_breach` | Pro | $3.00 / call |
| Prediction & diagnostics | `remaining_life` | Pro | $3.00 / call |
| Prediction & diagnostics | `predict_batch` | Pro | $3.00 / call |
| Prediction & diagnostics | `fleet_health` | Pro | $7.50 / call |
| Prediction & diagnostics | `health_index` | Pro | $2.00 / call |
| Prediction & diagnostics | `diagnose_machine` | Pro | $3.00 / call |
| Prediction & diagnostics | `detect_anomalies` | Pro | none yet (classed billed) |
| Prediction & diagnostics | `machine_intelligence` | Pro | none (prediction rate limit) |
| Prediction & diagnostics | `prediction_accuracy` | Free | none |
| Agents | `get_agent_card` | Free | none |
| Agents | `list_agents` | Free | none |
| Demo | `fire_sandbox` | Free | none (10 fires per key, lifetime) |

Every tool declares its side effects in `tools/list`: the MCP-standard
`annotations.readOnlyHint` (plus `destructiveHint` / `idempotentHint` on writes)
and `_meta.read_only`. `read_only` is true only when the call neither bills nor
writes; the server card carries the same flag per tool.

`get_agent_card` and `list_agents` are scoped to the agents connected to your kernel instance
(their capabilities, trust scores, and machine access) and are included in your subscription —
there is no per-call charge. They are operational tools for coordinating agents on your own
equipment, not cross-platform discovery. For cross-platform agent trust across any framework,
see Assay (assay.foundrynet.io). `verify_record` creates a tamper-evident, hash-verified record
of completed work.

Full rate card: see https://forge.foundrynet.io/pricing?utm_source=github&utm_medium=readme&utm_campaign=forge-mcp-readme).

## Connect (Claude Desktop, Cursor, any MCP client)

```bash
claude mcp add --transport http foundrynet-forge \
  https://mcp.foundrynet.io/mcp \
  --header "Authorization: Bearer fnet_YOUR_KEY"
```

Or via `claude_desktop_config.json` with the `mcp-remote` bridge:

```json
{
  "mcpServers": {
    "foundrynet-forge": {
      "command": "npx",
      "args": ["-y", "mcp-remote",
               "https://mcp.foundrynet.io/mcp",
               "--header", "Authorization:Bearer ${FNET_KEY}"],
      "env": { "FNET_KEY": "fnet_…  (get a free key at foundrynet.io/signup)" }
    }
  }
}
```

Legacy SSE (`--transport sse` against `https://mcp.foundrynet.io/sse`) remains supported for
existing configs, but new integrations should use the Streamable HTTP `/mcp` endpoint above.

Get a free `fnet_` key at https://foundrynet.io/signup?utm_source=github&utm_medium=readme&utm_campaign=forge-mcp-readme (50 normalize calls, no card).

## Required environment (server-side)

| Var | Required | Default |
|---|---|---|
| `FOUNDRYNET_API_KEY` | No longer used on the tool path | Kept for the boot-time config report only; tool calls run as the caller's own key |
| `SUPABASE_URL` / `SUPABASE_SERVICE_KEY` | Yes for gating | unset = gating disabled, fail-open |
| `ENABLE_OAUTH_EXCHANGE` | No | default `false`: `/oauth/token` and its metadata answer 501 and JWTs are not accepted (G9). `true` re-enables the client-credentials flow |
| `MCP_JWT_SECRET` | No | with the exchange enabled: unset = issuance answers 503; key auth unaffected |
| `FORGE_BASE_URL` | No | `https://forge.foundrynet.io` |
| `PORT` | No | 8080 (Railway sets this automatically) |
| `REQUEST_TIMEOUT` | No | 120 (seconds) |

## Files

- `mcp_server.py` — the server (43 tools + `/health` + `/.well-known/mcp` routes)
- `gating.py` — per-client tier gating (Free vs Pro tool/quota enforcement)
- `server.json` — MCP registry metadata (name, description, keywords, remote endpoint)
- `smithery.yaml` — Smithery listing metadata
- `requirements.txt` — `fastmcp>=3.4.5,<4`, `httpx>=0.27`, `PyJWT>=2.14.0`, `supabase`, `stripe`
- `tests/` — the behavioural suite (auth, tenancy, parity, idempotency, cache scope)
- `scripts/release_gate.sh` — must be green on the exact commit before a deploy
- `deploy.sh` — the only path to production; gated, locked, stamped and verified
- `stamp_build.py` — writes `build_info.json`; what `/health`'s `build` block reports
- `Procfile` — Railway start command (stamps, then `python mcp_server.py`)
- `.github/workflows/release-gate.yml` — CI; the whole suite on push and PR

## License

Proprietary (commercial). © Foundry Labs LLC. Contact: foundrynet@proton.me
