"""FoundryNet MCP Server — 45 tools wrapping the live Forge v1 API,
gated per-client by fnet_ tier (Free vs Pro) as of 2026-05-28.

Connects any AI agent to industrial equipment over the Model Context
Protocol so any compatible agent (Claude Desktop, Cursor, etc.) can:
  - identify a machine and provision its persistent identity
  - normalize raw OEM telemetry into canonical FCS data
  - query the machine's operational history
  - set up natural-language automations against canonical fields
  - record verifiable, tamper-evident records of completed work

Per-call gating (see gating.py): every tools/call must carry a
`Authorization: Bearer <Forge API key>` header on the wire. The middleware
validates the key against Supabase, resolves the tier (free/sandbox -> the 20
free tools, 100 calls/mo; pro -> all 45, 10 000 calls/mo), and atomically
increments a monthly counter. Tier, cap and payment violations surface as
structured JSON ToolError payloads with
`upgrade_url: forge.foundrynet.io/pricing`.

Upstream calls are made AS THE CALLER: the caller's own key goes on the
Authorization header and their `forge_api_keys.id` on X-Forge-Caller-Key-Id, so
forge-prod scopes every row to the real tenant and meters the real customer.
They used to be made with this service's shared FOUNDRYNET_API_KEY, which put
every MCP tenant inside one Forge account. `_headers()` carries the full story
and the measurement; the upstream hop refuses to run when the caller cannot be
named, with no fallback, because the only fallback is the shared key.

Transport: dual. Streamable HTTP at /mcp (modern clients + Smithery's hosted
gateway, which 405s on legacy SSE) AND legacy SSE at /sse (+ /messages) so
existing mcp-remote configs published since May keep working. New users get /mcp.

Health check: GET /health (returns config presence without leaking the key).

Required env:
  SUPABASE_URL / SUPABASE_SERVICE_KEY   gating lookups (unset = gating disabled).

Optional env:
  FOUNDRYNET_API_KEY    No longer used on the tool path — reported by /health only.
  MCP_JWT_SECRET        Unset = OAuth token issuance disabled; key auth unaffected.
  FORGE_BASE_URL        Default https://forge.foundrynet.io
  PORT                  Default 8080 (Railway sets this automatically)
  REQUEST_TIMEOUT       HTTP read timeout in seconds, default 120 (TimesFM inference is slow)
  MCPS_SIGNING_KEY      P-256 PKCS#8 PEM. Unset = MCPS envelopes OFF (no change to any
                        response). Set = every response carries an MCPS signed envelope
                        and tools/list carries tool-definition signatures (mcps.py).
  MCPS_ORIGIN           Passport/tool author origin, default https://mcp.foundrynet.io
  MCPS_PASSPORT_ID      Optional fixed ap_<uuid>; default is derived from the key
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
from typing import Optional
from urllib.parse import quote, unquote

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("foundrynet.mcp")

FORGE_BASE_URL     = (os.environ.get("FORGE_BASE_URL") or "https://forge.foundrynet.io").rstrip("/")
FOUNDRYNET_API_KEY = os.environ.get("FOUNDRYNET_API_KEY", "")
REQUEST_TIMEOUT    = int(os.environ.get("REQUEST_TIMEOUT", "120"))
# predict / predict_breach / remaining_life run TimesFM inference and legitimately
# take 30-37s (batch more). A 30s read timeout killed exactly the most valuable
# tools, so read/write/pool get the full REQUEST_TIMEOUT while connect stays short
# (10s) so a genuinely dead upstream can't hang the proxy indefinitely.
HTTP_TIMEOUT       = httpx.Timeout(REQUEST_TIMEOUT, connect=10.0)
PORT               = int(os.environ.get("PORT", "8080"))

if not FOUNDRYNET_API_KEY:
    logger.warning(
        "FOUNDRYNET_API_KEY is not set. This no longer affects tool calls — "
        "each one authenticates upstream as its own caller — so the server is "
        "fully functional without it. Kept only for the /health config report."
    )

# version= is required: without it FastMCP reports its OWN library version as
# serverInfo.version, so the handshake advertised whatever fastmcp release was
# built last (3.4.5) instead of ours. Keep in sync with server.json.
mcp = FastMCP("foundrynet", version="3.7.0")

# Per-client tier gating. Free keys see 7 tools (read-only + fire_sandbox +
# correct_mapping + get_coverage, 100/mo); Pro keys see all 14 (10 000/mo).
# Errors are ToolError-wrapped structured JSON payloads carrying
# upgrade_url/signup_url. See gating.py.
import gating  # noqa: E402
from gating import (  # noqa: E402 — needs mcp instantiated first
    GatingMiddleware, issue_access_token, oauth_enabled,
    OAUTH_ISSUER, JWT_TTL_SECONDS, FREE_TOOLS, resolve_bearer,
    TenantContextUnavailable, bind_caller, release_caller, enforce_call,
)
mcp.add_middleware(GatingMiddleware())


# ── Side-effect declarations (tools/list `annotations` + `_meta.read_only`) ──
# Every tool declares whether calling it is side-effect free, so an agent's host
# can auto-approve reads and put writes behind a confirmation. Two carriers,
# both serialized by tools/list:
#   * the MCP-standard ToolAnnotations: readOnlyHint, and for a tool that is NOT
#     read-only, destructiveHint and idempotentHint set EXPLICITLY. The spec
#     defaults for an absent hint are destructive=true, idempotent=false, so
#     leaving them out would tell a host every write is destructive.
#   * `_meta.read_only`, a plain boolean for hosts that do not read annotations.
#
# THE RULE: read_only=true only when the forge-prod endpoint the tool calls
# neither BILLS (no Stripe meter, no per-call price) nor WRITES account data (no
# row created, changed or deleted, no event fired, nothing settled). Two things
# every authenticated call does are not counted as writes: the visibility
# ledger row forge-prod logs at $0.00 per call, and rate-limit counters.
# A tool that bills is read_only=false even when it persists nothing, because a
# host auto-approving it would be spending the customer's money unasked.
# Asserted per tool, through the real tools/list, by tests/test_tool_effects.py.
from mcp.types import ToolAnnotations  # noqa: E402


def _effects(read_only: bool, *, destructive: bool = False,
             idempotent: bool = False) -> dict:
    """Decorator kwargs declaring one tool's side effects."""
    if read_only:
        ann = ToolAnnotations(readOnlyHint=True)
    else:
        ann = ToolAnnotations(readOnlyHint=False, destructiveHint=destructive,
                              idempotentHint=idempotent)
    # Fresh objects per tool: nothing is shared between registrations.
    return {"annotations": ann, "meta": {"read_only": read_only}}


# ── HTTP plumbing ────────────────────────────────────────────────────────────

def _headers() -> dict:
    """Headers for ONE upstream call, carrying the identity of the caller it is
    being made for.

    This used to put `FOUNDRYNET_API_KEY` — this server's own key — on every
    upstream request, for every caller, and name no caller at all. forge-prod
    scopes every row it returns to the authenticated key's `user_id`, so every
    MCP tenant read and wrote inside ONE Forge account. `fleet_oee`,
    `shift_report`, `list_agents` and `prediction_accuracy` take no machine
    argument, so they returned that whole shared account to whoever asked,
    including a free sandbox key; `query_machine_history`, `calculate_oee`,
    `energy_consumption`, `list_guardrails` and `list_automations` returned any
    `machine_id` in it, caller-supplied. Measured in
    tests/test_tenancy_isolation.py before the fix: both tenants reached
    forge-prod as the same bearer with `caller_key_id=None`.

    Two things now ride on every request:
      * Authorization — the CALLER's own Forge API key, so forge-prod scopes
        rows to the real tenant and applies its own entitlement gate as a
        second, independent check.
      * X-Forge-Caller-Key-Id — the caller's `forge_api_keys.id`. forge-prod
        already reads this header (`api.py` `_meter_attribution`); nothing was
        ever sending it, so attribution returned
        `(None, "mcp_caller_unidentified")` and no Stripe meter event fired for
        any metered MCP call.

    `X-Forge-Origin: mcp` stays, as a true statement that this hop is a proxy.
    forge-prod only honours it for a key whose `metadata.trusted_origin`
    matches, so a customer key claiming it changes nothing there — which is
    what we want: the call is metered as the direct call it now effectively is.

    Raises `TenantContextUnavailable` when the caller cannot be named. There is
    no fallback, because the only fallback is the shared key.
    """
    bearer, caller_key_id = gating.upstream_identity()
    return {
        "Authorization": f"Bearer {bearer}",
        "Content-Type":  "application/json",
        "User-Agent":    "FoundryNet-MCP/1.0",
        "X-Forge-Origin": "mcp",
        "X-Forge-Caller-Key-Id": caller_key_id,
    }


def _shape_error(status: int, body_text: str) -> dict:
    """Forge returns either a structured {detail: …} payload or HTML on
    edge errors. Normalize both into a single shape the LLM can read."""
    try:
        import json as _json
        return {"error": f"forge_{status}", "detail": _json.loads(body_text)}
    except Exception:
        return {"error": f"forge_{status}", "detail": body_text[:500]}


RETRY_DELAY_SECONDS = 2
RETRYABLE_EXCEPTIONS = (httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError)

# Which methods may be retried after WHICH failure, and why the distinction is
# not cosmetic.
#
# The retry used to fire on ConnectError, ReadTimeout and RemoteProtocolError
# for every method. Those three failures are not equivalent:
#
#   ConnectError         — the TCP/TLS connection never came up, so the request
#                          was never delivered. Retrying is safe for anything.
#   ReadTimeout          — the request WAS delivered; only the response was
#                          lost. The kernel may already have applied it.
#   RemoteProtocolError  — ambiguous, and ambiguity resolves the same way.
#
# So a `POST /v1/settle` or `POST /v1/normalize` that read-timed-out was retried
# blindly, and a kernel that had already succeeded applied it twice: two work
# records for one action, two normalize calls on the caller's meter — and the
# meter is now the CALLER's, because this proxy presents their key upstream. A
# duplicated write and a double charge from a dropped response packet.
#
# Safe methods (no side effect by definition, RFC 9110 §9.2.1) keep the full
# retry. Everything else retries only when we can prove the request never
# arrived. There is no idempotency key on the kernel API to lean on instead;
# when there is one, this rule can be relaxed deliberately rather than by
# default.
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_NEVER_DELIVERED = (httpx.ConnectError,)

# POST paths that are DECLARED to have no effect the kernel keeps.
#
# Method alone was too blunt. Most of Forge's valuable calls are POSTs that
# compute and return — the whole TimesFM set, the anomaly and intelligence
# chains, the guardrail DRY RUN, and /v1/identify, whose own tool docstring says
# "Idempotent." Those are also the SLOWEST calls on the service (REQUEST_TIMEOUT
# defaults to 120s precisely for them), so ReadTimeout is their most likely
# failure, and withholding the retry traded a duplicate-write risk on four
# endpoints for a new failure mode on ten that were safe.
#
# This is an ALLOWLIST and it is the list that grows; the unsafe set
# (/v1/settle, /v1/verify_record, /v1/normalize, /v1/triggers/*) is the small
# stable one. A path not named here is not retried after delivery, so adding a
# mutating endpoint later inherits the safe behaviour by default.
#
# `/v1/predict_breach` is conditional: with `settle=true` it SETTLES, which is a
# write, so the body decides. A caller-supplied flag narrowing the check is the
# only direction allowed here — it can withhold a retry, never grant one.
_SAFE_POST_PATHS = frozenset({
    "/v1/predict",
    "/v1/predict_batch",
    "/v1/remaining_life",
    "/v1/fleet_health",
    "/v1/anomaly",
    "/v1/machine_intelligence",
    "/v1/guardrails/check",
    "/v1/identify",
})
_SAFE_POST_PREFIXES = ("/v1/diagnose/",)
# POSTs with an id in the MIDDLE of the path, so neither list above can name
# them. chain/verify re-verifies stored rows and writes nothing (forge-prod
# v1_machine_chain_verify), so a lost response may be asked for again. Matched
# on the WHOLE path with exactly one id segment: a lookalike is not covered.
_SAFE_POST_SHAPES = (("v1", "machines", None, "chain", "verify"),)
# Safe only when the request does not ask for a side effect, keyed on the field
# that causes one.
_CONDITIONALLY_SAFE_POSTS = {"/v1/predict_breach": "settle"}


def _post_has_no_effect(path: str, body: Optional[dict]) -> bool:
    p = "/" + (path or "").strip("/")
    if p in _SAFE_POST_PATHS:
        return True
    if any(p.startswith(x) for x in _SAFE_POST_PREFIXES):
        return True
    segs = tuple(p.strip("/").split("/"))
    for shape in _SAFE_POST_SHAPES:
        if len(segs) == len(shape) and all(
                (want is None and got) or want == got
                for want, got in zip(shape, segs)):
            return True
    flag = _CONDITIONALLY_SAFE_POSTS.get(p)
    if flag is not None:
        # Absent or falsey means no side effect. Anything else, including a
        # value we cannot read, resolves to "it might settle".
        return not bool((body or {}).get(flag))
    return False


def _may_retry(method: str, exc: BaseException, path: str = "",
               body: Optional[dict] = None) -> bool:
    """Whether this exact request may be sent a second time.

    Three inputs, in the order they settle the question:
      * the method, because a safe method has no effect to duplicate;
      * the exception, because a ConnectError proves nothing was delivered;
      * the path and body, because a POST that only computes has nothing to
        duplicate either — but only when it is declared so.
    """
    if (method or "").upper() in _IDEMPOTENT_METHODS:
        return True
    if isinstance(exc, _NEVER_DELIVERED):
        return True
    if (method or "").upper() == "POST" and _post_has_no_effect(path, body):
        return True
    return False


# ── Path parameters ──────────────────────────────────────────────────────────
# Caller-supplied ids went into upstream paths raw: f"/v1/triggers/{trigger_id}".
# httpx collapses dot segments, so delete_automation(trigger_id="../../v1/x")
# sent DELETE to /v1/x -- measured 2026-10-30 (MCP audit G1). It ran under the
# caller's own key, so it was not privilege escalation, but a tool an agent (or
# the human approving it) was told deletes an automation could act on any route
# that key reaches.
#
# Encoding alone is not enough: forge-prod's router matches on the
# percent-DECODED path, so "x%2Frestore" arrives as /v1/triggers/x/restore -- a
# different route under the same prefix. So a segment is refused, not just
# encoded, when any decoding of it holds a separator, a dot segment or a control
# character. Decoding repeats until stable, which is what catches %252e%252e.
_SEG_MAX_LEN = 256
_SEG_FORBIDDEN = ("/", "\\", "..")


def _seg_problem(value) -> Optional[str]:
    """Why `value` cannot be a path segment, or None if it can."""
    if not isinstance(value, str) or not value.strip():
        return "must be a non-empty string"
    if len(value) > _SEG_MAX_LEN:
        return f"longer than {_SEG_MAX_LEN} characters"
    v = value
    for _ in range(4):
        if any(s in v for s in _SEG_FORBIDDEN) or v in (".",):
            return "contains a path separator or dot segment"
        if any(ord(c) < 0x20 or ord(c) == 0x7f for c in v):
            return "contains a control character"
        decoded = unquote(v)
        if decoded == v:
            return None
        v = decoded
    return "is percent-encoded too many times"


def _invalid_argument(field: str, value, reason: str) -> dict:
    return {"error": "invalid_argument", "status": 400, "field": field,
            "reason": f"{field} {reason}", "received_value": str(value)[:80]}


def _seg(field: str, value) -> str:
    """`value` as ONE encoded path segment. Raises ToolError (no upstream
    request is made) when it is not a safe segment."""
    problem = _seg_problem(value)
    if problem:
        raise ToolError(json.dumps(_invalid_argument(field, value, problem)))
    return quote(value, safe="")


def _path_problem(path: str) -> Optional[str]:
    """Last check before the wire, for every upstream call. Catches a tool that
    interpolated an id without `_seg`. A path whose every segment passes
    `_seg_problem` holds no dot segment, raw or encoded, so neither httpx (which
    resolves them) nor forge-prod's decoding router can turn it into a
    different route: what is sent is the route the tool built."""
    built = path.split("?", 1)[0]
    if not built.startswith("/v1/"):
        return "upstream path is outside /v1"
    for s in built.split("/")[1:]:
        if s and _seg_problem(s) is not None:
            return "upstream path carries an unsafe segment"
    return None


async def _call_forge_raw(method: str, path: str, *,
                      body: Optional[dict] = None,
                      params: Optional[dict] = None) -> dict:
    """One HTTP call to Forge with one retry on transient transport errors.

    Always returns a dict (never raises). Callers that must inspect the
    error dict (the A2A custom routes, which relay it into their own
    JSONResponse) use this directly; MCP tool handlers use `_call_forge`,
    the wrapper below that raises ToolError on failure so the MCP wire
    layer sets isError=true. The -32602 transient failures observed in
    early Claude Desktop sessions came from upstream restarts during
    deploys; a single 2-second retry handles them without masking
    persistent issues.

    Retry policy: ConnectError / ReadTimeout / RemoteProtocolError → wait
    2s and try once more. Anything else (4xx/5xx HTTP, JSON decode
    failures, programmer errors) returns immediately with the error
    shape the LLM can read."""
    url = f"{FORGE_BASE_URL}{path}"
    problem = _path_problem(path)
    if problem:
        logger.warning(f"_call_forge_raw refused {method} {path[:120]!r}: {problem}")
        return _invalid_argument("path", path, problem)
    last_exc: Optional[BaseException] = None
    for attempt in range(2):
        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
                r = await client.request(method, url, headers=_headers(),
                                         json=body if body is not None else None,
                                         params=params)
        except RETRYABLE_EXCEPTIONS as e:
            last_exc = e
            if attempt == 0 and _may_retry(method, e, path, body):
                logger.info(f"_call_forge_raw transient {type(e).__name__} on {method} {path}, retrying in {RETRY_DELAY_SECONDS}s")
                await asyncio.sleep(RETRY_DELAY_SECONDS)
                continue
            if attempt == 0:
                # Not retried ON PURPOSE: the request may already have been
                # applied, and re-sending a write is worse than reporting the
                # failure. Say so, so the caller can decide.
                logger.info(f"_call_forge_raw {type(e).__name__} on {method} {path} "
                            f"— not retried (non-idempotent method, delivery unknown)")
                return {"error": "network",
                        "detail": f"{type(e).__name__}: {e}",
                        "attempts": 1,
                        "retry_withheld": "non_idempotent_method_delivery_unknown"}
            return {"error": "network",
                    "detail": f"{type(e).__name__}: {e}",
                    "attempts": 2}
        except httpx.HTTPError as e:
            # Non-retryable transport class — return immediately.
            return {"error": "network", "detail": f"{type(e).__name__}: {e}"}

        if r.status_code >= 400:
            return _shape_error(r.status_code, r.text)
        try:
            return r.json()
        except Exception as e:
            return {"error": "non_json_response",
                    "detail": f"{type(e).__name__}: {e}",
                    "raw":    r.text[:500]}

    # Unreachable, but type-checks: returned inside the loop on every path.
    return {"error": "unreachable", "detail": str(last_exc)}


def _raise_forge_error(result: dict) -> dict:
    """MCP error signalling (friction F-02). `_call_forge_raw` returns a dict
    carrying a truthy top-level `error` key on ANY failure — a non-2xx kernel
    response (`forge_<status>`), a transport error (`network`), a decode
    failure (`non_json_response`). Convert those into a ToolError so FastMCP
    marks the tool result `isError=true`. Without this, agent frameworks
    (Bedrock AgentCore, Strands, Claude) treat the error JSON as a successful
    result and feed it to the model as data. Success bodies from the kernel
    never carry a top-level `error` key, so this only fires on real failures.
    The structured payload is preserved as the ToolError message so the model
    still sees exactly what went wrong."""
    if isinstance(result, dict) and result.get("error"):
        raise ToolError(json.dumps(result))
    return result


async def _call_forge(method: str, path: str, *,
                      body: Optional[dict] = None,
                      params: Optional[dict] = None) -> dict:
    """Tool-facing variant of `_call_forge_raw`: identical call, but raises
    ToolError (isError=true) on any error result instead of returning it."""
    return _raise_forge_error(
        await _call_forge_raw(method, path, body=body, params=params)
    )


# Back-compat alias — old name `_request` was used in earlier file revisions.
# Bound to the raw (non-raising) variant to preserve its documented contract.
_request = _call_forge_raw


# ── Tool 1: identify_machine ─────────────────────────────────────────────────

@mcp.tool(**_effects(False, idempotent=True))
async def identify_machine(
    oem: str,
    model: str,
    serial: str,
    site: Optional[str] = None,
    metadata: Optional[dict] = None,
) -> dict:
    """Provision or retrieve a persistent identity (mint_id) for any
    industrial machine. Works for CNC machines, industrial robots, PLCs,
    additive manufacturing cells, injection molders, presses, turbines,
    pumps, compressors, conveyors — any equipment from any OEM:
    Fanuc, Siemens, Haas, DMG Mori, Mazak, Okuma, Hurco, Doosan, Makino,
    ABB, KUKA, Universal Robots, Yaskawa, Stäubli, FANUC Robotics,
    Komatsu, Caterpillar, John Deere, Trumpf, Bystronic, Amada, EMAG,
    Bosch Rexroth, Beckhoff, Rockwell Allen-Bradley.

    Returns the mint_id (universal handle, format "MINT-xxxxxx"). Idempotent
    — calling again with the same (oem, model, serial) returns the same
    mint_id with `created: false`.

    USE WHEN: a user references a specific machine by OEM/model/serial and
    you need a stable handle to attach normalized data, automations, or
    tamper-evident work records to. Always call this first when a new machine is
    introduced to the conversation, before normalize_telemetry or
    create_automation.
    """
    body: dict = {"oem": oem, "model": model, "serial": serial}
    if site is not None:     body["site"] = site
    if metadata is not None: body["metadata"] = metadata
    return await _call_forge("POST", "/v1/identify", body=body)


# ── Tool 2: normalize_telemetry ──────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def normalize_telemetry(
    data: dict,
    machine_id: Optional[str] = None,
    oem: Optional[str] = None,
    model: Optional[str] = None,
    serial: Optional[str] = None,
    site: Optional[str] = None,
) -> dict:
    """Give your agent a semantic understanding of machine data from any OEM:
    translate raw vendor telemetry into one universal canonical schema (FCS,
    FoundryNet Canonical Schema) so the agent can reason across vendors it has
    never seen before.
    Maps vendor-specific column names like "Spindle_Speed", "servo_load_x",
    "CoolantTemp", "FeedRateOverride" into standard fields like
    spindle_speed_rpm, axes.x_load_pct, sensor_readings.coolant_temp,
    feed_override_pct.

    Accepts a `data` dict of {raw_field: value}. If `machine_id` (mint_id
    or internal_id) is omitted but oem+model+serial are provided, silently
    auto-provisions the machine identity (same effect as calling
    identify_machine first).

    Each call:
      - Returns canonical_data + a per-field mapping_id (use mapping_id
        with /v1/feedback/{mapping_id}/correct if a mapping is wrong)
      - Writes a row to forge_normalized_history (visible via
        query_machine_history)
      - Evaluates active triggers; the response includes a `triggers_fired`
        array if any condition matched. The actual webhooks fire async, so
        the array tells you what was triggered without blocking on remote
        latency.

    USE WHEN: you have raw machine data — a CSV row, a sensor reading, an
    MES export, an alarm log line — and need to either (a) understand it
    semantically using canonical field names, (b) feed an automation that
    watches canonical fields, or (c) build up history for the machine.
    """
    body: dict = {"data": data}
    if machine_id is not None: body["machine_id"] = machine_id
    if oem is not None:        body["oem"] = oem
    if model is not None:      body["model"] = model
    if serial is not None:     body["serial"] = serial
    if site is not None:       body["site"] = site
    return await _call_forge("POST", "/v1/normalize", body=body)


# ── Tool 3: query_machine_history ────────────────────────────────────────────

@mcp.tool(**_effects(True))
async def query_machine_history(
    mint_id: str,
    from_dt: Optional[str] = None,
    to_dt: Optional[str] = None,
    fields: Optional[str] = None,
    limit: int = 100,
    summary: bool = False,
) -> dict:
    """Retrieve operational history for an identified machine. Each row is
    one /v1/normalize call's canonical output (FCS field → value).

    Query options:
      from_dt, to_dt   ISO-8601 timestamps to bound the time range
      fields           comma-separated FCS field names to project; omit for
                       full canonical_data
      limit            max rows (1–1000, default 100)
      summary          true → returns aggregate stats only (row_count,
                       time range, avg coverage_pct, fields_covered set)
                       without the raw rows. Always cheap.

    USE WHEN: your agent needs to reason over how a machine has been running,
    surface utilization or throughput or health trends, find patterns in
    alarms or operational state, compare periods ("how was today vs
    yesterday"), or discover what data is even available for a machine. Prefer
    `summary=true` first to orient on volume + which fields are present,
    then drill in with field projection on a smaller time window.
    """
    params: dict = {"limit": limit, "summary": str(summary).lower()}
    if from_dt is not None: params["from"] = from_dt
    if to_dt is not None:   params["to"]   = to_dt
    if fields is not None:  params["fields"] = fields
    return await _call_forge("GET", f"/v1/history/{_seg('mint_id', mint_id)}", params=params)


# ── Tool 4: create_automation ────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def create_automation(
    mint_id: str,
    instruction: str,
) -> dict:
    """Let your agent wire machine telemetry to any business system in plain
    English — ERP, CMMS, MES, Slack, Teams, email, Zapier, n8n — via webhooks
    already registered as tools on the Forge service. The agent describes the
    condition and the action; Forge parses it into a structured trigger.

    Examples of `instruction`:
      "Alert maintenance Slack when spindle load exceeds 90 percent."
      "Create a Fiix work order when coolant temperature stays above 35°C
       for five minutes."
      "Notify the supervisor when part_count hits 500."
      "When the maintenance_type changes to CORRECTIVE, post to the ops
       channel."

    Returns a `parsed_trigger` JSON for HUMAN review — DOES NOT
    auto-activate. The caller (you, with user confirmation) must
    explicitly POST the parsed_trigger to /v1/triggers on the Forge API
    to actually create it. The response includes
    `confirmation_required: true` and may include `notes` if the parser
    had to make a fuzzy match (e.g. resolved an ambiguous field name to
    its closest canonical match).

    USE WHEN: a user wants to set up monitoring, alerts, or automations
    for machine state transitions. Always show the parsed_trigger to the
    user verbatim and ask "Confirm to activate?" before they activate it.
    """
    # The MCP tool exposes `mint_id` as the parameter name (consistent with
    # the rest of the v1 surface), but /v1/triggers/natural's body schema
    # uses `machine_id` (which accepts mint_id OR internal_id) — map here.
    return await _call_forge(
        "POST", "/v1/triggers/natural",
        body={"machine_id": mint_id, "instruction": instruction},
    )


# ── Tool 5: activate_automation ──────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def activate_automation(
    machine_id: str,
    name: str,
    condition: dict,
    actions: list,
    enabled: bool = True,
) -> dict:
    """Activate a parsed automation trigger on a machine. Call this AFTER
    create_automation returns a parsed_trigger and the user explicitly
    confirms they want to arm it.

    Creates a live trigger that monitors the machine's normalized telemetry
    and fires the listed actions when the condition matches. Each action
    references a registered tool by tool_id; on fire, the tool's webhook
    is POSTed with {{variable}} interpolation against the canonical data
    context (mint_id, oem, model, serial, site, field, value, threshold,
    plus every canonical field on the matched record).

    Inputs:
      machine_id  mint_id ("MINT-…") or internal_id; resolved to canonical mint_id
      name        short human label, ≤ 80 chars (e.g. "high spindle load")
      condition   simple {field, op, value|threshold} OR compound {all: [...]}
                  ops: >, <, >=, <=, ==, !=
      actions     list of {tool_id, payload_overrides?, headers_overrides?}
      enabled     defaults to true; pass false to create the trigger paused

    Returns the persisted trigger row including `id` (use it later to
    pause/edit/delete via the Forge API). Once active, the trigger fires
    on every subsequent normalize_telemetry call where the condition
    matches — no further activation needed.

    USE WHEN: the user has reviewed the parsed_trigger from
    create_automation and said something like "yes, activate it" /
    "go ahead" / "arm it." Never call this tool without explicit
    confirmation — it changes machine behavior in a way the user can
    feel (real Slack messages, real ERP work orders).
    """
    return await _call_forge(
        "POST", "/v1/triggers",
        body={
            "machine_id": machine_id,
            "name":       name,
            "condition":  condition,
            "actions":    actions,
            "enabled":    enabled,
        },
    )


# ── Tool 6: list_automations ─────────────────────────────────────────────────

@mcp.tool(**_effects(True))
async def list_automations(machine_id: str) -> dict:
    """List all active automations / triggers configured for one machine.

    Returns each trigger with: id, name, condition (field/op/value or
    compound `all`), actions (each resolved to its tool name + url +
    method), enabled state, fire_count, last_fired_at, last_error.

    USE WHEN: the user asks "what automations do I have on this machine"
    / "show me my triggers" / "what alerts am I getting" / "what's
    monitoring this machine right now". Always pass the machine's
    mint_id (or internal_id — both resolve)."""
    return await _call_forge("GET", "/v1/triggers", params={"machine_id": machine_id})


# ── Guardrails (read-only for agents) ────────────────────────────────────────
# Guardrails are the BLOCKING counterpart to automations: an automation alerts
# a human, a guardrail rejects the action outright and cannot be overridden by
# an agent. Both tools here are READ-ONLY on purpose — creating, modifying, or
# disabling a guardrail requires a human dashboard session, and the kernel
# returns 403 to any API key that tries. Surfacing the boundaries to agents is
# deliberate: an agent that can see the limits can stay inside them.

@mcp.tool(**_effects(True))
async def list_guardrails(machine_id: str) -> dict:
    """List the hard safety guardrails configured on one machine.

    Returns each guardrail with: id, name, the plain-English instruction it
    was created from, its structured condition, scope, and enabled state.

    Guardrails are NOT automations. An automation fires an alert and a human
    decides; a guardrail blocks the action and nothing decides. You cannot
    create, edit, disable, or override a guardrail through this MCP server —
    that requires a human administrator. Attempting a write returns 403.

    USE WHEN: before proposing or activating anything on a machine — "what
    are the limits on this machine", "what am I not allowed to do here",
    "why was my automation rejected". Reading this first is cheaper than
    being rejected: pair it with check_guardrail to test a specific value."""
    return await _call_forge("GET", "/v1/guardrails",
                             params={"machine_id": machine_id})


@mcp.tool(**_effects(True))
async def check_guardrail(machine_id: str, proposed: dict,
                          agent_id: Optional[str] = None) -> dict:
    """Test whether a proposed action would be blocked, WITHOUT attempting it.

    `proposed` is a dict of canonical field -> value you are considering, e.g.
    {"spindle_speed_rpm": 13000}.

    TWO LAYERS ANSWER, AND ONLY ONE OF THEM ALWAYS EXISTS.

      1. Registry-wide PHYSICAL BOUNDS. Always checked, nothing to configure.
         These are possibility envelopes for the canonical field, not limits for
         your machine: spindle_speed_rpm is declared [-50000, 50000] for every
         machine in the fleet.
      2. Per-machine GUARDRAILS written by an engineer. These carry the real
         operating limits — and they are OPT-IN. A machine nobody has authored
         rules for has NONE, and `list_guardrails` returns {"count": 0}.

    So on a freshly provisioned machine:

      check_guardrail(mid, {"spindle_speed_rpm": 13000})
        -> {"would_block": false, "guardrail": null, "reason": null,
            "violations": [], "guardrails_evaluated": 0,
            "declared_bounds": {"spindle_speed_rpm": [-50000.0, 50000.0]},
            "physical_bounds_checked": true}

    `would_block: false` with `guardrails_evaluated: 0` does NOT mean 13000 rpm
    is safe for that spindle — it means nobody has told Forge what the spindle's
    limit is, and 13000 is not physically impossible. DO NOT read it as
    permission. Check `guardrails_evaluated`; if it is 0, say so to the user
    rather than acting on the absence of a rule.

    Once a rule exists the shape is what you would expect:

      -> {"would_block": true, "guardrail": "Spindle overspeed protection",
          "reason": "spindle_speed_rpm 13000 > limit 12000", "violations": [...]}

    A field that resolves to no canonical at all is REFUSED, not passed:
    `unresolvable_fields` is returned and the action is blocked, because an
    unplaceable field cannot be range-checked.

    This is a dry run: it writes nothing and is not recorded as a blocked
    attempt. Call it BEFORE acting so you can self-correct to a safe value
    instead of being rejected. If would_block is true, do not retry the same
    value — adjust to satisfy the stated limit, or tell the user that a human
    administrator must change the guardrail.

    USE WHEN: you are about to recommend or set a value on a machine and want
    to confirm it is inside the safe envelope — and to find out whether an
    envelope has been declared at all."""
    body: dict = {"machine_id": machine_id, "proposed": proposed}
    if agent_id:
        body["agent_id"] = agent_id
    return await _call_forge("POST", "/v1/guardrails/check", body=body)


# ── Tool 7: disable_automation ───────────────────────────────────────────────

@mcp.tool(**_effects(False, idempotent=True))
async def disable_automation(trigger_id: str) -> dict:
    """Pause an automation trigger without deleting it. The trigger stops
    evaluating against incoming /v1/normalize calls but its configuration
    (condition, actions, history) is preserved. Re-enable later by
    PATCHing /v1/triggers/{id} with `{"enabled": true}` (or by asking
    the user to confirm and creating a follow-up tool for resume).

    USE WHEN: the user wants to TEMPORARILY stop an automation — e.g.
    "pause the high-spindle alert during planned maintenance," "stop
    that alarm for now, I'll re-enable it tomorrow." Distinct from
    delete_automation, which is permanent."""
    return await _call_forge("PATCH", f"/v1/triggers/{_seg('trigger_id', trigger_id)}",
                             body={"enabled": False})


# ── Tool 8: delete_automation ────────────────────────────────────────────────

@mcp.tool(**_effects(False, destructive=True, idempotent=True))
async def delete_automation(trigger_id: str) -> dict:
    """Soft-deletes the trigger (recoverable for 30 days via
    restore_automation). The trigger immediately stops evaluating against
    /v1/normalize calls and is hidden from list_automations, but the row
    persists with deleted_at set so an accidental delete can be undone.
    Use restore_automation to undo. For permanent deletion, the API
    supports ?permanent=true.

    Past forge_trigger_executions rows for this trigger remain in either
    case (audit trail).

    USE WHEN: the user wants to remove an automation they no longer need —
    "delete the coolant alert," "remove that trigger." Safer than hard
    delete because misclicks are recoverable; tell the user about
    restore_automation if they later change their mind."""
    return await _call_forge("DELETE", f"/v1/triggers/{_seg('trigger_id', trigger_id)}")


# ── Tool 9: query_webhook_history ────────────────────────────────────────────

@mcp.tool(**_effects(True))
async def query_webhook_history(trigger_id: str, limit: int = 10) -> dict:
    """Show webhook delivery history for a trigger — HTTP status codes,
    response times, retry counts, errors. Use to verify webhooks are
    actually delivering.

    Returns up to `limit` most-recent execution rows (default 10, max 200),
    each with: fired_at, http_status, attempt_count, response_time_ms,
    error (if any), tool_name, target_url, and the settlement reference
    (settled_tx) once the row has been rolled up via batch settle.

    USE WHEN: a user asks "did the alert actually go out?" / "why didn't
    Slack get pinged?" / "is the trigger working?" / "show me the last
    few fires." Soft-deleted triggers can still be queried — useful for
    forensic audits after a misclick + restore."""
    return await _call_forge("GET", f"/v1/triggers/{_seg('trigger_id', trigger_id)}/executions",
                             params={"limit": limit})


# ── Tool 10: restore_automation ──────────────────────────────────────────────

@mcp.tool(**_effects(False, idempotent=True))
async def restore_automation(trigger_id: str) -> dict:
    """Restore a previously soft-deleted automation trigger within its 30-day
    recovery window. Re-enables the trigger so it evaluates against
    incoming /v1/normalize calls again.

    Returns the restored trigger row plus `restored: true` and the
    `restored_at` timestamp. 410 (Gone) if the trigger was deleted more
    than 30 days ago and is past the restorable window. 409 if the
    trigger isn't actually deleted.

    USE WHEN: a user accidentally deleted a trigger and wants it back.
    Also useful as the "undo" half of a "delete then change my mind"
    flow — pair with disable_automation when the user wants to pause
    rather than delete in the first place."""
    return await _call_forge("PATCH", f"/v1/triggers/{_seg('trigger_id', trigger_id)}/restore")


# ── Tool 11: verify_record (backward-compat alias: verify_on_chain) ──────────

@mcp.tool(**_effects(False))
async def verify_record(
    mint_id: Optional[str] = None,
    payload: Optional[dict] = None,
    batch: bool = False,
    on_chain: bool = False,
) -> dict:
    """Create a tamper-evident, independently verifiable record of work. The
    record is hash-chained so anyone can confirm it has not been altered.
    Two modes:

    BATCH MODE (`batch=true`, requires `mint_id`):
      Collects every unsettled event for that machine — normalize calls,
      trigger fires, webhook executions — since the last batch. Computes
      a Merkle root of their event hashes and records that single root as
      one verifiable settlement. ONE settlement proves dozens to thousands
      of events. Returns: merkle_root, event_count, event_types breakdown,
      tx_signature, verify_url. Cost-efficient — call this
      once an hour or once a shift per machine, not per event.

    SINGLE-PAYLOAD MODE (`batch=false`, requires `payload`):
      Hashes an arbitrary JSON `payload` deterministically (sorted keys,
      no whitespace) and records the hash. Returns: record_ref,
      payload_hash. Use for one-off proofs — inspection records, completed
      work orders, agent-to-agent handoffs — where you want an independent
      timestamp you can cite later.

      Off-chain by DEFAULT (`on_chain=false`): the record is a reversible
      database row, so it can be deleted, and creating one has no
      settlement cost. This is the right mode for ordinary agent work
      records. Pass `on_chain=true` to settle it permanently instead, which
      returns a tx_signature and verify_url and CANNOT be undone.

    USE WHEN: a user wants tamper-proof evidence — a completed work batch,
    proof a maintenance window happened, a hash-verified quality report,
    rolling up a day's machine activity into a single verifiable work
    record. ALWAYS include the `verify_url` in your reply so the user can
    independently verify the record.
    """
    if batch:
        if not mint_id:
            raise ToolError(json.dumps({"error": "bad_request",
                    "detail": "batch=true requires mint_id"}))
        return await _call_forge("POST", "/v1/settle",
                              body={"mint_id": mint_id},
                              params={"batch": "true"})
    if payload is None:
        raise ToolError(json.dumps({"error": "bad_request",
                "detail": "batch=false requires `payload` (any JSON object)"}))
    if on_chain:
        # Explicit opt-in: permanent settlement, returns tx_signature.
        return await _call_forge("POST", "/v1/settle", body=payload)
    # Default: off-chain, reversible proof-of-existence. An agent recording a
    # routine handoff should not be silently committing to an irreversible
    # settlement — that has to be asked for.
    return await _call_forge("POST", "/v1/verify_record",
                             body={"payload": payload, "machine_id": mint_id})


# Retired MCP tool (2026-07-10): no longer decorated with @mcp.tool, so it is
# absent from tools/list and cannot be called over the wire, so it is not
# counted in the public tools_count. Kept as a plain
# internal function only so any in-process reference still routes to
# verify_record. All new callers must use verify_record.
async def verify_on_chain(
    mint_id: Optional[str] = None,
    payload: Optional[dict] = None,
    batch: bool = False,
) -> dict:
    """Retired alias for verify_record (no longer exposed as an MCP tool).

    Its name promised on-chain settlement, so it keeps that behaviour rather
    than inheriting verify_record's new off-chain default."""
    return await verify_record(mint_id=mint_id, payload=payload, batch=batch,
                               on_chain=True)


# ── Tool 12: fire_sandbox — FREE-tier demo of the full action loop ────────
# Gating: FREE in gating.FREE_TOOLS, capped at 10 lifetime fires per fnet_
# key via gating.SANDBOX_FIRE_CAP. Demonstrates the watch→fire→settle loop
# end-to-end without any real machine onboarding or paid tier — the
# developer types a condition + a target message, the MCP server POSTs to
# its own /sandbox/echo endpoint (so there's a real HTTP round-trip with a
# real response body), hashes the result, and records a verifiable
# attestation of that hash. Returns the echo response, the tx_signature, and
# a verify_url so the dev can see the attestation receipt themselves.

@mcp.tool(**_effects(False))
async def fire_sandbox(
    condition_text: str,
    message: str = "Spindle load crossed 85%. Sandbox demo fire.",
) -> dict:
    """Demo the full Forge watch→fire→settle loop against a built-in sandbox
    endpoint. Free tier; no machine onboarding required.

    The MCP server POSTs `{message, condition: condition_text, ts}` to its
    own /sandbox/echo route — a real HTTP round-trip with a real response
    body — then hashes the response and records a tamper-evident, verifiable
    work record of it. Returns the echo body, the tx_signature, and a verify_url.

    USE WHEN: a developer is evaluating Forge and wants to feel the full
    loop (a webhook actually fires, a real settlement actually records, the
    verification link actually resolves) without onboarding any machines or
    paying for the Pro tier. 10 fires lifetime per API key.

    Args:
        condition_text: A plain-English description of the condition the
            sandbox is simulating, e.g. "Spindle load crossed 85%".
        message: The payload text the sandbox webhook receives. Defaults
            to a representative example.
    """
    import hashlib, json as _json
    import datetime as _dt
    sandbox_url = "https://mcp.foundrynet.io/sandbox/echo"
    payload = {
        "condition": condition_text,
        "message":   message,
        "ts":        _dt.datetime.now(_dt.timezone.utc).isoformat(),
    }
    # Build the payload deterministically so the hash is reproducible.
    payload_json = _json.dumps(payload, sort_keys=True, separators=(",", ":"))

    # 1) Fire the sandbox webhook — real HTTP, real response.
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            wr = await client.post(sandbox_url, content=payload_json,
                                   headers={"Content-Type": "application/json"})
        echo_status = wr.status_code
        echo_body = wr.text
    except Exception as e:
        raise ToolError(json.dumps({"error": "sandbox_webhook_failed",
                "detail": f"{type(e).__name__}: {e}"}))

    # 2) Hash the action+inputs+outputs deterministically.
    canonical = _json.dumps(
        {"action": "sandbox_fire", "inputs": payload,
         "outputs": {"status": echo_status, "body": echo_body[:500]}},
        sort_keys=True, separators=(",", ":"),
    )
    payload_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    # 3) Settle via /v1/settle (single-payload mode).
    settle = await _call_forge("POST", "/v1/settle",
                               body={"payload_hash": payload_hash,
                                     "action": "sandbox_fire"})
    return {
        "sandbox_echo": {"status": echo_status, "body_preview": echo_body[:240]},
        "payload_hash": payload_hash,
        "tx_signature": settle.get("tx_signature"),
        "verify_url":   settle.get("verify_url"),
        "note": (
            "Demo loop verified — the verify_url is a real tamper-evident work record. "
            "Lifetime cap 10/key. Upgrade for unlimited + real-machine "
            "automations at https://forge.foundrynet.io/pricing"
        ),
    }


# ── Tool 13: correct_mapping ─────────────────────────────────────────────────

def _feedback_mapping_id(source_field: str, oem_hint: Optional[str]) -> str:
    """Replicate forge-prod `_mapping_id` so a correction can be filed even when
    the caller didn't retain the mapping_id from normalize_telemetry. Must stay
    byte-identical to api.py:_mapping_id (sha256 of 'field|oem', lowered)."""
    import hashlib
    key = f"{(source_field or '').strip().lower()}|{(oem_hint or '').strip().lower()}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


@mcp.tool(**_effects(False))
async def correct_mapping(
    source_field: str,
    confirmed_canonical: str,
    original_canonical: str,
    oem: Optional[str] = None,
    mapping_id: Optional[str] = None,
    sample_value: Optional[str] = None,
    confidence: Optional[float] = None,
) -> dict:
    """Teach Forge the RIGHT canonical field for a source column that
    normalize_telemetry mapped wrong (or abstained on). Each correction is
    recorded as a corpus-improvement signal the retrainer uses to fix the
    mapping for everyone — so every agent interaction makes normalization better.

    USE WHEN: you or the user can see normalize_telemetry returned the wrong
    canonical for a field (e.g. it mapped an oil-pressure column to a tire-
    pressure field), or it abstained on a field whose meaning you know.

    - source_field: the raw column name exactly as it appeared in your data.
    - confirmed_canonical: the canonical field it SHOULD map to.
    - original_canonical: what normalize_telemetry actually returned (pass the
      `canonical` from that field's entry; use "abstained" if it abstained).
    - oem: the OEM you passed to normalize_telemetry (improves aggregation).
    - mapping_id: optional — the `mapping_id` from the normalize_telemetry field
      entry. If omitted it is derived deterministically from (source_field, oem).

    Returns {ok, feedback_id, action:"correct"}. Corrections feed an offline
    retrain (they don't hot-patch the live corpus), so noisy feedback can't
    poison other users' mappings.
    """
    mid = mapping_id or _feedback_mapping_id(source_field, oem)
    body: dict = {
        "source_field":        source_field,
        "original_canonical":  original_canonical or "abstained",
        "confirmed_canonical": confirmed_canonical,
    }
    if oem is not None:          body["oem_hint"] = oem
    if sample_value is not None: body["sample_value"] = sample_value
    if confidence is not None:   body["confidence"] = confidence
    return await _call_forge("POST", f"/v1/feedback/{_seg('mapping_id', mid)}/correct", body=body)


# ── Tool 14: get_coverage ────────────────────────────────────────────────────

@mcp.tool(**_effects(True))
async def get_coverage(oem: Optional[str] = None) -> dict:
    """Ask Forge what it can normalize BEFORE you try.

    Returns, straight from the kernel so this description cannot go stale:

      vertical_oems                   every OEM string that routes to a
                                      vertical, grouped by the vertical it
                                      actually resolves to
      verticals_without_oem_routing   verticals that ship vendor packs but have
                                      no OEM string to pass, so the
                                      cross-vertical gate cannot engage for them
      canonical_families              the canonical-field families and the field
                                      list per family
      canonical_field_count           fields in the registry
      vertical_packs                  packs loaded, mappings, and every vertical

    READ THE RESPONSE, DO NOT TRUST A LIST IN THIS DESCRIPTION. This docstring
    used to name "CNC / robot / vehicle / AMR" as the recognized verticals —
    four of twenty. An agent that believed it would have concluded Forge does
    not handle solar, energy, geothermal, water, mining, pharma, HVAC or data
    centre assets, all of which ship packs, and the energy vertical is fully
    gated with 30+ working OEM strings.

    Optionally pass an `oem` to resolve it: the reply gives `vertical` and
    whether `vertical_gate` is active. Unknown OEMs still normalize (the gate
    disables itself), so absence is a soft signal, not a hard block — but it is
    not a free one: with no gate, candidate canonicals from every other vertical
    compete on cosine alone, which is how a geothermal brine inlet temperature
    reached for `vehicle.air_inlet_temp`.

    USE WHEN: starting a new integration, or deciding whether to call
    normalize_telemetry — confirm the machine's OEM resolves and your fields
    are in coverage.
    """
    params = {"oem": oem} if oem else None
    return await _call_forge("GET", "/v1/coverage", params=params)


# ── Tool 15: predict ─────────────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def predict(
    time_series: list[float],
    canonical_field: Optional[str] = None,
    horizon: int = 24,
    frequency: Optional[int] = None,
) -> dict:
    """Forecast the next `horizon` readings of a canonical telemetry series using
    TimesFM (Google's time-series foundation model). Returns a point forecast
    plus quantile uncertainty bands (q0.1 … q0.9) — no per-machine training
    required. The kernel already normalizes raw OEM telemetry into canonical FCS
    fields; this predicts where a field is headed next.

    Args:
      time_series      historical canonical values, oldest→newest (≥16 recommended)
      canonical_field  the FCS field the series represents (e.g. "spindle_load_pct"),
                       carried through for labeling/provenance
      horizon          number of steps to predict (1–256, default 24)
      frequency        accepted for forward-compat; TimesFM 2.5 auto-detects cadence

    USE WHEN: a user wants to know where a metric is trending — "what will spindle
    load look like over the next 2 hours", "project coolant temperature", "forecast
    throughput". For threshold/failure questions use predict_breach or
    remaining_life instead. PREMIUM (Pro tier) — runs ML inference; $3.00 per
    action.
    """
    body: dict = {"time_series": time_series, "horizon": horizon}
    if canonical_field is not None: body["canonical_field"] = canonical_field
    if frequency is not None:       body["frequency"] = frequency
    return await _call_forge("POST", "/v1/predict", body=body)


# ── Tool 16: predict_breach ──────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def predict_breach(
    time_series: list[float],
    threshold: float,
    canonical_field: Optional[str] = None,
    direction: str = "above",
    horizon: int = 96,
    mint_id: Optional[str] = None,
    settle: bool = False,
) -> dict:
    """Predict whether — and when — a canonical series will cross a threshold.
    This is the parametric-insurance primitive: it answers "will this machine's
    <field> exceed <threshold> within the forecast window, and how soon?".

    Returns will_breach, estimated_steps_to_breach, a confidence, and a
    quantile-derived breach_window {earliest, latest}. Every result carries a
    deterministic data_hash so the prediction is cryptographically provable. Pass
    a caller-owned `mint_id` to write an audit event tying the prediction to a
    specific machine; add `settle=true` to record it as a verifiable settlement
    for an insurance-grade, tamper-evident record.

    Args:
      time_series      historical canonical values, oldest→newest (≥16 recommended)
      threshold        the value to test for a crossing (e.g. 95.0 for 95% load)
      canonical_field  FCS field the series represents (e.g. "spindle_load_pct")
      direction        "above" (default) or "below" — which side is the breach
      horizon          steps to look ahead (1–256, default 96)
      mint_id          caller-owned machine to record provenance to (optional)
      settle           if true and mint_id is owned, record a verifiable settlement (costs a fee)

    USE WHEN: a user asks if/when a limit will be hit — "will spindle load breach
    95% this shift", "is coolant temp going to exceed 35°C", "alert me before
    pressure drops below 2 bar". PREMIUM (Pro tier), $3.00 per action.
    """
    body: dict = {"time_series": time_series, "threshold": threshold,
                  "direction": direction, "horizon": horizon, "settle": settle}
    if canonical_field is not None: body["canonical_field"] = canonical_field
    if mint_id is not None:         body["mint_id"] = mint_id
    return await _call_forge("POST", "/v1/predict_breach", body=body)


# ── Tool 17: remaining_life ──────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def remaining_life(
    time_series: list[float],
    failure_threshold: float,
    canonical_field: Optional[str] = None,
    direction: str = "above",
    horizon: int = 96,
    mint_id: Optional[str] = None,
    settle: bool = False,
) -> dict:
    """Estimate a machine's remaining useful life before a failure threshold is
    crossed, with a maintenance recommendation. A maintenance-planning reframing
    of predict_breach: same TimesFM forecast, expressed as time-to-failure.

    Returns remaining_steps (None if no failure forecast), remaining_useful_life_pct
    (headroom to the threshold), failure_predicted, failure_window, a trend, and a
    recommendation — one of immediate_maintenance / schedule_maintenance / monitor
    / healthy. Same provenance + optional verifiable settlement as predict_breach.

    Args:
      time_series        historical canonical values, oldest→newest (≥16 recommended)
      failure_threshold  the value whose crossing constitutes failure
      canonical_field    FCS field the series represents (e.g. "bearing_vibration_mm_s")
      direction          "above" (default) or "below" — failure side
      horizon            steps to look ahead (1–256, default 96)
      mint_id / settle   optional provenance / verifiable settlement (see predict_breach)

    USE WHEN: a user asks about maintenance timing or equipment health runway —
    "how long until this bearing needs service", "remaining life on the spindle",
    "should I schedule maintenance now". PREMIUM (Pro tier), $3.00 per action.
    """
    body: dict = {"time_series": time_series, "failure_threshold": failure_threshold,
                  "direction": direction, "horizon": horizon, "settle": settle}
    if canonical_field is not None: body["canonical_field"] = canonical_field
    if mint_id is not None:         body["mint_id"] = mint_id
    return await _call_forge("POST", "/v1/remaining_life", body=body)


# ── Tool 18: predict_batch ───────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def predict_batch(machines: list[dict]) -> dict:
    """Predict for an entire FLEET in one call instead of one request per machine.
    A 200-machine factory shouldn't make 200 round-trips — pass them all here and
    get back a scored fleet overview plus per-machine predictions.

    Args:
      machines  list (≤100) of objects, each:
                  { id, canonical_field?, values:[...], threshold?, direction? }
                Supply a `threshold` to get a breach prediction for that machine;
                omit it to get a plain forecast. Per-machine validation errors are
                returned inline — one bad machine never fails the whole batch.

    Returns a fleet_summary (total/analyzed/at_risk, fleet_health_score 0–100,
    fleet_risk_level, a top-5 priority_maintenance queue) and the per-machine
    results, plus an attestation hash over the fleet summary.

    USE WHEN: a user wants fleet-wide foresight — "score all my CNCs", "which
    machines are about to breach", "rank my fleet by maintenance urgency".
    PREMIUM (Pro tier) — $3.00 per call, one action
    whatever the batch size.
    """
    return await _call_forge("POST", "/v1/predict_batch", body={"machines": machines})


# ── Tool 19: fleet_health ────────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def fleet_health(machines: list[dict]) -> dict:
    """Roll a fleet of machine predictions up into a single health dashboard: a
    fleet health score, a critical/elevated/moderate/healthy risk distribution,
    per-canonical-field risk rollups, and a maintenance priority queue with a
    plain-English recommendation.

    Args:
      machines  same shape as predict_batch — list (≤100) of
                { id, canonical_field?, values:[...], threshold?, direction? }.
                Machines with a `threshold` are bucketed by steps-to-breach
                (critical <6, elevated <24, moderate otherwise); the rest count
                as healthy.

    USE WHEN: your agent needs to concentrate on where fleet risk is — "how
    healthy is my fleet", "give me the maintenance queue", "where's my risk
    concentrated". For raw per-machine numbers use predict_batch. PREMIUM (Pro
    tier) — $7.50 per assessment.
    """
    return await _call_forge("POST", "/v1/fleet_health", body={"machines": machines})


# ── Tool 20: detect_anomalies ────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def detect_anomalies(
    values: list[float],
    canonical_field: Optional[str] = None,
    sensitivity: float = 2.0,
) -> dict:
    """Flag anomalies in a time series WITHOUT running a full forecast — z-score +
    IQR outlier detection plus trend and rate-of-change (accelerating/steady/
    decelerating). No TimesFM inference, so it's faster and cheaper than predict
    and works on short series (≥4 points). Cross-references the canonical field's
    known/derived normal range when one is available.

    Args:
      values           the series to scan (≥4 points)
      canonical_field  FCS field the series represents (enables normal-range context)
      sensitivity      z-score threshold (default 2.0 ≈ 95%); higher = fewer flags

    Returns anomaly_count, per-anomaly detail (index, value, z_score, deviation,
    severity: critical/warning/minor), summary statistics, and an attestation hash.

    USE WHEN: real-time monitoring or a spot check — "is this reading abnormal",
    "any outliers in the last hour", "flag spikes in vibration". For 'where is it
    headed' use predict; for 'will it cross X' use predict_breach. Pro tier:
    a billed analysis tool (no per-call price is published for it yet).
    """
    body: dict = {"values": values, "sensitivity": sensitivity}
    if canonical_field is not None:
        body["canonical_field"] = canonical_field
    return await _call_forge("POST", "/v1/anomaly", body=body)


# ── Tool 21: machine_intelligence ────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def machine_intelligence(
    machine_id: str,
    telemetry: dict,
    oem: Optional[str] = None,
    thresholds: Optional[dict] = None,
) -> dict:
    """Complete machine intelligence from raw telemetry in ONE call: normalize the
    field names (when `oem` is given), detect anomalies on every field, forecast
    and predict threshold breaches where there's enough history, compute an overall
    health score + letter grade (A–F), and assemble a maintenance queue — all
    attested. This is the full stack: normalize → anomaly → forecast → breach
    → score → recommend, behind a single endpoint and a single payment.

    Args:
      machine_id  identifier for the machine being analyzed
      telemetry   { field_name: [values], ... } — one series per field
      oem         OEM hint (e.g. "Fanuc", "Siemens") — enables field-name
                  normalization to canonical FCS fields; omit to treat field
                  names as already canonical
      thresholds  optional { field_or_canonical: threshold } — any field with a
                  threshold also gets a breach prediction that feeds the health
                  score and maintenance queue

    Returns per-field analysis (canonical_field, anomalies, frequency, forecast,
    breach_prediction), an overall_health_score (0–100) + health_grade, an
    anomaly_summary, a sorted maintenance_queue, and an attestation hash.

    USE WHEN: a user hands you a machine's raw telemetry and wants everything —
    "analyze this machine", "full health report", "what's wrong and what's coming".
    PREMIUM (Pro tier: needs a predict-entitled key) — no metered charge
    today.
    """
    body: dict = {"machine_id": machine_id, "telemetry": telemetry}
    if oem is not None:        body["oem"] = oem
    if thresholds is not None: body["thresholds"] = thresholds
    return await _call_forge("POST", "/v1/machine_intelligence", body=body)


# ── Tool 22: prediction_accuracy ─────────────────────────────────────────────

@mcp.tool(**_effects(True))
async def prediction_accuracy() -> dict:
    """Report how well the kernel's predictions have matched reality: total and
    evaluated prediction counts, breach-prediction accuracy %, forecast mean
    absolute error, and accuracy broken down by canonical field.

    FREE — this is a trust signal. Check it BEFORE deciding to pay for a
    prediction: "87% breach accuracy across 500 predictions" is the best evidence
    that the paid forecast is worth buying. Accuracy improves over time as more
    predictions are tracked and verified against actuals (each is logged with a
    tamper-evident hash).

    USE WHEN: a user (or you, on their behalf) wants to gauge how much to trust the
    forecasts before spending on predict / predict_breach / machine_intelligence.
    """
    return await _call_forge("GET", "/v1/prediction_accuracy")


# ── Operations capabilities: OEE, energy, shift reports, diagnostics ─────────
# These proxy the REST capabilities that already run on forge-prod
# (capabilities.py). They are the stickiest daily-operations surface, so they
# belong on the MCP gateway too, not just REST.

@mcp.tool(**_effects(True))
async def calculate_oee(machine_id: str, period: str = "shift") -> dict:
    """Overall Equipment Effectiveness (OEE = Availability × Performance ×
    Quality) for one machine over a period, computed from telemetry the kernel
    already collects. Returns the three-factor breakdown, a letter grade, and an
    honest `available:false` with a reason when there isn't enough data.

    Args:
      machine_id  the machine's id (e.g. "DEMO-FANUC-01")
      period      "shift" (default), "day", or "week"

    USE WHEN: your agent needs to report how a machine is performing, locate
    where the losses are, or produce a single number for a line. FREE — OEE is
    the metric that embeds Forge in daily operations.
    """
    return await _call_forge("GET", f"/v1/oee/{_seg('machine_id', machine_id)}", params={"period": period})


@mcp.tool(**_effects(True))
async def fleet_oee(period: str = "shift") -> dict:
    """Fleet-wide OEE: per-machine cards plus a fleet-average OEE, worst
    performers surfaced first.

    Args:
      period  "shift" (default), "day", or "week"

    USE WHEN: your agent needs to assess the whole floor in one call and
    surface the worst performers ("how is the plant running this shift?"). FREE.
    """
    return await _call_forge("GET", "/v1/oee/fleet", params={"period": period})


@mcp.tool(**_effects(True))
async def energy_consumption(machine_id: str, period: str = "shift") -> dict:
    """Energy consumption and cost for a machine over a period, derived from the
    cumulative energy_kwh counter, with baseline comparison and anomaly
    detection when a baseline exists.

    Args:
      machine_id  the machine's id
      period      "shift" (default), "day", or "week"

    USE WHEN: your agent needs to compute what a machine costs to run, or catch
    an energy anomaly (a spike vs the rolling baseline).
    """
    return await _call_forge("GET", f"/v1/energy/{_seg('machine_id', machine_id)}", params={"period": period})


@mcp.tool(**_effects(True))
async def shift_report(which: str = "current") -> dict:
    """A shift handover report across the fleet: OEE, energy, alerts, and actions
    per machine, plus an AI-generated narrative summary. Auto-generated at each
    shift change, no spreadsheet required.

    Args:
      which  "current" (so-far this shift, default), "last" (the most recent
             completed shift), or "recent" (the last few reports)

    USE WHEN: your agent needs to generate a shift handover across the fleet,
    or a written summary of what happened, without a spreadsheet. FREE.
    """
    path = {"current": "/v1/reports/shift/current",
            "last":    "/v1/reports/shift/last",
            "recent":  "/v1/reports/shift/recent"}.get(which, "/v1/reports/shift/current")
    return await _call_forge("GET", path)


@mcp.tool(**_effects(False))
async def diagnose_machine(
    machine_id: str,
    event_time: Optional[str] = None,
    symptom: Optional[str] = None,
) -> dict:
    """Automated root-cause analysis for a machine event: correlates the
    telemetry around the event (3σ anomaly detection + timeline) and reasons over
    it to name the most likely cause, the evidence, and a recommended action.

    Args:
      machine_id  the machine's id
      event_time  ISO 8601 timestamp of the event (defaults to now)
      symptom     what was observed, e.g. "machine stopped" or "vibration spike"

    USE WHEN: something went wrong and your agent needs a first-pass root cause
    to reason from. PREMIUM ($3.00 per action) — runs LLM reasoning over the telemetry.
    """
    body: dict = {}
    if event_time is not None: body["event_time"] = event_time
    if symptom is not None:    body["symptom"] = symptom
    return await _call_forge("POST", f"/v1/diagnose/{_seg('machine_id', machine_id)}", body=body)


# ── Tool 28 (meta): get_agent_card ───────────────────────────────────────────
# NOT counted in the headline "27 MCP tools" — it's a meta/credentials tool.

@mcp.tool(**_effects(True))
async def get_agent_card(agent_id: Optional[str] = None) -> dict:
    """Get the credentials and trust score of an agent connected to this kernel —
    its capabilities, computed trust score, governance constraints, and verified
    work history on this kernel. Trust scores are COMPUTED from this kernel's own
    verified work history, not self-reported, so they can't be inflated.

    Scoped to agents connected to this kernel instance; included in your
    subscription (no per-call charge). For cross-platform agent trust across any
    framework, see Assay (assay.foundrynet.io).

    USE WHEN your agent needs to present its credentials to a facility operator,
    or to check another agent connected to this kernel before coordinating work
    on your equipment.

    Args:
      agent_id  the connected agent's id. Omit to get the built-in Forge
                Intelligence card (the kernel's own credentials + NASA benchmark).
    """
    return await _call_forge("GET", f"/v1/agents/{_seg('agent_id', agent_id or 'builtin')}/card")


@mcp.tool(**_effects(True))
async def list_agents(capability: Optional[str] = None,
                      min_trust_score: Optional[float] = None,
                      machine_id: Optional[str] = None) -> dict:
    """List other agents connected to this kernel instance — their capabilities,
    trust scores, and machine access. Trust is COMPUTED from this kernel's own
    verified work history, not self-reported, so it can't be gamed.

    Scoped to agents connected to this kernel instance; included in your
    subscription (no per-call charge). For cross-platform agent trust across any
    framework, see Assay (assay.foundrynet.io).

    USE WHEN your agent needs to find another agent connected to this kernel with
    a specific capability to coordinate with or delegate work to — e.g. a
    monitoring agent that detected a bearing fault finding a maintenance agent
    qualified to fix it. Compare the returned cards (trust, jobs, first-fix rate)
    before selecting one.

    Args:
      capability       keyword filter on capabilities (e.g. "bearing",
                       "vibration", "maintenance"). Substring match.
      min_trust_score  only return agents at/above this trust score (0.0-1.0).
      machine_id       only return agents that have accessed this machine.
    """
    params: dict = {}
    if capability:
        params["capability"] = capability
    if min_trust_score is not None:
        params["min_trust_score"] = min_trust_score
    if machine_id:
        params["machine_id"] = machine_id
    return await _call_forge("GET", "/v1/agents/discover", params=params)


# ── Tool 29: health_index ────────────────────────────────────────────────────

@mcp.tool(**_effects(False))
async def health_index(machine_id: str, period: str = "shift") -> dict:
    """Compute a composite health index (0-1) for a machine by fusing ALL
    available sensor readings against a healthy baseline. USE WHEN your agent
    needs to assess overall machine health from multiple sensors simultaneously —
    especially for detecting gradual degradation that no single sensor threshold
    would catch (the failure mode univariate predict_breach misses).

    Returns the current health score (1.0 = healthy, 0.0 = failed), trend
    (declining / stable / improving), degradation rate, estimated remaining
    useful life in steps, and the top factors driving the decline.
    """
    return await _call_forge("GET", f"/v1/health_index/{_seg('machine_id', machine_id)}")


# ── Tools 33-36: alert rules ─────────────────────────────────────────────────
# Alerts are triggers with plain-English output (forge-prod /v1/alerts): the
# rule is stored and evaluated on every normalize call server-side, so the shop
# runs nothing locally. Firings are logged with the message a shop owner reads.

@mcp.tool(**_effects(False))
async def set_alert(field: str, type: str = "threshold", machine_id: str = "all",
                    op: str | None = None, value: float | None = None,
                    direction: str | None = None, min_change: float | None = None,
                    window_minutes: int | None = None, sensitivity: str | None = None,
                    severity: str = "warning", cooldown_minutes: int = 60,
                    webhook_url: str | None = None, name: str | None = None) -> dict:
    """Create a persistent alert rule on a CANONICAL field (e.g. spindle_load_pct,
    vibration_rms, bearing_temperature, motor_current_a) for one machine or "all".

    Translate the user's words into ONE of four types:
      threshold  "over 85%"          -> op ">" , value 85
      trend      "climbing by 0.5"   -> direction "up", min_change 0.5, window_minutes 60
      rate       "jumps 2 A a minute"-> op ">", value 2 (per minute), window_minutes 10
      abnormal   "above normal"      -> sensitivity "normal" (learns each machine for 24 h
                                        first, then ignores shop-wide day/night swings)
    severity: info | warning | critical. Without webhook_url the alert is logged
    (read it with alert_history); with one, Forge also POSTs each firing there.

    Forge refuses (422, with suggestions) a field it does not know, or a threshold
    outside what that field can physically read -- relay the reason to the user
    rather than retrying with a guess. Use get_coverage first if unsure of the
    field name.

    USE WHEN: "alert me if…", "tell me when…", "watch machine #3's…",
    "let me know if anything runs hot"."""
    body: dict = {"field": field, "type": type, "machine_id": machine_id or "all",
                  "severity": severity, "cooldown_minutes": cooldown_minutes}
    for k, v in (("op", op), ("value", value), ("direction", direction), ("min_change", min_change),
                 ("window_minutes", window_minutes), ("sensitivity", sensitivity), ("name", name)):
        if v is not None:
            body[k] = v
    body["notify"] = {"method": "webhook", "url": webhook_url} if webhook_url else {"method": "log"}
    return await _call_forge("POST", "/v1/alerts", body=body)


@mcp.tool(**_effects(True))
async def list_alerts() -> dict:
    """Every active alert rule on this account, across all machines, with its
    field (and a plain-English label), type, condition, and how it notifies.

    USE WHEN: "what alerts do I have?", "am I watching spindle load?",
    before set_alert to avoid creating a duplicate."""
    return await _call_forge("GET", "/v1/alerts")


@mcp.tool(**_effects(False, destructive=True, idempotent=True))
async def delete_alert(alert_id: str) -> dict:
    """Remove an alert rule by its id (from list_alerts). Past firings stay in
    alert_history.

    USE WHEN: "stop alerting me about…", "delete the coolant alert"."""
    return await _call_forge("DELETE", f"/v1/alerts/{_seg('alert_id', alert_id)}")


@mcp.tool(**_effects(True))
async def alert_history(machine_id: str | None = None, severity: str | None = None,
                        limit: int = 20) -> dict:
    """Recent alert firings, newest first: machine, what changed and by how much,
    severity, and the suggested action, as a plain-English message per firing.
    Optional filters: machine_id, severity (info | warning | critical).

    USE WHEN: "did anything alert today?", "what happened on #3 overnight?",
    "show me the critical alerts this week"."""
    params: dict = {"limit": limit}
    if machine_id:
        params["machine_id"] = machine_id
    if severity:
        params["severity"] = severity
    return await _call_forge("GET", "/v1/alerts/history", params=params)


# ── Tools 37-43: machine records, proofs, schema, webhooks, attestation ─────
# The agent-facing half of the proof surface forge-prod already serves over
# REST. Five read, two write. forge_get_records needs forge-prod #386.

@mcp.tool(**_effects(True))
async def forge_verify_chain(
    machine_id: str,
    from_depth: Optional[int] = None,
    to_depth: Optional[int] = None,
    record: Optional[dict] = None,
) -> dict:
    """Re-verify one of YOUR machines' record chain against what Forge stored.

    Walks the stored chain from its enrollment (depth 0) forward, re-verifying
    every row from its stored bytes (hash + Ed25519 signature) and checking each
    link to the row before it. Pass `record` (a machine-scoped record you hold,
    exactly as issued) to also check that record: its hash, its signature, that
    it is the record stored at its depth, and that it links to the stored record
    before it.

    Args:
      machine_id  mint_id or internal_id of a machine on your account
      from_depth  first depth to walk (default 0)
      to_depth    last depth to walk (default: the record's depth if `record`
                  is given, otherwise the stored head)
      record      optional record to locate and check in the stored chain

    Returns forge-prod's verdict: `chain_intact` (bool) and, when it is false,
    `first_break_depth` and `breaks` (each with depth, kind, detail). Neither
    field is a completeness claim about rows past the window walked. Another
    tenant's machine is a 404.

    Read-only: it reads and re-verifies stored rows and writes nothing. Free; a
    long walk costs rate-limit units (one per 100 rows walked), and a key may
    run only a few at once (429 `chain_verify_concurrency`).

    USE WHEN: a user or counterparty asks "has this machine's record been
    altered?", "prove the history is intact", or hands you a record and asks
    whether Forge holds it at that position.
    """
    body: dict = {}
    if from_depth is not None: body["from_depth"] = from_depth
    if to_depth is not None:   body["to_depth"] = to_depth
    if record is not None:     body["record"] = record
    return await _call_forge(
        "POST", f"/v1/machines/{_seg('machine_id', machine_id)}/chain/verify",
        body=body)


@mcp.tool(**_effects(True))
async def forge_get_proof(nte_hash: str) -> dict:
    """Fetch and re-verify one of YOUR stored proof records by its nte_hash.

    Returns the full stored proof record, with a verdict recomputed from the
    STORED canonical bytes, so it also answers whether the row was altered in
    the database after it was signed.

    Tenant-scoped on the hash: "not found" (404 `proof_not_found`) means "not
    yours or not ours", deliberately indistinguishable, so a hash cannot be used
    to confirm another tenant's record exists.

    Read-only and free.

    USE WHEN: you have an `nte_hash` (from forge_attest_readings, from a
    forge_get_records row, from a record a user pasted) and need the record
    behind it, or proof it verifies.
    """
    return await _call_forge("GET", f"/v1/proofs/{_seg('nte_hash', nte_hash)}")


@mcp.tool(**_effects(True))
async def forge_list_fields(vertical: Optional[str] = None,
                          prefix: Optional[str] = None) -> dict:
    """List the canonical fields Forge knows: per field its vertical/namespace,
    unit, physical quantity, declared type and physics bounds.

    Args:
      vertical  only fields of this vertical
      prefix    only fields whose name starts with this (e.g. "spindle")

    Returns {count, registry_version, fields: {name: {...}}}. These names are
    exactly what forge_attest_readings accepts as `field`, and what set_alert and
    check_guardrail validate against.

    Read-only and free.

    USE WHEN: you need the exact canonical field name and unit before calling
    forge_attest_readings or set_alert, or want to see what a vertical covers. For
    which OEMs route to which vertical, use get_coverage.
    """
    params: dict = {}
    if vertical is not None: params["vertical"] = vertical
    if prefix is not None:   params["prefix"] = prefix
    return await _call_forge("GET", "/v1/canonical-fields", params=params or None)


@mcp.tool(**_effects(True))
async def forge_list_machines(limit: int = 50, site: Optional[str] = None) -> dict:
    """List the machines registered on YOUR account, newest first.

    Args:
      limit  max machines (1-200, default 50; forge-prod caps at 200)
      site   only machines at this site

    Returns {machines: [...], count, limit}. Tenant-scoped: a key sees only its
    own account's machines.

    Read-only and free.

    USE WHEN: you need a machine_id and the user did not give one, or the user
    asks "what machines do I have?".
    """
    params: dict = {"limit": limit}
    if site is not None:
        params["site"] = site
    return await _call_forge("GET", "/v1/machines", params=params)


@mcp.tool(**_effects(True))
async def forge_get_records(
    machine_id: str,
    from_dt: Optional[str] = None,
    to_dt: Optional[str] = None,
    cursor: Optional[str] = None,
    limit: int = 100,
) -> dict:
    """Page through one of YOUR machines' history rows, oldest first, each with
    its proof reference.

    REQUIRES forge-prod PR #386 to be deployed. Until it is, forge-prod has no
    such route and this tool returns a 404 error.

    Args:
      machine_id  mint_id or internal_id of a machine on your account
      from_dt     ISO-8601; rows ingested at or after this (sent as `from`)
      to_dt       ISO-8601; rows ingested before this (sent as `to`)
      cursor      the `next_cursor` from the previous page
      limit       rows per page, 1-1000 (default 100)

    Returns {machine_id, from, to, limit, count, records, next_cursor,
    proof_references}. Each record: id, created_at, observed_at, ingested_at,
    canonical_data, nte_hash, proof. `nte_hash` is the signed record the row
    came from (resolve it with forge_get_proof); it is null on rows that came from
    normalize_telemetry. `proof_references: false` means forge-prod is serving
    rows without their proof reference at all (its migration is not applied).

    PAGING: pass `next_cursor` back as `cursor` until `next_cursor` is null.

    Read-only and free.

    USE WHEN: you need the raw record trail for a machine together with the
    proof behind each row, e.g. to hand an auditor the readings and the record
    that signed them. For aggregates or field projection use
    query_machine_history instead.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ToolError(json.dumps(_invalid_argument("limit", limit, "must be 1-1000")))
    params: dict = {"limit": limit}
    if from_dt is not None: params["from"] = from_dt
    if to_dt is not None:   params["to"] = to_dt
    if cursor is not None:  params["cursor"] = cursor
    return await _call_forge(
        "GET", f"/v1/machines/{_seg('machine_id', machine_id)}/records",
        params=params)


# forge-prod WEBHOOK_EVENTS. Mirrored because forge-prod silently DROPS an
# unknown event name when at least one other name in the list is valid, so a
# typo ("alerts") would register a webhook that never fires for it.
WEBHOOK_EVENTS = ("alert", "reading", "approval", "shift_report",
                  "normalize", "predict_breach", "guardrail_triggered")


@mcp.tool(**_effects(False))
async def forge_register_webhook(url: str, events: list[str],
                           secret: Optional[str] = None) -> dict:
    """Register a webhook: Forge POSTs each matching event to `url`, signed
    `X-Forge-Signature: sha256=<HMAC-SHA256 of the raw body>`.

    Args:
      url     public https:// endpoint (private/internal addresses are refused)
      events  one or more of: alert, approval, normalize, predict_breach,
              guardrail_triggered, reading, shift_report
      secret  your own HMAC secret (16-200 chars). Omit it and Forge generates
              one and returns it ONCE as `hmac_secret`; tell the user to store it

    WHAT ACTUALLY FIRES, stated plainly:
      - `reading` and `shift_report` are accepted but are currently NEVER
        emitted by forge-prod. A webhook subscribed only to them stays silent.
      - Readings attested with forge_attest_readings emit NO webhook event of any
        kind; `normalize` fires for normalize_telemetry only.
    An unknown event name is refused here, before anything is registered.

    Delivery: 3 attempts with exponential backoff, then dead-lettered; it never
    blocks ingest. Each call registers a NEW endpoint (not idempotent).

    Write; free. Needs a key with the webhook permission.

    USE WHEN: the user wants Forge to push events to their own system ("send
    alerts to this URL", "notify my endpoint when a breach is predicted").
    """
    if not isinstance(events, list) or not events:
        raise ToolError(json.dumps(_invalid_argument(
            "events", events, f"must be a non-empty list of: {', '.join(WEBHOOK_EVENTS)}")))
    unknown = [e for e in events if e not in WEBHOOK_EVENTS]
    if unknown:
        raise ToolError(json.dumps(_invalid_argument(
            "events", unknown, f"holds unknown event(s); valid: {', '.join(WEBHOOK_EVENTS)}")))
    body: dict = {"url": url, "events": events}
    if secret is not None:
        body["secret"] = secret
    return await _call_forge("POST", "/v1/webhooks", body=body)


@mcp.tool(**_effects(False))
async def forge_attest_readings(
    machine_id: str,
    readings: list[dict],
    observed_at: Optional[str] = None,
    oem: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    locale: Optional[str] = None,
) -> dict:
    """Attest readings whose canonical field you already know, sealed into ONE
    signed record chained onto the machine's history. No translation: unlike
    normalize_telemetry, the field names are taken as given.

    Args:
      machine_id       mint_id or internal_id of a machine on your account
      readings         list of {field, value, unit?}. `field` must be a
                       registered canonical field name (see forge_list_fields);
                       `value` is ONE number, string, boolean or null; `unit`
                       declares the value's unit so Forge converts it
      observed_at      ISO-8601 time the readings were taken
      oem              selects the vendor state decoder for state fields
      idempotency_key  your label for this submission. Repeating the same
                       request under the same key returns the record already
                       filed: nothing is signed or billed twice. Same key with
                       different content is a 409
      locale           how numeric STRINGS are read (e.g. "de_DE")

    Each reading is judged as normalize judges a resolved value (type gate,
    sentinel check, unit conversion, vendor state decode, physics bounds) and
    gets a `status`: valid, rejected (value null, `reason` says why; the
    rejection is itself attested), signed (no physics bounds declared, so
    nothing physical was compared; NOT "valid"), or abstained. `all_valid` is
    true only when every reading is `valid`. A field named twice, an
    unregistered field, or an unusable unit is a 422 and nothing is signed.

    Attested readings emit NO webhook event.

    Write; BILLED at $0.25 per 1,000 readings filed (meter
    attest_reading_event). Not retried after a lost response, because the
    record may already be filed: on a network error, repeat the call with the
    same idempotency_key and Forge returns the filed record instead of a
    second one.

    USE WHEN: your agent has values for known canonical fields (from a PLC tag
    map, a historian, a sensor it already understands) and needs a signed,
    chained record of them. Use normalize_telemetry instead when the field
    names are raw vendor names.
    """
    if not isinstance(readings, list) or not readings:
        raise ToolError(json.dumps(_invalid_argument(
            "readings", readings, "must be a non-empty list of {field, value, unit?}")))
    for i, r in enumerate(readings):
        if not isinstance(r, dict) or not isinstance(r.get("field"), str) \
                or not r["field"].strip() or "value" not in r:
            raise ToolError(json.dumps(_invalid_argument(
                f"readings[{i}]", r, "must be an object with a `field` name and a `value`")))
    body: dict = {"machine_id": machine_id, "readings": readings}
    if observed_at is not None:     body["observed_at"] = observed_at
    if oem is not None:             body["oem"] = oem
    if idempotency_key is not None: body["idempotency_key"] = idempotency_key
    if locale is not None:          body["locale"] = locale
    return await _call_forge("POST", "/v1/attest/readings", body=body)


# ── Tools 44-45: per-agent usage ────────────────────────────────────────────
# Read-only, free aggregations over what forge-prod already records: the cost
# ledger rows attributed to an agent and the readings its signed records attest.
# REQUIRES forge-prod PR #388 (feat/agent-usage) and its migration
# 2026_12_17_agent_usage.sql. Until both are live, forge-prod answers 404 (no
# route) or 503 `agent_usage_unavailable` (no migration), and so do these.

@mcp.tool(**_effects(True))
async def forge_get_agent_usage(
    agent_id: str,
    from_dt: Optional[str] = None,
    to_dt: Optional[str] = None,
) -> dict:
    """What one of YOUR enrolled agents did and cost over a time range.

    REQUIRES forge-prod PR #388 (agent-usage routes) and migration
    2026_12_17_agent_usage.sql. Until they are live this tool returns a 404 or
    a 503 `agent_usage_unavailable` error.

    Args:
      agent_id  the agent_id from POST /v1/agents/enroll (GET /v1/agents/enrolled
                lists them)
      from_dt   ISO-8601 start, inclusive (sent as `from`; default: 30 days
                before `to`)
      to_dt     ISO-8601 end, exclusive (sent as `to`; default: now). The range
                may be at most 90 days.

    Returns {agent_id, attestation_id, agent_name, identity_basis, status,
    total_actions, actions_by_type, total_cost, total_readings_attributed,
    readings_by_kind, readings_cost, readings_cost_basis, currency, period}.
    `attestation_id` is the hash of the agent's signed enrollment record.
    `total_cost` (USD) sums the per-tool cost ledger for calls attributed to
    the agent (its forge_agent_ key, or X-Forge-Agent-Id); normalize calls are
    left out of it because their readings are counted under readings.
    `readings_cost` is an ESTIMATE at list rates (`readings_cost_basis`:
    list_rate_estimate). Calls made before attribution was recorded
    (2026-12-17) carry no agent and are not counted. An agent that is not
    yours, or not enrolled, is a 404.

    Read-only and free.

    USE WHEN: the user asks what an agent has been doing or what it costs.
    For every agent at once, ranked by cost, use forge_list_agent_usage.
    """
    params: dict = {}
    if from_dt is not None: params["from"] = from_dt
    if to_dt is not None:   params["to"] = to_dt
    return await _call_forge(
        "GET", f"/v1/agents/{_seg('agent_id', agent_id)}/usage",
        params=params or None)


@mcp.tool(**_effects(True))
async def forge_list_agent_usage(
    from_dt: Optional[str] = None,
    to_dt: Optional[str] = None,
    limit: int = 50,
    cursor: Optional[str] = None,
) -> dict:
    """Usage of every agent enrolled on YOUR account, highest total_cost first.

    REQUIRES forge-prod PR #388 (agent-usage routes) and migration
    2026_12_17_agent_usage.sql. Until they are live this tool returns a 404 or
    a 503 `agent_usage_unavailable` error.

    Args:
      from_dt  ISO-8601 start, inclusive (sent as `from`; default: 30 days
               before `to`)
      to_dt    ISO-8601 end, exclusive (sent as `to`; default: now). At most
               90 days.
      limit    agents per page, 1-200 (default 50)
      cursor   the `next_cursor` from the previous page. It carries its own
               period, so the next page needs only `cursor` (and `limit`).

    Returns {agents: [...], count, total_agents, period, limit, next_cursor,
    sort}. Each agent has the same fields forge_get_agent_usage returns.
    Enrolled agents with no usage in the range are listed with zeros.

    PAGING: pass `next_cursor` back as `cursor` until `next_cursor` is null.

    Read-only and free.

    USE WHEN: the user asks which agents cost the most, or wants a per-agent
    breakdown of spend.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
        raise ToolError(json.dumps(_invalid_argument("limit", limit, "must be 1-200")))
    params: dict = {"limit": limit}
    if from_dt is not None: params["from"] = from_dt
    if to_dt is not None:   params["to"] = to_dt
    if cursor is not None:  params["cursor"] = cursor
    return await _call_forge("GET", "/v1/agents/usage-summary", params=params)


# ── Health route (mounted on the SSE app via FastMCP custom_route) ──────────

@mcp.custom_route("/sandbox/echo", methods=["POST"])
async def sandbox_echo(request: Request) -> JSONResponse:
    """Sandbox webhook target for fire_sandbox tool. Returns the received
    JSON body back with a 200 + an `echoed_at` timestamp. Open / unauthed —
    only the fire_sandbox tool calls it during normal flow, but no creds are
    exposed even if it's hit directly."""
    import datetime as _dt
    try:
        body = await request.json()
    except Exception:
        body = {"raw": (await request.body()).decode("utf-8", errors="replace")[:500]}
    return JSONResponse({
        "ok":         True,
        "echoed_at":  _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "received":   body,
    })


# ── build provenance ────────────────────────────────────────────────────────
# Written by stamp_build.py: by deploy.sh immediately before `railway up`, and
# by the Procfile start command on a GitHub-connected deploy. Read ONCE at
# import so /health costs nothing, and so a file appearing later cannot change
# what an already-running process claims about itself.
#
# BEFORE THIS, /health carried no build identity at all -- no commit, no content
# hash, no build time. Every field it reported (tools_count, forge_base_url, the
# configuration booleans) was true of every build this service has ever had, so
# "what is running?" was unanswerable and deploy verification was impossible.
#
# Key names match forge-prod's /health exactly, so one verifier reads both.
def _load_build_info() -> dict:
    try:
        _p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "build_info.json")
        with open(_p) as _f:
            return json.load(_f)
    except Exception:
        # An absent stamp is reported AS A SENTENCE, not as a missing field.
        # A null that looks like an unset key is indistinguishable from a
        # stamped build whose commit happened to be empty; a deploy that
        # skipped stamp_build.py has to be visible on sight. commit,
        # content_hash and built_at are present and explicitly null so that a
        # verifier reading them gets null rather than KeyError.
        return {"stamped": False,
                "service": "foundrynet-mcp",
                "commit": None,
                "commit_short": None,
                "content_hash": None,
                "built_at": None,
                "note": "build_info.json absent — deploy did not run stamp_build.py"}


_BUILD_INFO = _load_build_info()


# ── MCPS signed envelopes (draft-sharif-mcps-secure-mcp-01) ─────────────────
# OFF unless MCPS_SIGNING_KEY (a P-256 PKCS#8 PEM) is set; with it unset the
# session streams are not wrapped and every response is exactly what it was.
# This signs the TRANSPORT. Forge's data signing (NTE, Ed25519, forge-prod) is
# separate and untouched. Design: worklog1/mcps_alignment_2026-11-20/MCPS_DESIGN.md
import mcps  # noqa: E402

mcps.load_from_env(agent_version=mcp.version or "0",
                   signed_at=(_BUILD_INFO or {}).get("built_at"))
mcps.install(mcp)


async def _mcps_tool_manifest() -> Optional[dict]:
    """Every tool exactly as tools/list serializes it, with its §6 signature,
    plus the aggregate hash. None when the MCPS layer is off."""
    sgn = mcps.signer()
    if sgn is None:
        return None
    listed = await mcp._list_tools_mcp(None)
    tools = json.loads(json.dumps(
        listed.model_dump(by_alias=True, mode="json", exclude_none=True)))["tools"]
    rows, pairs = [], []
    for t in tools:
        sig = sgn.tool_signature(t)
        pairs.append((t["name"], sig["tool_hash"]))
        rows.append({"name": t["name"], "description": t.get("description"),
                     "inputSchema": t.get("inputSchema"), "tool_signature": sig})
    tdh = mcps.tool_definitions_hash(pairs)
    mcps.set_tool_definitions_hash(tdh)
    return {"tool_definitions_hash": tdh, "count": len(rows),
            "hash_rule": "hex(SHA-256(JCS(sorted by name [{name, tool_hash}])))",
            "tool_hash_rule": "draft-sharif-mcps-secure-mcp-01 §6.3",
            "author_passport_id": sgn.passport_id, "author_origin": sgn.origin,
            "kid": sgn.kid, "alg": mcps.ALG, "public_key": sgn.jwk,
            "tools": sorted(rows, key=lambda r: r["name"])}


def _mcps_health() -> dict:
    sgn = mcps.signer()
    if sgn is None:
        return {"enabled": False, "error": mcps.load_error()}
    return {"enabled": True, "version": mcps.MCPS_VERSION, "alg": mcps.ALG,
            "kid": sgn.kid, "passport_id": sgn.passport_id, "origin": sgn.origin,
            "trust_level": 0,
            "tool_definitions_hash": mcps.current_tool_definitions_hash()}


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> JSONResponse:
    """Health check for Railway + load balancers. Reports config presence
    without ever leaking the API key value.

    `build` is the deploy-verification surface: deploy.sh polls here until
    build.commit_short AND build.content_hash equal the stamp it just wrote.
    Railway reporting SUCCESS only means the upload and build succeeded -- a
    crash-looping new container leaves the OLD one serving, and this block is
    the only thing that can tell the difference."""
    return JSONResponse({
        "status":             "ok",
        "service":            "foundrynet-mcp",
        "build":              _BUILD_INFO,
        # Registry-derived; the single source of truth other surfaces read from.
        "tools_count":        len(await mcp.list_tools()),
        "forge_base_url":     FORGE_BASE_URL,
        # Reported, not required: tool calls authenticate upstream as the
        # caller, so this says nothing about whether the server can serve.
        "shared_key_configured": bool(FOUNDRYNET_API_KEY),
        "upstream_auth":         "per_caller_key_passthrough",
        "transport":          "streamable-http",
        "gating":             "per_caller_tier_and_cap",
        "oauth_token_issuance": oauth_enabled(),
        "supabase_configured": bool(os.environ.get("SUPABASE_URL")
                                    and os.environ.get("SUPABASE_SERVICE_KEY")),
        "pricing_url":        os.environ.get("MCP_PRICING_URL", "https://forge.foundrynet.io/pricing"),
        "mcps":               _mcps_health(),
    })


@mcp.custom_route("/.well-known/mcps/passport.json", methods=["GET"])
async def mcps_passport(request: Request) -> JSONResponse:
    """The MCPS server identity: self-signed passport (L0 per §3.4), kid, JWK."""
    sgn = mcps.signer()
    if sgn is None:
        return JSONResponse({"error": "mcps_disabled"}, status_code=404)
    return JSONResponse(sgn.public_view(),
                        headers={"Cache-Control": "public, max-age=300"})


@mcp.custom_route("/.well-known/mcps/tools.json", methods=["GET"])
async def mcps_tools(request: Request) -> JSONResponse:
    """Published tool-definition hashes and signatures (§6), to pin against."""
    man = await _mcps_tool_manifest()
    if man is None:
        return JSONResponse({"error": "mcps_disabled"}, status_code=404)
    return JSONResponse(man, headers={"Cache-Control": "public, max-age=300"})


@mcp.custom_route("/ping", methods=["GET"])
async def ping(request: Request) -> JSONResponse:
    """Liveness for hosted runtimes that probe /ping (mcp-proxy etc.)."""
    return JSONResponse({"status": "ok"})


# ── /.well-known/mcp* — public discovery endpoints ──────────────────────────
# Auth-free metadata that MCP crawlers / hubs (glama.ai, smithery, mcp.so,
# pulsemcp, awesome-mcp-servers) pull to enumerate this server without a
# registry round-trip. Payload schema follows the de-facto well-known/mcp
# layout used across those directories. Schema rebased 2026-05-28 to the
# canonical spec — adds schema_version, tagline, auth{}, pricing{}, docs_url,
# logo_url; renames `url`+`transport`{} → `server_url`+`transport`. Cache
# allowed at the edge (5 min) since payload only changes on a redeploy.
# Static payload — never reads env or DB, so it can't leak secrets.

@mcp.custom_route("/.well-known/mcp/server-card.json", methods=["GET"])
async def server_card(request: Request) -> JSONResponse:
    """Full MCP server card — the per-server metadata directories consume.

    Schema rebased 2026-05-28 to camelCase per the emerging well-known/mcp
    convention: `version` (was `schema_version`), `serverUrl` (was
    `server_url`). Added full `tools[]` array — directories like glama,
    smithery, and pulsemcp surface per-tool descriptions on the listing
    page when this is present. One-liners only; the verbose docstrings live
    in each tool's `@mcp.tool` decorator and are returned via tools/list."""
    # Derive the count from the live registry so it can never drift from the
    # actual set of @mcp.tool-decorated tools returned by tools/list.
    _registered = await mcp.list_tools()
    _tc = len(_registered)
    # read_only per tool, read off the same annotations tools/list serializes,
    # so the card cannot disagree with the protocol about a tool's effects.
    _ro = {t.name: bool(t.annotations and t.annotations.readOnlyHint)
           for t in _registered}
    return JSONResponse(
        {
            "version":   "1.0",
            "name":      "FoundryNet Forge",
            "tagline":   "Plain English in. Autonomous action out.",
            "description": (
                "Watch any signal across 53 vendor packs in 20 verticals — Fanuc, Siemens, "
                "Haas, DMG Mori, Mazak, Okuma, Doosan, Makino, ABB, KUKA, "
                "Universal Robots, Yaskawa, Stäubli, Trumpf, Bystronic, "
                "Bosch Rexroth — backed by a corpus of 16,908 confirmed field "
                "mappings, MIT-public at github.com/FoundryNet/canonical-schema. "
                "When a condition matches, Forge fires the webhook or alert "
                "you wired (Slack, Teams, PagerDuty, your MES, your own "
                "endpoint) and logs a tamper-evident record of the "
                "action. The agent watches; you stay in the loop."
            ),
            # Smithery (and MCP-canonical) — lets the publish skip its scan.
            "serverInfo": {"name": "Forge by FoundryNet", "version": "3.7.0"},
            "serverUrl": "https://mcp.foundrynet.io/mcp",
            "transport": "streamable-http",
            "auth": {
                "type":       "api_key",
                "header":     "Authorization",
                "prefix":     "Bearer",
                "signup_url": "https://forge.foundrynet.io/",
            },
            # Ready-to-paste install snippets so directory crawlers and
            # first-run users get the auth header correctly. Without the
            # `--header Authorization:Bearer …` line, mcp-remote opens the
            # SSE stream unauthed and every tool call comes back missing_api_key.
            "installations": {
                "claude_desktop": (
                    '{\n'
                    '  "mcpServers": {\n'
                    '    "foundrynet-forge": {\n'
                    '      "command": "npx",\n'
                    '      "args": ["-y", "mcp-remote",\n'
                    '               "https://mcp.foundrynet.io/mcp",\n'
                    '               "--header", "Authorization:Bearer ${FNET_KEY}"],\n'
                    '      "env": { "FNET_KEY": "<api_key>  (free key at forge.foundrynet.io/)" }\n'
                    '    }\n'
                    '  }\n'
                    '}'
                ),
                "cursor": (
                    '{\n'
                    '  "mcpServers": {\n'
                    '    "foundrynet-forge": {\n'
                    '      "command": "npx",\n'
                    '      "args": ["-y", "mcp-remote",\n'
                    '               "https://mcp.foundrynet.io/mcp",\n'
                    '               "--header", "Authorization:Bearer ${FNET_KEY}"],\n'
                    '      "env": { "FNET_KEY": "<api_key>" }\n'
                    '    }\n'
                    '  }\n'
                    '}'
                ),
                "claude_code": (
                    "claude mcp add foundrynet-forge -- "
                    "npx -y mcp-remote "
                    "https://mcp.foundrynet.io/mcp "
                    "--header \"Authorization:Bearer ${FNET_KEY}\""
                ),
            },
            "tools_count": _tc,
            "tools": [dict(entry, read_only=_ro.get(entry["name"])) for entry in [
                {"name": "identify_machine",
                 "description": "Provision a stable machine identity (mint_id) for an OEM/model/serial machine. Idempotent."},
                {"name": "normalize_telemetry",
                 "description": "Give an agent semantic understanding of machine data from any OEM: translate raw vendor telemetry into canonical FCS fields across 53 vendor packs in 20 verticals, from a corpus of 16,908 confirmed field mappings."},
                {"name": "query_machine_history",
                 "description": "Read normalized operational history for a machine with field projection, time-range filters, and summary mode."},
                {"name": "create_automation",
                 "description": "Parse a plain-English instruction into a structured trigger — preview only, requires explicit activation."},
                {"name": "activate_automation",
                 "description": "Activate a parsed trigger so it fires its registered actions when the condition matches canonical telemetry."},
                {"name": "list_automations",
                 "description": "List the active trigger automations configured for a machine, with their conditions and actions."},
                {"name": "list_guardrails",
                 "description": "List the hard safety guardrails on a machine. Guardrails block rather than alert, and cannot be created or overridden by an agent."},
                {"name": "check_guardrail",
                 "description": "Dry-run a proposed value against a machine's guardrails and get would_block plus the reason, without attempting the action."},
                {"name": "disable_automation",
                 "description": "Pause an active trigger without deleting it; configuration and history are preserved."},
                {"name": "delete_automation",
                 "description": "Soft-delete a trigger with a 30-day restore window; past execution rows remain for audit."},
                {"name": "restore_automation",
                 "description": "Restore a soft-deleted trigger inside its 30-day recovery window."},
                {"name": "query_webhook_history",
                 "description": "Webhook delivery history for a trigger — HTTP status, retries, response times, and attestation signatures."},
                {"name": "verify_record",
                 "description": "Create a tamper-evident, independently verifiable, hash-chained record of work. Returns a record hash and a verify URL."},
                {"name": "fire_sandbox",
                 "description": "FREE-tier demo: fires a sample condition at the built-in /sandbox/echo endpoint, captures the response, and records a tamper-evident work record. Demonstrates the full watch→fire→settle loop end-to-end. Lifetime cap: 10 fires per API key — no credit card required."},
                {"name": "correct_mapping",
                 "description": "FREE: teach Forge the right canonical field when normalize_telemetry mapped a column wrong or abstained. Each correction is a corpus-improvement signal feeding an offline retrain."},
                {"name": "get_coverage",
                 "description": "FREE: schema introspection — every OEM string that routes to a vertical (grouped by where it resolves), the verticals that ship packs with no OEM routing, and the canonical-field families, so an agent can check coverage before calling normalize_telemetry."},
                {"name": "predict",
                 "description": "PREMIUM: forecast the next N readings of a canonical telemetry series via TimesFM — point forecast plus quantile uncertainty bands, no per-machine training."},
                {"name": "predict_breach",
                 "description": "PREMIUM: the parametric-insurance primitive — predict whether/when a canonical series crosses a threshold, with a quantile breach window and a provable data_hash (optionally recorded as a tamper-evident settlement)."},
                {"name": "remaining_life",
                 "description": "PREMIUM: estimate remaining useful life before a failure threshold, with a maintenance recommendation (immediate/schedule/monitor/healthy) and the same tamper-evident provenance as predict_breach."},
                {"name": "predict_batch",
                 "description": "PREMIUM: fleet-scale prediction — score up to 100 machines in one call, returning a fleet health score, at-risk count, and a top-5 maintenance priority queue. $3.00 per call, one action whatever the batch size, flat per call."},
                {"name": "fleet_health",
                 "description": "PREMIUM: fleet health dashboard — a critical/elevated/moderate/healthy risk distribution, per-field risk rollups, and a maintenance queue with a plain-English recommendation. $7.50 per assessment."},
                {"name": "detect_anomalies",
                 "description": "Pro tier: statistical anomaly detection (z-score + IQR + trend/acceleration) with no ML inference — fast, real-time monitoring on series as short as 4 points."},
                {"name": "machine_intelligence",
                 "description": "PREMIUM: the full stack in one call — normalize field names, detect anomalies, forecast, predict breaches, score health (A–F grade), and build a maintenance queue, all with tamper-evident provenance. Pro tier; no metered charge today."},
                {"name": "prediction_accuracy",
                 "description": "FREE: trust signal — reports tracked prediction accuracy (breach accuracy %, forecast MAE, per-field breakdown) so an agent can gauge forecast quality before paying."},
                {"name": "calculate_oee",
                 "description": "FREE: Overall Equipment Effectiveness (Availability × Performance × Quality) for one machine over a shift/day/week, with a letter grade and honest availability when data is thin."},
                {"name": "fleet_oee",
                 "description": "FREE: fleet-wide OEE — per-machine cards plus a fleet-average, worst performers first. One call for the whole floor."},
                {"name": "energy_consumption",
                 "description": "FREE: energy consumption and cost per machine from the cumulative energy counter, with baseline comparison and anomaly detection."},
                {"name": "shift_report",
                 "description": "FREE: shift handover report across the fleet — OEE, energy, alerts, and actions per machine plus an AI-generated narrative summary (current/last/recent)."},
                {"name": "diagnose_machine",
                 "description": "PREMIUM: automated root-cause analysis — correlates telemetry around an event (3σ anomaly + timeline) and reasons over it to name the likely cause, evidence, and recommended action. $3.00 per action."},
                {"name": "health_index",
                 "description": "Composite multi-sensor health index (0-1) for a machine with trend and per-field contributors — surfaces slow degradation a single-threshold check misses."},
                {"name": "set_alert",
                 "description": "FREE: set a plain-English alert rule (threshold, trend, rate, or abnormal against a learned 24 h baseline) on one machine or the whole shop. Forge validates the field and physics bounds and evaluates it on every normalize."},
                {"name": "list_alerts",
                 "description": "FREE: list the shop's active alert rules with their conditions and notification method."},
                {"name": "delete_alert",
                 "description": "FREE: delete an alert rule by id; past firings stay in the history."},
                {"name": "alert_history",
                 "description": "FREE: recent alert firings as plain-English messages, filterable by machine and severity."},
                {"name": "get_agent_card",
                 "description": "Return the identity card of an agent connected to this kernel: usage-derived trust score, query/action counts, and verified work summary. Meta/credentials tool, scoped to this kernel instance and included in your subscription."},
                {"name": "list_agents",
                 "description": "List other agents connected to this kernel instance, filtered by capability, minimum trust score, and machine access. For coordination and work delegation between agents on this kernel; included in your subscription."},
                {"name": "forge_verify_chain",
                 "description": "Re-verify a machine's stored record chain from its enrollment forward (hash, signature and link per row), optionally checking a record you hold. Returns chain_intact and, if broken, where. Read-only."},
                {"name": "forge_get_proof",
                 "description": "Fetch and re-verify one of your stored proof records by its nte_hash, from the stored bytes. Read-only."},
                {"name": "forge_list_fields",
                 "description": "List canonical fields with unit, physical quantity, type and physics bounds, filterable by vertical or name prefix. Read-only."},
                {"name": "forge_list_machines",
                 "description": "List the machines registered on your account, newest first. Read-only."},
                {"name": "forge_get_records",
                 "description": "Page through a machine's history rows with the proof reference (nte_hash) behind each, cursor-paginated. Read-only."},
                {"name": "forge_register_webhook",
                 "description": "Register an HMAC-signed webhook for Forge events (alert, approval, normalize, predict_breach, guardrail_triggered)."},
                {"name": "forge_attest_readings",
                 "description": "Attest readings for known canonical fields into one signed, chained record, each value unit-converted and bounds-checked. $0.25 per 1,000 readings."},
                {"name": "forge_get_agent_usage",
                 "description": "One enrolled agent's actions by type, their cost, and the readings it attested, over a time range. Read-only."},
                {"name": "forge_list_agent_usage",
                 "description": "Every enrolled agent's usage over a time range, highest cost first, cursor-paginated. Read-only."},
            ]],
            "categories": [
                "industrial", "manufacturing", "iot",
                "automation", "tamper-evident",
            ],
            # Pay-per-use metered billing (Stripe Meter Events — wired in
            # billing.py). No flat monthly tier; the bill is whatever you
            # actually consume. Calculator examples below are for a single
            # machine at the named sample cadence; usage scales linearly with
            # machine count and inversely with sample interval.
            "pricing": {
                "model":     "metered",
                "free_tier": "100 tool calls/month, read-only tools — no card",
                "paid_from": "Pay-per-use — see examples",
                "examples": [
                    {"scenario": "1 CNC sampled every 30 seconds", "estimate_usd_per_month": 13},
                    {"scenario": "1 CNC sampled every 10 seconds", "estimate_usd_per_month": 40},
                    {"scenario": "1 CNC sampled every 1 second",   "estimate_usd_per_month": 260},
                ],
                "pricing_url": "https://forge.foundrynet.io/pricing",
            },
            "docs_url": "https://foundrynet.io/docs",
            "logo_url": "https://foundrynet.io/logo-mark.png",
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


@mcp.custom_route("/.well-known/mcp", methods=["GET"])
async def mcp_endpoints(request: Request) -> JSONResponse:
    """Discovery list — the entry point a crawler dereferences first to
    enumerate which MCP servers this origin exposes (we expose one)."""
    return JSONResponse(
        {
            "endpoints": [{
                "url":       "https://mcp.foundrynet.io/mcp",
                "transport": "streamable-http",
                "name":      "FoundryNet Forge MCP",
            }],
        },
        headers={"Cache-Control": "public, max-age=300"},
    )



@mcp.custom_route("/.well-known/mcp.json", methods=["GET"])
async def wellknown_mcp_json(request: Request) -> JSONResponse:
    """Flat machine-discovery card (emerging standard) for AI clients/crawlers.
    Advertises both auth schemes (raw Bearer key + OAuth client-credentials) and
    links the OAuth metadata so AgentCore/Foundry can auto-configure. tools_count
    and free_tools derive from the live registry / gating source of truth so the
    card can never drift from what the server actually enforces."""
    endpoint = "https://mcp.foundrynet.io/mcp"
    return JSONResponse({
        "name": "Forge by FoundryNet",
        "short_name": "foundrynet-forge",
        "description": ("Industrial AI infrastructure. MCP tools for cross-OEM "
                        "equipment normalization, prediction, and governance. "
                        "53 vendor packs across 20 verticals, 366 canonical fields."),
        "version": "3.7.0",
        "url": endpoint,
        "endpoint": endpoint,
        "transport": ["streamable-http"],
        "auth": ({
            "schemes": ["bearer", "oauth2-client-credentials"],
            "oauth_metadata": "/.well-known/oauth-authorization-server",
        } if gating.OAUTH_EXCHANGE_ENABLED else {"schemes": ["bearer"]}),
        "tools_count": len(await mcp.list_tools()),
        "free_tools": sorted(FREE_TOOLS),
        "pricing": {"model": "per-query", "free_tier": True},
        "pricing_url": "https://forge.foundrynet.io/pricing",
        "docs_url": "https://forge.foundrynet.io/docs",
        "attestation": {"enabled": True, "protocol": "attestation"},
        "network": {"name": "FoundryNet Data Network", "servers": 17,
                    "homepage": "https://foundrynet.io"},
        "provider": {"name": "FoundryNet", "url": "https://foundrynet.io"},
    }, headers={"Cache-Control": "public, max-age=300"})


@mcp.custom_route("/.well-known/agent-card.json", methods=["GET"])
async def wellknown_agent_card(request: Request) -> JSONResponse:
    """A2A agent card — how other agents discover Forge's identity + tools."""
    return JSONResponse({
        "name": "Forge by FoundryNet",
        "description": ("Cross-OEM industrial telemetry normalization, runtime kernel, "
                        "and machine identity for industrial equipment. 53 vendor packs "
                        "across 20 verticals, 366 canonical fields."),
        "url": "https://mcp.foundrynet.io/mcp",
        "version": "3.7.0",
        "capabilities": {"tools": ["normalize", "identify", "query_corpus",
                                   "coverage", "health_check"]},
        "provider": {"name": "FoundryNet", "url": "https://foundrynet.io"},
        "network": "FoundryNet Data Network",
        "attestation": {"protocol": "attestation",
                        "verified_outputs": True},
        "protocols": {"mcp": {"endpoint": "https://mcp.foundrynet.io/mcp",
                              "transport": "streamable-http"}},
        "contact": "foundrynet@proton.me",
    }, headers={"Cache-Control": "public, max-age=300"})


# ── A2A (Google Agent-to-Agent) ─────────────────────────────────────────────
# Native A2A so any A2A-compatible framework can discover and call Forge:
#   GET  /.well-known/agent.json  — the spec's canonical discovery path (our
#                                   existing /.well-known/agent-card.json stays)
#   POST /a2a/tasks               — receive a task, map skill_id -> kernel call
#   GET  /a2a/agents              — discover agents on this kernel, A2A-shaped
# Custom routes bypass GatingMiddleware (it only gates MCP tools/call), so these
# enforce the gate explicitly — and through the SAME function, gating.enforce_call.
#
# They did not. `_a2a_auth` only proved the caller had *a* valid key, and then
# `_a2a_dispatch` went straight to the kernel: no tier check, no monthly cap, no
# payment gate, and the upstream call ran under the shared server key. So a free
# forge_sandbox_ key that gets `payment_required` for `fleet_health` on
# tools/call could get the same answer, unmetered and unlimited, by POSTing
# skill_id=fleet_intelligence to /a2a/tasks — the identical bypass the tools/call
# branch in gating.enforce_call was written to close, reopened on a second route.
# Each A2A skill is now mapped to its MCP tool name and gated as that tool.

# A2A skill_id -> the MCP tool name it is, for gating purposes. An unmapped
# skill is unknown, not free: _a2a_tool_for returns None and the route 400s
# before any kernel call. Allowlist, never denylist.
_A2A_SKILL_TO_TOOL = {
    "normalize_telemetry": "normalize_telemetry",
    "predict_failure":     "predict_breach",
    "fleet_intelligence":  "fleet_health",
    "diagnose":            "diagnose_machine",
    "agent_trust":         "list_agents",
}


def _a2a_tool_for(skill_id: str) -> Optional[str]:
    return _A2A_SKILL_TO_TOOL.get((skill_id or "").strip())


def _a2a_auth(request: "Request") -> tuple[Optional[dict], str]:
    """(caller identity dict, raw bearer) or (None, "") when missing/invalid."""
    authz = request.headers.get("authorization", "") or ""
    token = authz[7:].strip() if authz[:7].lower() == "bearer " else ""
    if not token:
        return None, ""
    info = resolve_bearer(token)
    return (info, token) if info is not None else (None, "")


def _a2a_unauthorized() -> JSONResponse:
    return JSONResponse(
        {"error": "unauthorized",
         "error_description": "Authorization: Bearer <Forge API key or OAuth JWT> required"},
        status_code=401, headers={"WWW-Authenticate": 'Bearer realm="foundrynet-a2a"'})


def _a2a_refused(exc: ToolError) -> JSONResponse:
    """A gate refusal, relayed with the HTTP status its REST twin would use.

    The gate's payloads are JSON strings so an MCP client can parse them; A2A
    callers get the same object with the matching status, so the two transports
    refuse identically rather than one of them looking like a server fault.
    """
    try:
        payload = json.loads(str(exc))
    except Exception:
        payload = {"error": "refused", "message": str(exc)}
    status = {
        "missing_api_key":            401,
        "invalid_api_key":            401,
        "unknown_tool":               400,
        "payment_method_required":    402,
        "tool_requires_upgrade":      402,
        "rate_limit_exceeded":        429,
        "sandbox_cap_reached":        429,
        "tenant_context_unavailable": 403,
    }.get(str(payload.get("error") or ""), 400)
    return JSONResponse(payload, status_code=status)


async def _a2a_dispatch(skill_id: str, params: dict) -> Optional[dict]:
    """Map an A2A skill_id to the same kernel call its MCP tool makes.
    Returns None for an unknown skill."""
    params = params or {}
    # Custom routes relay the error dict into their own JSONResponse (see
    # a2a_create_task's `failed` check), so they use the raw, non-raising
    # variant rather than the ToolError-raising `_call_forge`.
    if skill_id == "normalize_telemetry":
        body: dict = {"data": params.get("data", {})}
        for k in ("machine_id", "oem", "model", "serial", "site"):
            if params.get(k) is not None:
                body[k] = params[k]
        return await _call_forge_raw("POST", "/v1/normalize", body=body)
    if skill_id == "predict_failure":
        body = {"time_series": params.get("time_series", []),
                "threshold": params.get("threshold"),
                "direction": params.get("direction", "above"),
                "horizon": params.get("horizon", 96),
                "settle": bool(params.get("settle", False))}
        if params.get("canonical_field") is not None:
            body["canonical_field"] = params["canonical_field"]
        if params.get("mint_id") is not None:
            body["mint_id"] = params["mint_id"]
        return await _call_forge_raw("POST", "/v1/predict_breach", body=body)
    if skill_id == "fleet_intelligence":
        return await _call_forge_raw("POST", "/v1/fleet_health",
                                 body={"machines": params.get("machines", [])})
    if skill_id == "diagnose":
        mid = params.get("machine_id")
        if not mid:
            return {"error": "machine_id is required for the diagnose skill"}
        body = {}
        for k in ("event_time", "symptom"):
            if params.get(k) is not None:
                body[k] = params[k]
        problem = _seg_problem(mid)
        if problem:
            return _invalid_argument("machine_id", mid, problem)
        return await _call_forge_raw("POST", f"/v1/diagnose/{quote(mid, safe='')}", body=body)
    if skill_id == "agent_trust":
        qp: dict = {}
        for k in ("capability", "min_trust_score", "machine_id"):
            if params.get(k) is not None:
                qp[k] = params[k]
        return await _call_forge_raw("GET", "/v1/agents/discover", params=qp)
    return None


@mcp.custom_route("/.well-known/agent.json", methods=["GET"])
async def wellknown_a2a_agent_json(request: "Request") -> JSONResponse:
    """A2A Agent Card at the spec's canonical path. Public (discovery)."""
    return JSONResponse({
        "name": "Forge by FoundryNet",
        "description": ("Industrial AI infrastructure. Connects AI agents to industrial "
                        "equipment through 12 payload-decoding protocol adapters. Cross-OEM normalization, "
                        "physics-validated readings, health index, failure prediction, "
                        "and trust scoring for agents connected to this kernel."),
        "url": "https://mcp.foundrynet.io",
        "version": "3.7.0",
        "capabilities": {"streaming": True, "pushNotifications": False,
                         "stateTransitionHistory": True},
        "skills": [
            {"id": "normalize_telemetry", "name": "Normalize Equipment Telemetry",
             "description": ("Translate raw machine data from any OEM into a universal "
                             "schema. 12 payload-decoding protocols, 53 vendor packs."),
             "tags": ["industrial", "iot", "normalization", "manufacturing"],
             "examples": ["Normalize Fanuc CNC spindle data",
                          "Translate Siemens PLC readings to universal schema",
                          "Map unknown equipment tags automatically"]},
            {"id": "predict_failure", "name": "Predict Equipment Failure",
             "description": ("Forecast when a machine component will breach a critical "
                             "threshold. TimesFM-powered."),
             "tags": ["prediction", "maintenance", "reliability"],
             "examples": ["Predict bearing failure from vibration trend",
                          "Estimate remaining useful life",
                          "Forecast temperature breach timeline"]},
            {"id": "fleet_intelligence", "name": "Fleet Health Intelligence",
             "description": ("Cross-vendor fleet monitoring with health index, OEE, "
                             "energy tracking, and trend-first ranking."),
             "tags": ["fleet", "monitoring", "oee", "health"],
             "examples": ["Get health status across all machines",
                          "Compare OEE across vendors", "Identify declining equipment"]},
            {"id": "diagnose", "name": "Root Cause Diagnosis",
             "description": ("AI-powered diagnosis of equipment issues in plain English "
                             "with recommended actions."),
             "tags": ["diagnosis", "root-cause", "maintenance"],
             "examples": ["Diagnose why vibration is increasing",
                          "Identify cause of temperature spike",
                          "Explain bearing degradation pattern"]},
            {"id": "agent_trust", "name": "Connected-Agent Trust Scoring",
             "description": ("Trust scores for agents connected to this kernel, computed "
                             "from this kernel's own verified operational history. Discover "
                             "connected agents by capability and trust threshold. Scoped to "
                             "this kernel; for cross-platform agent trust see Assay."),
             "tags": ["trust", "identity", "governance", "a2a"],
             "examples": ["Find maintenance agents with >0.85 trust",
                          "Get trust score breakdown for an agent",
                          "Compare agent performance on this equipment"]},
        ],
        "authentication": ({
            "schemes": ["bearer", "oauth2"],
            "oauth2": {"tokenUrl": "https://mcp.foundrynet.io/oauth/token",
                       "grantTypes": ["client_credentials"],
                       "discoveryUrl": "https://mcp.foundrynet.io/.well-known/oauth-authorization-server"}}
            if gating.OAUTH_EXCHANGE_ENABLED else {"schemes": ["bearer"]}),
        "protocols": {
            "mcp": {"endpoint": "https://mcp.foundrynet.io/mcp",
                    "transport": "streamable-http", "version": "2025-06-18"},
            "rest": {"endpoint": "https://forge.foundrynet.io",
                     "docs": "https://forge.foundrynet.io/docs"}},
        "provider": {"organization": "FoundryNet", "url": "https://foundrynet.io",
                     "contact": "foundrynet@proton.me"},
    }, headers={"Cache-Control": "public, max-age=300"})


@mcp.custom_route("/a2a/tasks", methods=["POST"])
async def a2a_create_task(request: "Request") -> JSONResponse:
    """Receive a task from another A2A agent and map it to a kernel call.

    Gated as the MCP tool the skill maps to, through gating.enforce_call, and
    run under the caller's own upstream identity — the same rules tools/call
    enforces, because they are the same function.
    """
    info, token = _a2a_auth(request)
    if info is None:
        return _a2a_unauthorized()
    try:
        body = await request.json()
    except Exception:
        body = {}
    skill_id = str(body.get("skill_id") or "").strip()
    params = body.get("params") or {}
    if not skill_id:
        return JSONResponse({"error": "skill_id is required"}, status_code=400)
    tool_name = _a2a_tool_for(skill_id)
    if tool_name is None:
        return JSONResponse({"error": f"Unknown skill: {skill_id}"}, status_code=400)
    try:
        enforce_call(tool_name, info)
    except ToolError as e:
        return _a2a_refused(e)
    reset = bind_caller(info, token)
    try:
        result = await _a2a_dispatch(skill_id, params)
    except TenantContextUnavailable as e:
        return _a2a_refused(e.as_tool_error())
    finally:
        release_caller(reset)
    if result is None:
        return JSONResponse({"error": f"Unknown skill: {skill_id}"}, status_code=400)
    if isinstance(result, dict) and result.get("error") == "invalid_argument":
        return JSONResponse(result, status_code=400)
    # No cost-ledger write: forge-prod writes that row under this caller's own
    # key id now that the upstream call authenticates as them. See
    # gating.log_usage for why writing it here too double-counted.
    failed = isinstance(result, dict) and bool(result.get("error") or result.get("detail"))
    import uuid as _uuid
    return JSONResponse({
        "task_id": str(_uuid.uuid4()),
        "status": "failed" if failed else "completed",
        "skill_id": skill_id,
        "result": result,
    }, status_code=200)


@mcp.custom_route("/a2a/agents", methods=["GET"])
async def a2a_list_agents(request: "Request") -> JSONResponse:
    """Discover agents connected to this kernel, in A2A shape.

    Gated as `list_agents` and run under the caller's own upstream identity:
    "agents connected to this kernel" is an account-scoped answer, and under
    the shared key it was every tenant's agents.
    """
    info, token = _a2a_auth(request)
    if info is None:
        return _a2a_unauthorized()
    try:
        enforce_call("list_agents", info)
    except ToolError as e:
        return _a2a_refused(e)
    reset = bind_caller(info, token)
    qp: dict = {}
    cap = request.query_params.get("capability")
    mt = request.query_params.get("min_trust_score")
    mid = request.query_params.get("machine_id")
    if cap:
        qp["capability"] = cap
    if mt:
        try:
            qp["min_trust_score"] = float(mt)
        except ValueError:
            pass
    if mid:
        qp["machine_id"] = mid
    try:
        discovered = await _call_forge_raw("GET", "/v1/agents/discover", params=qp)
    except TenantContextUnavailable as e:
        return _a2a_refused(e.as_tool_error())
    finally:
        release_caller(reset)
    # The kernel returns the agent list; relay it and add A2A-shaped cards.
    agents = []
    if isinstance(discovered, dict):
        agents = discovered.get("agents") or discovered.get("data") or []
    elif isinstance(discovered, list):
        agents = discovered
    a2a_agents = []
    for a in agents:
        if not isinstance(a, dict):
            continue
        caps = a.get("capabilities") or []
        a2a_agents.append({
            "name": a.get("name", ""),
            "description": a.get("description", ""),
            "capabilities": caps,
            "trust_score": a.get("trust_score"),
            "url": f"https://mcp.foundrynet.io/a2a/agents/{a.get('id')}",
            "skills": [{"id": c, "name": str(c).replace('_', ' ').title()} for c in caps],
        })
    return JSONResponse({"agents": a2a_agents, "count": len(a2a_agents)})


# ── OAuth 2.0 client-credentials (machine-to-machine) ───────────────────────
# AWS Bedrock AgentCore Gateway and Azure AI Foundry expect a standard OAuth
# client-credentials flow: POST the API key as client_secret, get a short-lived
# JWT, present it as a Bearer token. The gating middleware accepts BOTH that JWT
# and the raw key (gating.resolve_bearer), so this is purely additive.

def _oauth_disabled() -> JSONResponse:
    return JSONResponse(
        {"error": "not_implemented", "error_description": gating.OAUTH_DISABLED_MESSAGE},
        status_code=501, headers={"Cache-Control": "no-store"})


@mcp.custom_route("/oauth/token", methods=["POST"])
async def oauth_token(request: Request) -> JSONResponse:
    """RFC 6749 §4.4 token endpoint. Reads client_id/client_secret from the
    form body (client_secret_post) or a Basic auth header (client_secret_basic).
    client_secret IS the caller's Forge API key. Returns a 1-hour JWT.

    501 unless ENABLE_OAUTH_EXCHANGE=true (see gating.OAUTH_EXCHANGE_ENABLED)."""
    if not gating.OAUTH_EXCHANGE_ENABLED:
        return _oauth_disabled()
    # Body params (client_secret_post) — OAuth clients send form-urlencoded,
    # but accept JSON too for hand-rolled callers.
    ctype = request.headers.get("content-type", "")
    try:
        data = await request.json() if "application/json" in ctype else dict(await request.form())
    except Exception:
        data = {}
    grant_type    = str(data.get("grant_type") or "").strip()
    client_id     = str(data.get("client_id") or "").strip()
    client_secret = str(data.get("client_secret") or "").strip()

    # Basic auth (client_secret_basic): Authorization: Basic base64(id:secret)
    authz = request.headers.get("authorization", "")
    if authz[:6].lower() == "basic " and not client_secret:
        try:
            cid, _, csec = base64.b64decode(authz[6:].strip()).decode("utf-8").partition(":")
            client_id = client_id or cid.strip()
            client_secret = csec.strip()
        except Exception:
            pass

    if grant_type != "client_credentials":
        return JSONResponse(
            {"error": "unsupported_grant_type",
             "error_description": "only grant_type=client_credentials is supported"},
            status_code=400)
    if not oauth_enabled():
        # Signing not configured — don't imply the key is bad.
        return JSONResponse(
            {"error": "temporarily_unavailable",
             "error_description": "OAuth token issuance is not configured on this server"},
            status_code=503)
    if not client_secret:
        return JSONResponse(
            {"error": "invalid_request",
             "error_description": "client_secret (your Forge API key) is required"},
            status_code=400)

    resp = issue_access_token(client_id, client_secret)
    if resp is None:
        return JSONResponse(
            {"error": "invalid_client",
             "error_description": "client_secret is not a valid Forge API key"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="foundrynet-mcp"'})
    # RFC 6749 §5.1: token responses must not be cached.
    return JSONResponse(resp, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])
async def oauth_metadata(request: Request) -> JSONResponse:
    """RFC 8414 authorization-server metadata — AgentCore / Foundry dereference
    this to auto-discover the token endpoint and supported grant types. This is
    a machine-to-machine server, so there is no interactive authorization
    endpoint (response_types_supported is empty). 501 while the exchange is
    disabled: metadata advertising a token endpoint that refuses is the
    confusing surface G9 removed."""
    if not gating.OAUTH_EXCHANGE_ENABLED:
        return _oauth_disabled()
    return JSONResponse(
        {
            "issuer":                                 OAUTH_ISSUER,
            "token_endpoint":                         f"{OAUTH_ISSUER}/oauth/token",
            "grant_types_supported":                  ["client_credentials"],
            "token_endpoint_auth_methods_supported":  ["client_secret_post", "client_secret_basic"],
            "response_types_supported":               [],
            "scopes_supported":                       ["mcp"],
        },
        headers={"Cache-Control": "public, max-age=300"},
    )


# ── Entrypoint ───────────────────────────────────────────────────────────────

def build_dual_app():
    """Serve BOTH transports from one app:
      • Streamable HTTP at /mcp   — modern clients + Smithery's hosted gateway
      • legacy SSE at /sse (+ /messages) — existing mcp-remote configs keep working
    The streamable-http app is primary (carries /mcp + every custom_route, incl. the
    gating middleware); we graft only the two SSE transport routes onto it and chain
    both lifespans so each transport's session manager starts. New users get /mcp;
    pre-existing /sse configs (published since May) don't break."""
    import contextlib
    main_app = mcp.http_app(transport="http", path="/mcp")   # /mcp + custom routes
    sse_app = mcp.http_app(transport="sse", path="/sse")      # /sse + /messages
    for r in sse_app.routes:
        if getattr(r, "path", None) in ("/sse", "/messages"):
            main_app.router.routes.append(r)
    main_life, sse_life = main_app.router.lifespan_context, sse_app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def _dual_lifespan(app):
        async with main_life(app):
            async with sse_life(app):
                try:   # warm the aggregate so the first response's binding carries it
                    await _mcps_tool_manifest()
                except Exception:
                    logger.exception("MCPS: could not compute the tool manifest at startup")
                yield
    main_app.router.lifespan_context = _dual_lifespan
    # M4: raw-origin lockdown. Reject requests that did not arrive through
    # Cloudflare (i.e. missing the Transform-Rule-injected shared secret) before
    # they reach any route. OFF until ORIGIN_SHARED_SECRET is set, so deploying is
    # safe; /health is exempt. Lower-criticality here than forge/assay (mcp tool
    # calls already require a valid key and its cap is per-user, not per-IP), but
    # applied for edge-consistency.
    import hmac as _hmac
    from starlette.middleware.base import BaseHTTPMiddleware
    # A comma-separated list is accepted so a rotation has no window in which
    # Cloudflare and this origin disagree: "new,old", switch the Transform Rule,
    # then "new". A single value behaves exactly as before. Same rule as
    # forge-prod's guard (2026-10-26).
    _secrets = tuple(s.strip() for s in
                     os.environ.get("ORIGIN_SHARED_SECRET", "").split(",") if s.strip())

    def _origin_key_ok(presented):
        ok = False
        for s in _secrets:              # no early exit: timing hides which slot matched
            ok |= _hmac.compare_digest(presented, s)
        return ok

    class _OriginGuard(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if _secrets and not request.url.path.startswith("/health"):
                presented = (request.headers.get("x-forge-origin-key") or "").strip()
                if not (presented and _origin_key_ok(presented)):
                    return JSONResponse({"error": "bad_request"}, status_code=400)
            return await call_next(request)

    main_app.add_middleware(_OriginGuard)

    # cacheScope, the half with teeth. Every /mcp, /sse, /messages and /a2a
    # response body is derived from ONE tenant's data under ONE tenant's key, and
    # there are HTTP caches in the path: Smithery proxies user traffic through its
    # hosted gateway and mcp.foundrynet.io is Cloudflare-fronted. The transport
    # default measured on this build is `no-cache, no-transform`, which PERMITS a
    # cache to STORE the response and only requires it to revalidate — and a
    # revalidation carries the NEXT caller's key. `no-store, private` is the
    # directive that says do not keep this, and not for anyone else.
    #
    # The /.well-known/* discovery payloads are static, identical for every
    # caller and read env only for booleans, so they keep their public 5-minute
    # cache: making discovery uncacheable would cost every directory crawl a
    # cold hit for no privacy gain. The allow-list is by PREFIX of the paths that
    # are tenant-scoped, so a route added later is private by default.
    _PRIVATE_PREFIXES = ("/mcp", "/sse", "/messages", "/a2a", "/oauth/token")

    class _PrivateCacheScope(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            response = await call_next(request)
            if request.url.path.startswith(_PRIVATE_PREFIXES):
                response.headers["Cache-Control"] = "no-store, private"
                response.headers["Vary"] = "Authorization"
            return response

    main_app.add_middleware(_PrivateCacheScope)
    return main_app


if __name__ == "__main__":
    import uvicorn
    logger.info(
        f"FoundryNet MCP starting on 0.0.0.0:{PORT} "
        f"(forge={FORGE_BASE_URL}, upstream auth: per-caller key) "
        f"— dual transport: /mcp (streamable-http) + /sse (legacy)"
    )
    uvicorn.run(build_dual_app(), host="0.0.0.0", port=PORT, log_level="warning")
