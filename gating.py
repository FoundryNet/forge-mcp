"""Per-client API gating for the FoundryNet MCP server.

Each MCP client presents its own `Authorization: Bearer <Forge API key>` header
on every tool call. We validate the key against Supabase, resolve its tier, gate
the requested tool against a tier->tools ALLOWLIST, and atomically
check+increment a monthly usage counter against the per-tier cap. One function,
`enforce_call`, makes that whole decision, and both the MCP `tools/call` path and
the A2A `POST /a2a/tasks` route go through it — they used to have separate rules,
and the second route had none.

Tiers (Enterprise + attest_machine_action are deferred):
  • Free / sandbox   — the FREE_TOOLS set below, 100 calls/month. Minted
                       self-serve; `plan='sandbox'`, or legacy `free_tier=true`.
  • Metered, no card — narrowed further to TRULY_FREE_TOOLS, mirroring the REST
                       402 for a cardless metered key.
  • Pro              — every tool, 10 000 calls/month.

Tool COUNTS are deliberately not quoted here. They are asserted against
forge-prod's own meter map by tests/test_rest_mcp_parity.py, because a count in
a docstring is how this file and forge-prod came to describe two different free
tiers to the same customer.

The gate also binds the caller for the duration of the request (see
CallerIdentity): the upstream call to forge-prod is made as the CALLER, not as
this service, and refuses to run when the caller cannot be named.

Errors are surfaced via `fastmcp.exceptions.ToolError`, which the MCP
wire layer translates to `isError=true` with the error message as the
content text. The message body is a JSON string carrying:
  {error, message, current_tier?, tool?, call_count?, cap?, upgrade_url, signup_url}
so any MCP client / LLM can read the structured fields and route the user
to the right URL.

Failure modes never produce 500s — Supabase blips fail OPEN (allow the
call but log) rather than 503'ing a paying customer's workflow.
"""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

try:
    import jwt as _pyjwt            # PyJWT — optional at import so a missing dep
except Exception:                   # can't take the whole server down; OAuth just
    _pyjwt = None                   # stays disabled until the dep + secret land.

from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.server.dependencies import get_http_headers
from supabase import create_client, Client

logger = logging.getLogger("foundrynet.mcp.gating")

# ── Tier → tools (existing tool names; spec's `normalize_field` etc. map
#    1:1 by intent — see error messages and README for the spec↔code map).
# The DISCOVERY set: everything a new developer needs to see the product WORK
# before they'll pay. A dev must be able to normalize their data, identify a
# machine, check coverage, correct a mapping, read an agent card, and discover
# other agents — all on a free sandbox key over MCP. These mirror the free
# surface of the REST API so MCP and REST agree on what "free" means.
# ALIGNED TO the published rate card (forge-prod/static/pricing.html) 2026-07-27:
# every tool the page prices at $0.00 is callable on the free tier. This set is a
# SUPERSET of the page's free column by design — normalize_telemetry ($0.30/1k),
# fire_sandbox and query_webhook_history stay here as the trial allowance, since
# free-tier access is metered by the 100-calls/month cap, not by per-call price.
# A tool being in this set is NOT a claim that it costs $0; TOOL_COSTS is.
FREE_TOOLS: frozenset[str] = frozenset({
    "normalize_telemetry",     # THE first-value call — trial allowance, priced $0.30/1k (tier 1)
    "identify_machine",        # register/identify a machine — discovery, free
    "get_coverage",            # pre-flight schema introspection (the "get_schema" need)
    "correct_mapping",         # corpus-improvement signal — free so every interaction trains the corpus
    "get_agent_card",          # agent credentials/reputation — discovery, free
    "list_agents",             # agent discovery — free so agents can find each other to coordinate
    "query_machine_history",   # spec: query_machine_data + get_machine_history
    "list_automations",        # spec: get_integrations (lists configured automations)
    "create_automation",       # spec: create_trigger — free per rate card
    "activate_automation",     # spec: execute_action — free per rate card
    "list_guardrails",         # safety boundaries are NEVER paywalled
    "check_guardrail",         # dry-run safety check — free so agents always pre-check
    "query_webhook_history",   # spec: get_integrations (delivery / status)
    "fire_sandbox",            # demo-to-conversion unlock: full loop, 10 fires/key lifetime
    "prediction_accuracy",     # forecast-quality trust signal — free per rate card
    "calculate_oee",           # OEE analytics — free per rate card
    "fleet_oee",               # whole-floor OEE — free per rate card
    "energy_consumption",      # energy + cost per machine — free per rate card
    "shift_report",            # shift handover summary — free per rate card
    "set_alert",               # alert rules ride on triggers: free like create_automation
    "list_alerts",
    "delete_alert",
    "alert_history",
    # The 3.6.0 proof/record reads (owner decision 2026-12-16): free, read-only,
    # no side effects. Echoed in forge-prod `_FREE_TOOL_NAMES` in the same change.
    "forge_verify_chain",      # POST /v1/machines/{id}/chain/verify — re-verification, writes nothing
    "forge_get_proof",         # GET /v1/proofs/{nte_hash}
    "forge_list_fields",       # GET /v1/canonical-fields
    "forge_list_machines",     # GET /v1/machines
    "forge_get_records",       # GET /v1/machines/{id}/records (forge-prod #386)
    # 3.7.0 per-agent usage reads (2026-12-17): free, read-only. Echoed in
    # forge-prod `_FREE_TOOL_NAMES` and TOOL_COSTS (0.00) in the same change.
    "forge_get_agent_usage",   # GET /v1/agents/{id}/usage
    "forge_list_agent_usage",  # GET /v1/agents/usage-summary
})
# Prices in these comments are the metered truth from forge-prod TOOL_COSTS,
# which is pinned by tests/test_rest_mcp_parity.py — not a second quote to drift.
ALL_TOOLS: frozenset[str] = FREE_TOOLS | frozenset({
    # Automation lifecycle. DECLARED DIVERGENCE: forge-prod carries no meter on
    # PATCH/DELETE /v1/triggers/* and prices all three 0.00, so they are free over
    # REST and Pro-only here. Left as-is deliberately — they MUTATE, and promoting
    # a write into the free tier is a pricing decision, not a test fix. Filed as
    # LANE_REQUESTS R-10. Pinned by the parity test so it cannot change silently.
    "disable_automation",
    "delete_automation",
    "restore_automation",
    "verify_record",           # spec: settle_machine_work (Pro tier; FREE since forge-prod #380, no meter)
    "predict",                 # TimesFM forecast (Pro — runs ML inference, $3.00/action, predict_event)
    "predict_breach",          # parametric-insurance threshold-breach primitive (Pro — $3.00/action, predict_event)
    "remaining_life",          # remaining-useful-life estimate (Pro — $3.00/action, predict_event)
    "health_index",            # composite multi-sensor health (Pro — $2.00/action, health_index_event)
    "diagnose_machine",        # LLM root-cause analysis (Pro — $3.00/action, diagnose_event)
    "fleet_health",            # fleet health dashboard (Pro — $7.50/action, fleet_health_event)
    "predict_batch",           # fleet-scale batch prediction (Pro — $3.00/call, predict_event)
    # detect_anomalies: owner decision 2026-12-16 classes it BILLED, so it is
    # Pro-only on MCP. forge-prod has no meter and no price for POST /v1/anomaly
    # yet, so it is still free over REST: declared in the parity test's
    # DECLARED_NARROWER until a price lands in forge-prod.
    "detect_anomalies",
    "machine_intelligence",    # full-stack machine analysis — chains TimesFM inference, so
    #   Pro-only here; forge-prod gates it with _require_perm(PERM_PREDICT) + the
    #   prediction rate limiter rather than with a meter, and prices it 0.00.
    # 3.6.0 writes: Pro-only (owner decision 2026-12-16, "billed/write").
    "forge_register_webhook",  # POST /v1/webhooks — write (no REST meter)
    "forge_attest_readings",   # POST /v1/attest/readings — write, $0.25 / 1,000 readings
    #   (attest_reading_event). forge-prod's gate maps this path to normalize_call,
    #   which a sandbox key may call; MCP keeping it Pro-only is the conservative side.
})

# Tools that are free on EVERY tier, including a metered account with no card on
# file. Mirrors forge-prod's free_tools exactly. A metered (fnet_) key without a
# payment method is limited to these — every other tool returns payment_required,
# identical to the REST 402. (The free/sandbox tier still gets the wider
# FREE_TOOLS set, including normalize, up to its monthly allowance.)
TRULY_FREE_TOOLS: frozenset[str] = frozenset({
    "identify_machine", "get_coverage", "correct_mapping", "get_agent_card",
})

FREE_CAP = int(os.environ.get("MCP_FREE_CAP", "100"))
PRO_CAP  = int(os.environ.get("MCP_PRO_CAP",  "10000"))

# fire_sandbox is the demo-to-conversion unlock — it's in FREE_TOOLS so any
# valid key can call it, but it carries its own lifetime cap (not monthly)
# so a single key can't pin the sandbox endpoint forever. Stored in the
# same forge_mcp_usage table using month='sandbox-lifetime' so the existing
# atomic check+increment RPC works unchanged.
SANDBOX_FIRE_CAP   = int(os.environ.get("MCP_SANDBOX_FIRE_CAP", "10"))
SANDBOX_MONTH_KEY  = "sandbox-lifetime"

# The pricing/signup pages live on forge.foundrynet.io — foundrynet.io/pricing
# is a 404, so pointing an upgrade CTA there is a closed door on a paying
# customer. Defaults corrected here AND the Railway env vars are updated to match.
PRICING_URL = os.environ.get("MCP_PRICING_URL", "https://forge.foundrynet.io/pricing")
SIGNUP_URL  = os.environ.get("MCP_SIGNUP_URL",  "https://forge.foundrynet.io/")

API_KEY_PREFIX = "fnet_"   # legacy default — kept for cosmetic error-message refs

# Every Forge key namespace the MCP server accepts. It used to be fnet_-only,
# which rejected every forge_prod_/forge_sandbox_/forge_monitor_/forge_agent_
# key the main product now mints — i.e. a paying Runtime customer's key was
# denied at the door. All of these resolve through the same forge_api_keys
# SHA256 hash lookup, so validation is identical; only the tier differs.
ACCEPTED_KEY_PREFIXES = ("fnet_", "forge_prod_", "forge_sandbox_",
                         "forge_monitor_", "forge_agent_")

# ── OAuth 2.0 client-credentials (RFC 6749 §4.4) config ──────────────────────
# Machine-to-machine flow AWS Bedrock AgentCore Gateway + Azure AI Foundry
# expect: the caller POSTs its Forge API key as `client_secret` to /oauth/token
# and gets back a short-lived HS256 JWT it then presents as a normal Bearer
# token. The MCP auth path accepts BOTH the JWT and the raw key (see
# resolve_bearer) so existing `Authorization: Bearer forge_prod_…` clients are
# untouched. Signing is disabled (issue returns None, resolve falls back to key
# lookup) until BOTH PyJWT is importable AND MCP_JWT_SECRET is set — so a
# half-configured deploy degrades to today's key-only behavior, never a 500.
JWT_SECRET      = (os.environ.get("MCP_JWT_SECRET") or "").strip()
JWT_ALG         = "HS256"
JWT_TTL_SECONDS = int(os.environ.get("MCP_JWT_TTL", "900"))    # 15 min (M8: bound the
#   window in which a revoked key's already-minted token can still be used, even
#   if the per-call revocation re-check below fails open during a DB outage).
OAUTH_ISSUER    = (os.environ.get("MCP_OAUTH_ISSUER")
                   or "https://mcp.foundrynet.io").rstrip("/")


# OFF by default (MCP audit G9, 2026-10-30). Every tool call made with a JWT is
# refused (`enforce_call`: a JWT carries a key id, not a key forge-prod accepts,
# so the call cannot be scoped to the caller's tenant), which meant /oauth/token
# minted credentials that could call nothing. Until a real token exchange
# exists, issuance AND acceptance stay off. Set ENABLE_OAUTH_EXCHANGE=true (with
# MCP_JWT_SECRET) to turn the existing flow back on. Read at import; a module
# attribute so a test can flip it.
OAUTH_EXCHANGE_ENABLED = (os.environ.get("ENABLE_OAUTH_EXCHANGE") or "false").strip().lower() == "true"
OAUTH_DISABLED_MESSAGE = (
    "OAuth token exchange not yet available. Authenticate with "
    "`Authorization: Bearer <your Forge API key>`.")


def oauth_enabled() -> bool:
    """True only when the exchange is switched on AND JWTs can actually be
    signed/verified."""
    return bool(OAUTH_EXCHANGE_ENABLED and _pyjwt and JWT_SECRET)


_client: Optional[Client] = None


def _supabase() -> Optional[Client]:
    """Lazy Supabase client. Returns None if credentials aren't configured;
    callers MUST treat that as fail-open so the server still works as
    today during the rollout window before SUPABASE_* env vars land."""
    global _client
    if _client is not None:
        return _client
    url = os.environ.get("SUPABASE_URL", "").strip()
    key = os.environ.get("SUPABASE_SERVICE_KEY", "").strip()
    if not (url and key):
        logger.warning("gating: SUPABASE_URL/SUPABASE_SERVICE_KEY not set — gating disabled (fail open)")
        return None
    try:
        _client = create_client(url, key)
    except Exception as e:
        logger.warning(f"gating: Supabase client init failed: {type(e).__name__}: {e}")
        return None
    return _client


def _hash_api_key(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _current_month_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


# ── Key validation + tier resolution ─────────────────────────────────────────

def _parse_ts(val) -> Optional[datetime]:
    """Parse a Supabase timestamptz into an aware datetime, else None. Never raises."""
    if not val:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    try:
        s = str(val).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _tier_for_row(row: dict) -> str:
    """Map a forge_api_keys row to 'free' or 'pro'.

    Prefer the `plan` column, which forge-prod sets for all current key
    namespaces (production/monitoring = pro, sandbox = free). forge_agent_
    keys carry their parent account's plan, so they inherit its tier here.
    Fall back to free_tier / is_demo for legacy fnet_ keys that have no plan.
    """
    plan = (row.get("plan") or "").strip().lower()
    if plan in ("production", "monitoring"):
        return "pro"
    if plan == "sandbox":
        return "free"
    return "free" if (row.get("free_tier") or row.get("is_demo")) else "pro"


def validate_key(token: str) -> Optional[dict]:
    """Return {user_id, tier, key_id} on a hit, None on any miss.

    Accepts every Forge key namespace (fnet_/forge_prod_/forge_sandbox_/
    forge_monitor_/forge_agent_). Mirrors forge-prod's `_lookup_api_key_user`:
    a key is live when status is 'active', OR 'rotating' and still inside its
    grace window, AND not past expires_at — so rotated keys keep working during
    their 24h grace and a paying customer's forge_prod_ key authenticates.
    """
    token = (token or "").strip()
    if not token.startswith(ACCEPTED_KEY_PREFIXES):
        return None
    client = _supabase()
    if client is None:
        return None
    try:
        h = _hash_api_key(token)
        r = (client.table("forge_api_keys")
             .select("id,user_id,status,is_demo,free_tier,plan,stripe_customer_id,"
                     "stripe_subscription_id,rotation_grace_until,expires_at")
             .eq("key_hash", h)
             .in_("status", ["active", "rotating"])
             .limit(1)
             .execute())
    except Exception as e:
        logger.warning(f"gating: validate_key Supabase failure: {type(e).__name__}: {e}")
        return None
    rows = r.data or []
    if not rows:
        return None
    row = rows[0]
    now = datetime.now(timezone.utc)
    # Hard expiry (opt-in; NULL = never) — mirror forge-prod's lazy expiry.
    exp = _parse_ts(row.get("expires_at"))
    if exp is not None and now > exp:
        return None
    # Rotation grace: a 'rotating' key is live only inside its window.
    if row.get("status") == "rotating":
        grace = _parse_ts(row.get("rotation_grace_until"))
        if grace is None or now > grace:
            return None
    return {
        "user_id":            row["user_id"],
        "tier":               _tier_for_row(row),
        "key_id":             row["id"],
        # Plan + customer let the middleware apply the SAME payment-method gate
        # forge-prod applies on REST, so a metered (fnet_) key can't run paid
        # tools free over MCP. forge_agent_ keys inherit the parent plan but
        # carry no customer of their own — resolved from the account downstream.
        "plan":               (row.get("plan") or "").strip().lower(),
        "stripe_customer_id": row.get("stripe_customer_id"),
    }


# ── OAuth: mint + verify JWT access tokens ───────────────────────────────────

def issue_access_token(client_id: str, client_secret: str) -> Optional[dict]:
    """client_credentials grant. `client_secret` IS a Forge API key: validate
    it, then mint a 1-hour HS256 JWT. Returns the RFC 6749 §5.1 token response,
    or None when the key is invalid or signing isn't configured (the caller
    maps None → invalid_client)."""
    if not oauth_enabled():
        return None
    info = validate_key(client_secret)
    if info is None:
        return None
    now = int(time.time())
    claims = {
        "sub":       info["user_id"],
        "tier":      info["tier"],
        "key_id":    info["key_id"],
        # Carry the billing context so the payment-method gate applies to OAuth
        # callers exactly as it does to raw-key callers (bounded by the short TTL).
        "plan":      info.get("plan") or "",
        "cust":      info.get("stripe_customer_id"),
        "client_id": (client_id or "").strip() or info["user_id"],
        "iss":       OAUTH_ISSUER,
        "iat":       now,
        "exp":       now + JWT_TTL_SECONDS,
        "scope":     "mcp",
    }
    token = _pyjwt.encode(claims, JWT_SECRET, algorithm=JWT_ALG)
    if isinstance(token, bytes):        # PyJWT <2 returned bytes
        token = token.decode("utf-8")
    return {
        "access_token": token,
        "token_type":   "Bearer",
        "expires_in":   JWT_TTL_SECONDS,
        "scope":        "mcp",
    }


def _resolve_jwt(token: str) -> Optional[dict]:
    """If `token` is a JWT this server signed, verify signature + expiry and
    return caller info; otherwise None (so the caller falls back to key
    lookup). A JWT is exactly three base64url segments, so anything without
    two dots can't be one — skip the decode attempt entirely for raw keys."""
    if not oauth_enabled() or token.count(".") != 2:
        return None
    try:
        claims = _pyjwt.decode(
            token, JWT_SECRET, algorithms=[JWT_ALG],
            options={"require": ["exp", "sub"], "verify_aud": False},
        )
    except Exception:
        # Bad signature / expired / malformed — not a token we honor. Fall back
        # to treating the string as a raw key (it won't match, but that path
        # owns the invalid-credential error message).
        return None
    uid = claims.get("sub")
    if not uid:
        return None
    # M8: a JWT is only as trustworthy as the key it was minted from. Re-check
    # that the underlying key has not been revoked since — otherwise a revoked
    # key's token would stay valid for its whole TTL. Fail-open on DB error to
    # match this module's availability-first posture (the shortened TTL bounds
    # that window); fail-closed on a definitive "key no longer live".
    if not _key_id_live(claims.get("key_id")):
        return None
    return {
        "user_id":            uid,
        "tier":               claims.get("tier") or "free",
        "key_id":             claims.get("key_id"),
        "plan":               (claims.get("plan") or "").strip().lower(),
        "stripe_customer_id": claims.get("cust"),
        "via":                "jwt",
    }


def _key_id_live(key_id: Optional[str]) -> bool:
    """True if forge_api_keys row `key_id` is still usable (active, or rotating
    within grace, and not past hard expiry). Mirrors validate_key's liveness
    rules but keyed on the id carried in a JWT. Fail-OPEN on DB unreachability
    (return True) so a momentary outage doesn't break paying clients; fail-CLOSED
    (return False) on a definitive revoked/expired/missing row."""
    if not key_id:
        return False
    client = _supabase()
    if client is None:
        return True  # can't check → don't break auth (TTL bounds exposure)
    try:
        r = (client.table("forge_api_keys")
             .select("id,status,rotation_grace_until,expires_at")
             .eq("id", key_id)
             .in_("status", ["active", "rotating"])
             .limit(1)
             .execute())
    except Exception as e:
        logger.warning(f"gating: _key_id_live failure: {type(e).__name__}: {e}")
        return True  # DB error → fail open
    rows = r.data or []
    if not rows:
        return False  # revoked / deleted / status no longer active|rotating
    row = rows[0]
    now = datetime.now(timezone.utc)
    exp = _parse_ts(row.get("expires_at"))
    if exp is not None and now > exp:
        return False
    if row.get("status") == "rotating":
        grace = _parse_ts(row.get("rotation_grace_until"))
        if grace is None or now > grace:
            return False
    return True


def resolve_bearer(token: str) -> Optional[dict]:
    """Accept BOTH auth methods on a `Authorization: Bearer …` header:
    an OAuth JWT (checked first — verify signature) OR a raw Forge API key
    (fallback). Returns {user_id, tier, …} or None. This is the single entry
    point the gating middleware uses so both paths gate identically.

    `via` is always set — 'jwt' or 'key' — because the caller's upstream
    identity depends on it: a raw key can be presented to forge-prod on the
    caller's behalf, a JWT cannot (it carries key_id, not the key).
    """
    token = (token or "").strip()
    if not token:
        return None
    via_jwt = _resolve_jwt(token)
    if via_jwt is not None:
        return via_jwt
    info = validate_key(token)
    if info is not None:
        info["via"] = "key"
    return info


# ── Caller identity, carried to the upstream hop ─────────────────────────────
# forge-prod scopes every row it returns to the identity on the request. This
# proxy used to put its own shared key on every upstream call and name no
# caller, so every MCP tenant read and wrote inside ONE Forge account —
# `fleet_oee`, `shift_report`, `list_agents` and `prediction_accuracy` take no
# machine argument at all and returned that whole shared account, to any key,
# including a free sandbox key. The tenant is now carried from the door to the
# wire in a ContextVar, and the upstream hop REFUSES to run when it is absent:
# a proxied call with no tenant is a call that would execute as everyone.

@dataclass(frozen=True)
class CallerIdentity:
    """Who the tool call is FOR, resolved once at the door.

    `upstream_key` is the caller's own Forge API key, present only when the
    caller authenticated with one. It never appears in a log line, an error
    payload or a ledger row — only in the Authorization header of the upstream
    request it belongs to.

    `repr=False` on that field is not decoration. Nothing prints this object
    today, but a frozen dataclass's generated `repr` would include the live
    customer credential, and it is one `tracebacks_show_locals=True`, one error
    reporter, or one `logger.debug(f"{caller}")` away from a key in a log line.
    """
    key_id: str
    user_id: str
    entitlement: str
    via: str
    upstream_key: Optional[str] = field(default=None, repr=False)

    @property
    def can_scope_upstream(self) -> bool:
        return bool(self.upstream_key)


_CALLER: contextvars.ContextVar[Optional[CallerIdentity]] = contextvars.ContextVar(
    "forge_mcp_caller", default=None)


def current_caller() -> Optional[CallerIdentity]:
    return _CALLER.get()


def bind_caller(info: dict, token: str) -> Any:
    """Bind the resolved caller for the duration of this request.

    Returns the ContextVar reset token. The raw bearer is kept ONLY when the
    resolver NAMED the method as a raw Forge API key. A JWT is not a credential
    forge-prod accepts, so storing it would create an upstream identity that
    cannot be used — and an auth method that names itself nothing at all must
    not inherit the permissive branch. `resolve_bearer` always sets `via`;
    defaulting the unknown case to "key" would mean a future auth path that
    forgot to set it silently forwarded whatever string the caller presented.
    """
    via = (info.get("via") or "").strip().lower()
    return _CALLER.set(CallerIdentity(
        key_id=info.get("key_id") or "",
        user_id=info.get("user_id") or "",
        entitlement=info.get("_entitlement") or info.get("tier") or "free",
        via=via,
        upstream_key=token if via == "key" else None,
    ))


def release_caller(reset_token: Any) -> None:
    try:
        _CALLER.reset(reset_token)
    except Exception:
        _CALLER.set(None)


class TenantContextUnavailable(RuntimeError):
    """Raised at the upstream hop when the caller cannot be named.

    Deliberately not a soft fallback. The only fallback available is the
    shared proxy key, and running a tenant's request under it is the exposure
    this class exists to prevent. Missing context never becomes assumed
    context.
    """

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason
        self.detail = detail

    def as_tool_error(self) -> ToolError:
        return _err({
            "error":   "tenant_context_unavailable",
            "message": self.detail,
            "reason":  self.reason,
        })


def upstream_identity() -> tuple[str, str]:
    """(bearer, caller_key_id) for the upstream call, or raise.

    `caller_key_id` is forge-prod's `x-forge-caller-key-id`, which it already
    reads in `_meter_attribution` — a forge_api_keys.id, not a secret, and
    useless to anyone not already authenticated as the proxy.
    """
    caller = current_caller()
    if caller is None:
        raise TenantContextUnavailable(
            "no_caller_bound",
            "This request reached the upstream hop with no caller bound, so it "
            "would have executed under the shared proxy identity. Refused.")
    if not caller.key_id:
        raise TenantContextUnavailable(
            "caller_unidentified",
            "The caller could not be named to forge-prod, so the call cannot be "
            "scoped or attributed to a tenant. Refused.")
    if not caller.can_scope_upstream:
        raise TenantContextUnavailable(
            "oauth_token_cannot_be_scoped",
            "This call authenticated with an OAuth access token, which carries a "
            "key id but not a Forge API key, so it cannot be presented to "
            "forge-prod on your behalf. Re-authenticate with "
            "`Authorization: Bearer <your Forge API key>` for tenant-scoped "
            "tools.")
    return caller.upstream_key, caller.key_id


# ── Rate-limit counter (atomic RPC) ──────────────────────────────────────────

def check_and_increment(user_id: str, tier: str) -> tuple[bool, int, int]:
    """Atomically check the monthly cap, then increment if under it.
    Returns (allowed, new_call_count, cap). Fails OPEN on Supabase errors
    so a momentary outage never breaks paying clients."""
    cap = PRO_CAP if tier == "pro" else FREE_CAP
    client = _supabase()
    if client is None:
        return (True, 0, cap)
    try:
        r = client.rpc("increment_mcp_usage", {
            "p_user_id": user_id,
            "p_month":   _current_month_utc(),
            "p_cap":     cap,
        }).execute()
    except Exception as e:
        logger.warning(f"gating: increment_mcp_usage RPC failed: {type(e).__name__}: {e}")
        return (True, 0, cap)
    rows = r.data or []
    if not rows:
        return (True, 0, cap)
    row = rows[0]
    return (bool(row.get("allowed")), int(row.get("call_count") or 0), int(row.get("cap") or cap))


# ── Error payloads (JSON-encoded into ToolError messages) ────────────────────

def _err(payload: dict) -> ToolError:
    return ToolError(json.dumps(payload))


def _err_no_auth() -> ToolError:
    return _err({
        "error":      "missing_api_key",
        "message":    f"Authorization: Bearer <api_key> required. Sign up free at {SIGNUP_URL}",
        "signup_url": SIGNUP_URL,
    })


def _err_invalid_key() -> ToolError:
    return _err({
        "error":      "invalid_api_key",
        "message":    f"API key not recognized or revoked. Mint a new key at {SIGNUP_URL}",
        "signup_url": SIGNUP_URL,
    })


def _err_unknown_tool(tool_name: str) -> ToolError:
    """A tool name that doesn't exist at all — NEVER route this to the paywall.
    A typo must read as 'unknown tool', not 'pay us'."""
    return _err({
        "error":   "unknown_tool",
        "message": (f"'{tool_name}' is not a Forge tool. Call tools/list to see "
                    f"the available tools."),
        "tool":    tool_name,
    })


def _err_tier(tool_name: str, tier: str) -> ToolError:
    msg = (
        f"{tool_name} requires Forge Runtime ($999/month). Try `fire_sandbox` "
        f"for free to see the full watch→fire→settle loop (10 lifetime fires per "
        f"key, no card), or upgrade for unlimited at {PRICING_URL}"
    )
    return _err({
        "error":         "tool_requires_upgrade",
        "message":       msg,
        "tool":          tool_name,
        "current_tier":  tier,
        "required_tier": "runtime",
        "free_demo":     "fire_sandbox",
        "upgrade_url":   PRICING_URL,
    })


def _err_sandbox_exhausted(count: int) -> ToolError:
    return _err({
        "error":        "sandbox_cap_reached",
        "message":      (f"fire_sandbox cap reached ({count}/{SANDBOX_FIRE_CAP} lifetime fires "
                         f"on this key). The full loop is unlimited on Pro — {PRICING_URL}"),
        "tool":         "fire_sandbox",
        "call_count":   count,
        "cap":          SANDBOX_FIRE_CAP,
        "upgrade_url":  PRICING_URL,
    })


def _err_rate(tier: str, count: int, cap: int) -> ToolError:
    return _err({
        "error":        "rate_limit_exceeded",
        "message":      (f"Monthly cap of {cap:,} tool calls reached on {tier} tier. "
                         f"Upgrade at {PRICING_URL}"),
        "current_tier": tier,
        "call_count":   count,
        "cap":          cap,
        "upgrade_url":  PRICING_URL,
    })


def _err_payment_required(tool_name: str, entitlement: str = "metered_unpaid") -> ToolError:
    """402 for a caller that may not call this tool, on either gated tier.

    Every tool list here is DERIVED from the frozensets the gate actually
    enforces. It used to be prose, and the prose was wrong: it told developers a
    sandbox key covers "normalize, predict, and fleet health" when `predict` and
    `fleet_health` are Pro-only — so the refusal that was supposed to unblock
    someone walked them straight into a second 402. `free_tools` was wrong in the
    other direction too: it always returned TRULY_FREE_TOOLS, understating a
    sandbox key's surface by fifteen tools.

    Both lists are now caller-accurate:
      * `free_tools`    — what THIS key can call right now
      * `sandbox_tools` — what a no-card forge_sandbox_ key covers

    If a tool moves between FREE_TOOLS and ALL_TOOLS, this message follows it.
    Nothing here is hand-maintained.
    """
    if entitlement == "free":
        # A sandbox key that reached for a Pro tool. It is not "unpaid" — it has
        # a real free surface; say what that surface is instead of implying none.
        callable_now = sorted(FREE_TOOLS)
        msg = (f"{tool_name} requires a paid plan. Your forge_sandbox_ key covers "
               f"{len(callable_now)} tools free (listed in free_tools), up to "
               f"{FREE_CAP} calls/month. Add a payment method at {PRICING_URL} "
               f"to enable {tool_name}.")
    else:
        # Metered (fnet_) key with no card: narrowed to the truly-free surface.
        callable_now = sorted(TRULY_FREE_TOOLS)
        msg = (f"{tool_name} is a paid tool and this metered (fnet_) key has no "
               f"payment method on file. Add one at {PRICING_URL} to enable it, or "
               f"evaluate with no card on a free forge_sandbox_ key, which covers "
               f"{len(FREE_TOOLS)} tools including normalize_telemetry "
               f"(listed in sandbox_tools) up to {FREE_CAP} calls/month.")
    return _err({
        "error":         "payment_method_required",
        "message":       msg,
        "tool":          tool_name,
        "free_tools":    callable_now,
        "sandbox_tools": sorted(FREE_TOOLS),
        "upgrade_url":   PRICING_URL,
    })


# ── Per-tool cost ledger (forge_api_usage) ───────────────────────────────────
# Canonical per-call USD price by MCP tool name. MUST stay in sync with
# forge-prod/api.py TOOL_COSTS. Free tools are 0.00 but STILL logged so a
# customer sees total call volume even on free tools. This ledger is VISIBILITY
# ONLY (read by GET /v1/usage/summary); it NEVER charges — Stripe metering on
# forge-prod (which honours the flat-plan exemption) is the sole charge path.
# ALIGNED TO forge-prod/api.py TOOL_COSTS, read out of its source and compared
# entry-by-entry by tests/test_rest_mcp_parity.py — this is no longer a promise
# in a comment. 13 of 34 entries had drifted when that test was first run
# (2026-10-08): every paid tool. forge-prod was corrected to the metered truth on
# 2026-09-04 and this copy was not, so the usage summary quoted MCP callers
# prices from 2.5x too high (machine_intelligence $1.00 against a metered $0.00)
# to half the real figure (predict $0.05 against $0.10). forge-prod wins, because
# it is the side that actually fires the Stripe meter.
# PER ACTION since 2026-12-09 (owner decision; per 1,000 from 2026-12-07): each
# agent-action value below is the price of one call, equal to forge-prod
# billing.METER_UNIT_CENTS / 100. normalize_telemetry keeps its own graduated
# ladder ($0.30 / $0.20 / $0.06 per 1k, breaks at 100M / 500M); its value is
# the tier-1 unit rate. Attest readings ($0.25/1k), trigger fires ($0.50 each)
# and batch settlements ($7.50 each) have no MCP tool, so no entry here.
# (Attest readings gained one in 3.6.0: forge_attest_readings, below.)
TOOL_COSTS: dict[str, float] = {
    # ── Paid (must match the rate card to the cent) ──────────────────────────
    "normalize_telemetry": 0.0003,
    "predict": 3.00,             # $3.00 / action  predict_event
    "predict_breach": 3.00,      # $3.00 / action  predict_event
    "remaining_life": 3.00,      # $3.00 / action  predict_event
    "detect_anomalies": 0.00,
    "verify_record": 0.00,       # FREE (forge-prod #380, 2026-12-08); still Pro-tier
    "health_index": 2.00,        # $2.00 / action  health_index_event
    "diagnose_machine": 3.00,    # $3.00 / action  diagnose_event
    "fleet_health": 7.50,        # $7.50 / action  fleet_health_event
    "predict_batch": 3.00,       # $3.00 / call, any batch size  predict_event
    "machine_intelligence": 0.00,
    # ── Free (logged at 0.00 so call volume stays visible) ───────────────────
    "identify_machine": 0.00,
    "get_coverage": 0.00,
    "correct_mapping": 0.00,
    "calculate_oee": 0.00,
    "fleet_oee": 0.00,
    "energy_consumption": 0.00,
    "shift_report": 0.00,
    "get_agent_card": 0.00,
    "list_agents": 0.00,
    "list_guardrails": 0.00,
    "check_guardrail": 0.00,
    "prediction_accuracy": 0.00,
    "create_automation": 0.00,
    "activate_automation": 0.00,
    "list_automations": 0.00,
    "query_machine_history": 0.00,
    "fire_sandbox": 0.00,
    # In ALL_TOOLS and callable, but previously missing from this ledger — so
    # their call volume never reached /v1/usage/summary. Free. Kept byte-identical
    # to forge-prod/api.py TOOL_COSTS.
    "delete_automation": 0.00,
    "disable_automation": 0.00,
    "restore_automation": 0.00,
    "query_webhook_history": 0.00,
    "set_alert": 0.00,
    "list_alerts": 0.00,
    "delete_alert": 0.00,
    "alert_history": 0.00,
    # 3.6.0. NOT YET IN forge-prod TOOL_COSTS, and forge-prod's
    # `_endpoint_to_tool` maps none of these paths to these names: five log no
    # ledger row at all, and POST /v1/attest/readings logs as
    # `normalize_telemetry` (its gate meter is normalize_call) although it
    # BILLS on attest_reading_event. Listed in
    # test_rest_mcp_parity.MCP_ONLY_PRICED until forge-prod adds them.
    "forge_verify_chain": 0.00,
    "forge_get_proof": 0.00,
    "forge_list_fields": 0.00,
    "forge_list_machines": 0.00,
    "forge_get_records": 0.00,
    "forge_get_agent_usage": 0.00,
    "forge_list_agent_usage": 0.00,
    "forge_register_webhook": 0.00,
    # Per READING, like normalize's per-NTE unit rate: $0.25 / 1,000 readings,
    # billing.METER_UNIT_CENTS[attest_reading_event] = 25.
    "forge_attest_readings": 0.00025,
}


def _insert_usage_row(key_id: str, tool_name: str, cost: float) -> None:
    """Synchronous single-row insert into forge_api_usage (runs off-thread).
    Uses the service-key client, so RLS (service_role-only) is satisfied."""
    client = _supabase()
    if client is None:
        return
    try:
        client.table("forge_api_usage").insert({
            "api_key_id": key_id,
            "tool_name":  tool_name,
            "cost_usd":   round(float(cost or 0.0), 4),
        }).execute()
    except Exception as e:
        logger.debug(f"gating: usage ledger insert skipped: {type(e).__name__}: {e}")


async def log_usage(key_id: Optional[str], tool_name: str, cost: float) -> None:
    """RETIRED. forge-prod writes this row now, and writing it here too puts the
    same call in `forge_api_usage` twice.

    This existed because the proxy authenticated as itself: forge-prod skipped
    its own ledger write for a call carrying a proven `X-Forge-Origin: mcp`
    ("the MCP gating middleware logs those under the real caller's key, so
    logging here would mis-attribute and double-count"), and this function was
    the half that did the logging.

    Both halves of that arrangement are gone. The proxy now presents the
    CALLER's key, so forge-prod's `_trusted_origin_label` does not honour the
    origin claim — a customer key carries no `metadata.trusted_origin` — the
    skip condition `_origin != "mcp"` is true, and forge-prod logs the row
    itself, under the caller's own key id, with its abstention-aware cost. Two
    writers, one table, the same `api_key_id`: `GET /v1/usage/summary` would sum
    every MCP call twice, at two different prices, and forge-prod's own comment
    names that outcome — "the ledger and the meter disagreeing is how a customer
    comes to be invoiced one number and shown another."

    Kept as a no-op rather than deleted so an older call site cannot silently
    resurrect the second writer. Found by independent review of the tenancy
    change, 2026-10-08; asserted by tests/test_cost_ledger_single_writer.py.
    """
    return


# ── The middleware itself ────────────────────────────────────────────────────

# ── Payment-method gate (shared source of truth with forge-prod: Stripe) ─────
# Mirrors forge-prod/api.py _customer_has_pm + _account_customer_id so a metered
# fnet_ key is metered IDENTICALLY on MCP and REST. Both checks fail OPEN (treat
# as entitled) on any error — a billing hiccup or an unset STRIPE_SECRET_KEY must
# never break a live client; it only leaves the gate permissive until configured.

_pm_cache: dict = {}
_PM_TTL_S = 300
_acct_cust_cache: dict = {}
_ACCT_CUST_TTL_S = 300


def _customer_has_pm(customer_id: Optional[str]) -> bool:
    """Whether a Stripe customer has a usable card. Cached 5 min. Fail-OPEN."""
    if not customer_id:
        return False
    now = time.time()
    hit = _pm_cache.get(customer_id)
    if hit and (now - hit[0]) < _PM_TTL_S:
        return hit[1]
    ok = True
    try:
        import stripe
        stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")
        cust = stripe.Customer.retrieve(customer_id)
        inv = getattr(cust, "invoice_settings", None)
        dm = getattr(inv, "default_payment_method", None) if inv else None
        if dm:
            ok = True
        else:
            pms = stripe.PaymentMethod.list(customer=customer_id, type="card", limit=1)
            ok = bool(getattr(pms, "data", []))
    except Exception as e:
        logger.info(f"gating: PM check failed for {customer_id} ({type(e).__name__}) — fail-open")
        ok = True
    _pm_cache[customer_id] = (now, ok)
    return ok


def _account_customer_id(user_id: Optional[str]) -> Optional[str]:
    """Stripe customer_id for an ACCOUNT (forge_users), cached 5 min. Lets an
    forge_agent_ key — which inherits the parent plan but has no customer of its
    own — resolve the owning account's billing. Fail-soft to None."""
    if not user_id:
        return None
    now = time.time()
    hit = _acct_cust_cache.get(user_id)
    if hit and (now - hit[0]) < _ACCT_CUST_TTL_S:
        return hit[1]
    cust = None
    client = _supabase()
    if client is not None:
        try:
            row = (client.table("forge_users").select("stripe_customer_id")
                   .eq("id", user_id).limit(1).execute().data or [{}])[0]
            cust = row.get("stripe_customer_id")
        except Exception as e:
            logger.info(f"gating: account customer lookup failed for {user_id}: {type(e).__name__}")
    _acct_cust_cache[user_id] = (now, cust)
    return cust


def _entitlement(info: dict) -> str:
    """Collapse a caller's plan + card status into a gating decision:
      'pro'            — metered WITH a card, or a flat paid plan → all tools
      'metered_unpaid' — metered (fnet_) with NO card → only TRULY_FREE_TOOLS
      'free'           — sandbox / legacy free_tier → FREE_TOOLS on the free cap
    Keeps MCP metering identical to forge-prod's REST payment gate."""
    plan = (info.get("plan") or "").strip().lower()
    if plan == "metered":
        cust = info.get("stripe_customer_id") or _account_customer_id(info.get("user_id"))
        if cust and not _customer_has_pm(cust):
            return "metered_unpaid"
        return "pro"   # card on file, or customer unresolvable → fail-open
    # sandbox → free; production/monitoring/runtime → pro; legacy → info['tier'].
    return info.get("tier") or "free"


# ── cacheScope: private ──────────────────────────────────────────────────────
# Every tool result here is tenant-scoped: it is derived from ONE caller's
# machines under ONE caller's key. Nothing in it may be served to a second
# caller by anything in the path — and the path has caches in it. Smithery
# proxies user traffic through its own hosted gateway, and mcp.foundrynet.io is
# Cloudflare-fronted.
#
# The MCP 2026-07-28 spec gives this a name, `cacheScope`, as a first-class
# field on a tool result. MEASURED on the pinned line (fastmcp 3.4.8, mcp SDK
# `LATEST_PROTOCOL_VERSION = "2025-11-25"`, 2026-10-08): neither library knows
# the string `cacheScope` anywhere, and the 2026-07-28 revision is not
# implemented at all. The native field is therefore NOT achievable under
# `fastmcp<4`, and the pin exists because 4.x is a beta that drops the 3.x
# compat shims this server's tool surface is built on. That gap is declared, not
# papered over: see tests/test_cache_scope.py, which asserts the gap still
# exists so that closing it is a deliberate act.
#
# What IS achievable, and is done, has two parts:
#   1. `_meta.cacheScope = "private"` on every tool result. `_meta` is the
#      protocol's sanctioned extension point and round-trips today, so a
#      2026-07-28-aware intermediary reads the declaration even though the
#      library cannot type it.
#   2. `Cache-Control: no-store, private` on the HTTP response (see
#      mcp_server.build_dual_app). This is the half with teeth: the transport
#      default measured on this build was `no-cache, no-transform`, which
#      PERMITS an intermediary to store the response and merely requires
#      revalidation. For a tenant-scoped body, storage is the problem.
CACHE_SCOPE_PRIVATE = "private"


def _mark_private(result: Any) -> Any:
    """Attach the private cache scope to a tool result, in place, fail-soft.

    A result shape that cannot carry `_meta` is returned untouched rather than
    raising: the HTTP header in part 2 still covers it, and a failed annotation
    must never turn a successful tool call into an error.
    """
    try:
        meta = getattr(result, "meta", None)
        if meta is None:
            result.meta = {"cacheScope": CACHE_SCOPE_PRIVATE}
        elif isinstance(meta, dict):
            meta.setdefault("cacheScope", CACHE_SCOPE_PRIVATE)
    except Exception:
        pass
    return result


def enforce_call(tool_name: str, info: dict) -> tuple[str, int, int]:
    """THE gate. Existence, entitlement, then the counter. Returns
    (tier, call_count, cap); raises ToolError on any refusal.

    Extracted from the middleware so the MCP `tools/call` path and the A2A
    `POST /a2a/tasks` path enforce the SAME rules. They did not: A2A
    authenticated the caller and then dispatched straight to the kernel with no
    tier check, no cap and no payment gate, so a free sandbox key could run
    `fleet_intelligence` (/v1/fleet_health) and `diagnose` through it without
    limit — the exact bypass the tools/call branch below was written to close,
    reopened on a second route. Two gates is one gate too many.
    """
    # Can this caller be executed AT ALL? Asked first, before the counter,
    # because a call that cannot succeed must not cost the caller their
    # allowance. An OAuth access token carries a key id but not a key, so it
    # cannot be presented to forge-prod on the caller's behalf — and the refusal
    # used to come from the upstream hop, i.e. AFTER check_and_increment had
    # already spent one of 100 monthly calls, and after fire_sandbox had spent
    # one of its ten LIFETIME fires and really posted to the sandbox endpoint.
    # Measured by independent review: 31 of a JWT caller's monthly calls burned
    # on 32 refusals.
    via = (info.get("via") or "").strip().lower()
    if via != "key":
        raise TenantContextUnavailable(
            "oauth_token_cannot_be_scoped" if via == "jwt" else "caller_unidentified",
            "This call authenticated with an OAuth access token, which carries a "
            "key id but not a Forge API key, so it cannot be presented to "
            "forge-prod on your behalf and the call cannot be scoped to your "
            "tenant. Re-authenticate with "
            "`Authorization: Bearer <your Forge API key>`."
            if via == "jwt" else
            "The caller could not be named to forge-prod, so the call cannot be "
            "scoped or attributed to a tenant. Refused.").as_tool_error()

    ent = _entitlement(info)
    info["_entitlement"] = ent

    # Existence BEFORE paywall: a tool name we don't know is a typo / bad call,
    # not a paid feature. Telling a developer to "upgrade" for a tool that does
    # not exist is both wrong and infuriating.
    if tool_name not in ALL_TOOLS:
        raise _err_unknown_tool(tool_name)

    if ent == "metered_unpaid":
        # Metered (fnet_) account with no card on file: only the truly-free
        # tools work; every paid tool returns payment_required, identical to the
        # REST 402. Free evaluation with no card is the forge_sandbox_ tier.
        if tool_name not in TRULY_FREE_TOOLS:
            raise _err_payment_required(tool_name, ent)
        tier = "free"
    else:
        # SANDBOX (free tier) is restricted to FREE_TOOLS. This mirrors the REST
        # 402 gate: a cardless sandbox key gets the free surface plus normalize
        # (its trial allowance) and nothing else.
        #
        # This branch previously allowed a sandbox key to call ANY tool, on the
        # stated assumption that "sandbox is not tool-restricted on REST". That
        # assumption held until the REST paywall gate was added — after which
        # MCP became a trivial bypass: the same sandbox key that gets 402 on
        # POST /v1/machine_intelligence still got a full $1.00 answer by asking
        # for it over MCP. Verified live before this fix.
        #
        # Paid accounts with no card were already narrowed to TRULY_FREE_TOOLS
        # above; 'pro' keys are unrestricted.
        if ent == "free" and tool_name not in FREE_TOOLS:
            raise _err_payment_required(tool_name, ent)
        tier = ent  # 'pro' (paid/flat, PRO_CAP) or 'free' (sandbox, FREE_CAP)

    # fire_sandbox runs against a separate lifetime counter (not the monthly
    # one) so a Free key can demo the full loop without burning its month's
    # allowance, and so the sandbox endpoint can't be held open by a single key
    # forever.
    count, cap = 0, (PRO_CAP if tier == "pro" else FREE_CAP)
    if tool_name == "fire_sandbox":
        client = _supabase()
        if client is not None:
            try:
                r = client.rpc("increment_mcp_usage", {
                    "p_user_id": info["user_id"],
                    "p_month":   SANDBOX_MONTH_KEY,
                    "p_cap":     SANDBOX_FIRE_CAP,
                }).execute()
                rows = r.data or []
                if rows:
                    row = rows[0]
                    if not bool(row.get("allowed")):
                        raise _err_sandbox_exhausted(int(row.get("call_count") or 0))
                    count, cap = int(row.get("call_count") or 0), SANDBOX_FIRE_CAP
            except ToolError:
                raise
            except Exception as e:
                logger.warning(f"gating: sandbox counter failed: {type(e).__name__}: {e}")
                # Fail OPEN — same posture as the monthly counter.
    else:
        ok, count, cap = check_and_increment(info["user_id"], tier)
        if not ok:
            raise _err_rate(tier, count, cap)
    return tier, count, cap


class GatingMiddleware(Middleware):
    """fastmcp middleware: gates every tool call by tier + monthly cap.

    on_call_tool runs once per `tools/call`. We pull headers via
    `get_http_headers()` (works for SSE because each client message is its
    own HTTP request that carries the Authorization header), validate the
    fnet_ key, then either allow the call or raise ToolError with the
    structured payload the client/LLM can parse.
    """

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        # Tool name lives on the inbound message; defensive defaults so a
        # malformed request still produces a clean structured error.
        tool_name = getattr(context.message, "name", None) or ""

        # IMPORTANT: get_http_headers() strips `authorization` by default
        # (it's in fastmcp's excluded-headers set, treated as "problematic for
        # proxy forwarding"). We need it as the gate's only input, so opt back
        # in via the `include` set.
        headers = get_http_headers(include={"authorization"}) or {}
        auth = (headers.get("authorization") or "").strip()
        token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""

        if not token:
            raise _err_no_auth()

        # Accept a raw Forge API key OR an OAuth client-credentials JWT. JWT is
        # verified first, then we fall back to direct key lookup — existing
        # `Bearer forge_prod_...` clients are unaffected.
        info = resolve_bearer(token)
        if info is None:
            raise _err_invalid_key()

        # One gate, shared with the A2A route (see enforce_call).
        tier, count, cap = enforce_call(tool_name, info)

        # Carry the tenant from the door to the wire. Without this the upstream
        # hop has no caller and refuses, rather than running as everyone.
        reset = bind_caller(info, token)
        try:
            # Prove the identity is USABLE here, not at the upstream hop.
            # fastmcp converts any exception raised inside `call_next` into
            # `ToolError(f"Error calling tool {name!r}: {e}")` one layer below
            # this middleware, so a refusal raised down there reaches the client
            # as prose instead of the structured payload, and logs an
            # ERROR-level traceback for a routine refusal. Asking here means the
            # refusal is shaped by the gate that owns it.
            try:
                upstream_identity()
            except TenantContextUnavailable as e:
                raise e.as_tool_error() from None

            # Stash tier so tools could surface it via meta if useful later.
            try:
                ctx = getattr(context, "fastmcp_context", None)
                if ctx is not None:
                    # Best-effort: keep the key off the request for any downstream
                    # tool that wants to log the caller without re-validating.
                    ctx.state = getattr(ctx, "state", {}) or {}
                    ctx.state.update({
                        "mcp_tier":       tier,
                        "mcp_user_id":    info["user_id"],
                        "mcp_call_count": count,
                        "mcp_cap":        cap,
                    })
            except Exception:
                pass

            try:
                result = await call_next(context)
            except TenantContextUnavailable as e:
                raise e.as_tool_error() from None
            result = _mark_private(result)
        finally:
            release_caller(reset)

        # No cost-ledger write here. forge-prod writes that row, under this
        # caller's own key id, now that the upstream call authenticates as them
        # — see log_usage's docstring for why writing it here too put every MCP
        # call in forge_api_usage twice.
        return result
