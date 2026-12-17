"""The 3.7.0 per-agent usage tools: what each sends upstream and hands back.

forge_get_agent_usage   -> GET /v1/agents/{agent_id}/usage
forge_list_agent_usage  -> GET /v1/agents/usage-summary

Driven over the real transport, through the gate, against the recorder in
conftest.py standing in for forge-prod. Response bodies are the shapes
forge-prod's handlers return (api.py v1_agent_usage, v1_agents_usage_summary;
foundrynet/core/agent_usage.summarize).
"""
from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import pytest

from identities import TENANT_A_KEY
from mcp_client import session

AID = "33333333-3333-4333-8333-333333333333"
PERIOD = {"from": "2026-12-01T00:00:00+00:00", "to": "2026-12-17T00:00:00+00:00"}


def _usage(aid=AID, **over):
    body = {"agent_id": aid, "attestation_id": "ab" * 32,
            "agent_name": "Line3-Maint", "identity_basis": "declared",
            "status": "active", "total_actions": 8,
            "actions_by_type": {"create_automation": 5, "fleet_health": 1,
                                "predict": 2},
            "total_cost": 13.5, "total_readings_attributed": 7000,
            "readings_by_kind": {"attest": 6000, "normalize": 1000},
            "readings_cost": 1.8, "readings_cost_basis": "list_rate_estimate",
            "currency": "usd", "period": PERIOD}
    body.update(over)
    return body


def _respond(upstream, body, status=200):
    upstream.responder = lambda req: httpx.Response(status, json=body)


def _query(req) -> dict:
    return {k: v[0] for k, v in parse_qs(req.url.query.decode()).items()}


async def _call(name, args):
    async with session(TENANT_A_KEY) as s:
        return await s.call(name, args)


# ── forge_get_agent_usage ────────────────────────────────────────────────────

async def test_get_agent_usage_happy_path(upstream):
    _respond(upstream, _usage())
    out = await _call("forge_get_agent_usage",
                      {"agent_id": AID, "from_dt": PERIOD["from"],
                       "to_dt": PERIOD["to"]})
    assert out["ok"], out["error"]
    p = out["payload"]
    assert p["total_actions"] == 8 and p["total_cost"] == 13.5
    assert p["actions_by_type"]["predict"] == 2
    assert p["total_readings_attributed"] == 7000
    req = upstream.last
    assert req.method == "GET"
    assert req.url.raw_path.split(b"?")[0] == f"/v1/agents/{AID}/usage".encode()
    assert _query(req) == {"from": PERIOD["from"], "to": PERIOD["to"]}


async def test_get_agent_usage_empty_range_omits_unset_args(upstream):
    _respond(upstream, _usage(total_actions=0, actions_by_type={}, total_cost=0,
                              total_readings_attributed=0,
                              readings_by_kind={"attest": 0, "normalize": 0},
                              readings_cost=0))
    out = await _call("forge_get_agent_usage", {"agent_id": AID})
    assert out["ok"], out["error"]
    assert out["payload"]["total_actions"] == 0
    assert out["payload"]["actions_by_type"] == {}
    assert _query(upstream.last) == {}, "unset from/to must be omitted"


async def test_get_agent_usage_unknown_agent_is_relayed(upstream):
    _respond(upstream, {"detail": {"error": "agent_not_enrolled",
                                   "message": "no enrolled agent of this "
                                              "account has that id"}}, status=404)
    out = await _call("forge_get_agent_usage",
                      {"agent_id": "99999999-9999-4999-8999-999999999999"})
    assert not out["ok"]
    assert "agent_not_enrolled" in str(out["error"])


async def test_get_agent_usage_refuses_a_path_escape_without_calling(upstream):
    out = await _call("forge_get_agent_usage", {"agent_id": "../usage-summary"})
    assert not out["ok"]
    assert upstream.forge_requests == []


# ── forge_list_agent_usage ───────────────────────────────────────────────────

async def test_list_agent_usage_happy_path(upstream):
    b = "44444444-4444-4444-8444-444444444444"
    _respond(upstream, {"agents": [_usage(b, total_cost=15.0), _usage(total_cost=3.0)],
                        "count": 2, "total_agents": 2, "period": PERIOD,
                        "limit": 50, "next_cursor": None,
                        "sort": "total_cost_desc"})
    out = await _call("forge_list_agent_usage", {})
    assert out["ok"], out["error"]
    assert [a["total_cost"] for a in out["payload"]["agents"]] == [15.0, 3.0]
    req = upstream.last
    assert req.method == "GET"
    assert req.url.raw_path.split(b"?")[0] == b"/v1/agents/usage-summary"
    assert _query(req) == {"limit": "50"}


async def test_list_agent_usage_passes_the_cursor_through(upstream):
    _respond(upstream, {"agents": [_usage()], "count": 1, "total_agents": 3,
                        "period": PERIOD, "limit": 2, "next_cursor": None,
                        "sort": "total_cost_desc"})
    out = await _call("forge_list_agent_usage", {"limit": 2, "cursor": "eyJvIjoyfQ"})
    assert out["ok"], out["error"]
    assert _query(upstream.last) == {"limit": "2", "cursor": "eyJvIjoyfQ"}
    assert out["payload"]["next_cursor"] is None


@pytest.mark.parametrize("bad", [0, 201, -1, 1000])
async def test_list_agent_usage_bounds_limit_before_any_call(upstream, bad):
    out = await _call("forge_list_agent_usage", {"limit": bad})
    assert not out["ok"]
    assert upstream.forge_requests == []


# ── free, read-only ──────────────────────────────────────────────────────────

def test_both_tools_are_free_and_unpriced():
    import gating
    for t in ("forge_get_agent_usage", "forge_list_agent_usage"):
        assert t in gating.FREE_TOOLS
        assert gating.TOOL_COSTS[t] == 0.0


async def test_both_tools_declare_read_only():
    async with session(TENANT_A_KEY) as s:
        tools = {t["name"]: t for t in await s.list_tools()}
    for t in ("forge_get_agent_usage", "forge_list_agent_usage"):
        assert (tools[t].get("annotations") or {}).get("readOnlyHint") is True
        assert (tools[t].get("_meta") or {}).get("read_only") is True


def test_descriptions_name_the_dependency():
    import mcp_server as M
    for fn in (M.forge_get_agent_usage, M.forge_list_agent_usage):
        assert "REQUIRES forge-prod PR #388" in (fn.__doc__ or "")
        assert "2026_12_17_agent_usage.sql" in (fn.__doc__ or "")
