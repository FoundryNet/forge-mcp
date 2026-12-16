"""The 3.6.0 tools: what each sends upstream and what it hands back.

Driven over the real transport, through the gate, against the recorder in
conftest.py standing in for forge-prod. Response bodies are the shapes
forge-prod's handlers return (api.py v1_machine_chain_verify, v1_get_proof,
v1_canonical_fields, v1_machines_list, v1_machine_records from #386,
_register_webhook, v1_attest_readings).
"""
from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx
import pytest

from identities import TENANT_A_KEY
from mcp_client import session

NTE = "9f" * 32


def _respond(upstream, body, status=200):
    upstream.responder = lambda req: httpx.Response(status, json=body)


def _query(req) -> dict:
    return {k: v[0] for k, v in parse_qs(req.url.query.decode()).items()}


async def _call(name, args):
    async with session(TENANT_A_KEY) as s:
        return await s.call(name, args)


# ── forge_verify_chain ─────────────────────────────────────────────────────────────

async def test_chain_verify_intact(upstream):
    _respond(upstream, {"machine_id": "MINT-1", "chain_intact": True,
                        "rows_verified": 5, "from_depth": 0, "to_depth": 4})
    out = await _call("forge_verify_chain", {"machine_id": "MINT-1"})
    assert out["ok"], out["error"]
    assert out["payload"]["chain_intact"] is True
    req = upstream.last
    assert req.method == "POST"
    assert req.url.raw_path == b"/v1/machines/MINT-1/chain/verify"
    assert upstream.bodies[-1] == {}, "unset window args must be omitted"


async def test_chain_verify_broken_returns_where(upstream):
    breaks = [{"depth": 3, "kind": "hash_mismatch", "detail": "stored bytes do not hash"}]
    _respond(upstream, {"machine_id": "MINT-1", "chain_intact": False,
                        "first_break_depth": 3, "breaks": breaks})
    record = {"machine_id": "MINT-1", "nte_hash": NTE}
    out = await _call("forge_verify_chain", {"machine_id": "MINT-1", "from_depth": 1,
                                       "to_depth": 7, "record": record})
    assert out["ok"], out["error"]
    assert out["payload"]["chain_intact"] is False
    assert out["payload"]["first_break_depth"] == 3
    assert out["payload"]["breaks"] == breaks
    assert upstream.bodies[-1] == {"from_depth": 1, "to_depth": 7, "record": record}


async def test_chain_verify_is_retried_after_a_lost_response(upstream):
    """It writes nothing, so a ReadTimeout may be asked again (allowlisted)."""
    state = {"n": 0}

    def responder(req):
        state["n"] += 1
        if state["n"] == 1:
            raise httpx.ReadTimeout("boom", request=req)
        return httpx.Response(200, json={"chain_intact": True})

    upstream.responder = responder
    out = await _call("forge_verify_chain", {"machine_id": "MINT-1"})
    assert out["ok"], out["error"]
    assert len(upstream.forge_requests) == 2


def test_chain_verify_retry_shape_is_anchored():
    import mcp_server as M

    exc = httpx.ReadTimeout("x", request=httpx.Request("POST", "https://x.invalid/"))
    assert M._may_retry("POST", exc, "/v1/machines/MINT-1/chain/verify") is True
    for near in ("/v1/machines//chain/verify", "/v1/machines/a/b/chain/verify",
                 "/v1/machines/MINT-1/chain/verifyx", "/v2/machines/m/chain/verify",
                 "/v1/machines/MINT-1/chain"):
        assert M._may_retry("POST", exc, near) is False, near
    assert M._may_retry("DELETE", exc, "/v1/machines/MINT-1/chain/verify") is False


# ── forge_get_proof ─────────────────────────────────────────────────────────────

async def test_proof_lookup_returns_the_full_record(upstream):
    proof = {"nte_hash": NTE, "schema": "forge.attest/1", "machine_id": "MINT-1",
             "chain_depth": 4, "previous_nte_hash": "aa" * 32,
             "signature": "sig", "public_key_id": "k1",
             "canonical": {"readings": [{"field": "spindle_speed_rpm", "value": 1200}]},
             "verified": True, "stored_bytes_match": True}
    _respond(upstream, proof)
    out = await _call("forge_get_proof", {"nte_hash": NTE})
    assert out["ok"], out["error"]
    assert out["payload"] == proof, "the record must come back whole, not reshaped"
    assert upstream.last.method == "GET"
    assert upstream.last.url.raw_path == f"/v1/proofs/{NTE}".encode()


async def test_proof_lookup_not_found_is_an_error_result(upstream):
    _respond(upstream, {"detail": {"error": "proof_not_found"}}, status=404)
    out = await _call("forge_get_proof", {"nte_hash": NTE})
    assert not out["ok"]
    assert out["error"]["error"] == "forge_404"


# ── forge_list_fields / forge_list_machines ──────────────────────────────────────────

async def test_canonical_fields_passes_filters_as_query(upstream):
    _respond(upstream, {"count": 1, "registry_version": "x",
                        "fields": {"spindle_speed_rpm": {"unit": "rpm"}}})
    out = await _call("forge_list_fields", {"vertical": "cnc", "prefix": "spindle"})
    assert out["ok"], out["error"]
    assert out["payload"]["count"] == 1
    assert upstream.last.method == "GET"
    assert upstream.last.url.path == "/v1/canonical-fields"
    assert _query(upstream.last) == {"vertical": "cnc", "prefix": "spindle"}


async def test_canonical_fields_unfiltered_sends_no_query(upstream):
    out = await _call("forge_list_fields", {})
    assert out["ok"], out["error"]
    assert upstream.last.url.query == b""


async def test_machine_list(upstream):
    _respond(upstream, {"machines": [{"mint_id": "MINT-1"}], "count": 1, "limit": 50})
    out = await _call("forge_list_machines", {})
    assert out["ok"], out["error"]
    assert out["payload"]["machines"] == [{"mint_id": "MINT-1"}]
    assert upstream.last.method == "GET"
    assert upstream.last.url.path == "/v1/machines"
    assert _query(upstream.last) == {"limit": "50"}


# ── forge_get_records ──────────────────────────────────────────────────────────

def _rec(i, nte):
    return {"id": f"r{i}", "created_at": f"2026-12-16T00:00:0{i}Z",
            "observed_at": f"2026-12-16T00:00:0{i}Z", "ingested_at": f"2026-12-16T00:00:0{i}Z",
            "canonical_data": {"spindle_speed_rpm": 1000 + i},
            "nte_hash": nte, "proof": f"/v1/proofs/{nte}" if nte else None}


async def test_machine_records_pages_through_with_proof_references(upstream):
    page1 = {"machine_id": "MINT-1", "from": None, "to": None, "limit": 2, "count": 2,
             "records": [_rec(1, NTE), _rec(2, None)],
             "next_cursor": "CUR1", "proof_references": True}
    page2 = {"machine_id": "MINT-1", "from": None, "to": None, "limit": 2, "count": 1,
             "records": [_rec(3, "ab" * 32)],
             "next_cursor": None, "proof_references": True}

    def responder(req):
        return httpx.Response(200, json=page2 if _query(req).get("cursor") == "CUR1" else page1)

    upstream.responder = responder
    seen, cursor, pages = [], None, 0
    async with session(TENANT_A_KEY) as s:
        while True:
            args = {"machine_id": "MINT-1", "limit": 2,
                    "from_dt": "2026-12-01T00:00:00Z", "to_dt": "2026-12-17T00:00:00Z"}
            if cursor:
                args["cursor"] = cursor
            out = await s.call("forge_get_records", args)
            assert out["ok"], out["error"]
            pages += 1
            seen += out["payload"]["records"]
            assert out["payload"]["proof_references"] is True
            cursor = out["payload"]["next_cursor"]
            if cursor is None:
                break
            assert pages < 5, "pagination did not terminate"
    assert pages == 2
    assert [r["id"] for r in seen] == ["r1", "r2", "r3"]
    assert seen[0]["nte_hash"] == NTE and seen[0]["proof"] == f"/v1/proofs/{NTE}"
    assert seen[1]["nte_hash"] is None and seen[1]["proof"] is None, "normalize rows carry no proof"

    q1, q2 = (_query(r) for r in upstream.forge_requests)
    for q in (q1, q2):
        assert q["from"] == "2026-12-01T00:00:00Z" and q["to"] == "2026-12-17T00:00:00Z"
        assert q["limit"] == "2"
    assert "cursor" not in q1
    assert q2["cursor"] == "CUR1", "the cursor must be passed through untouched"
    for r in upstream.forge_requests:
        assert r.method == "GET"
        assert r.url.path == "/v1/machines/MINT-1/records"


@pytest.mark.parametrize("bad", [0, 1001, -1])
async def test_machine_records_refuses_a_limit_out_of_range(upstream, bad):
    out = await _call("forge_get_records", {"machine_id": "MINT-1", "limit": bad})
    assert not out["ok"]
    assert out["error"]["error"] == "invalid_argument" and out["error"]["field"] == "limit"
    assert upstream.forge_requests == []


# ── forge_register_webhook ─────────────────────────────────────────────────────────

async def test_webhook_register_sends_url_events_secret(upstream):
    _respond(upstream, {"id": "w1", "url": "https://x.invalid/hook",
                        "events": ["alert", "normalize"], "hmac_secret": "s" * 20,
                        "secret_generated": False, "active": True})
    args = {"url": "https://x.invalid/hook", "events": ["alert", "normalize"],
            "secret": "s" * 20}
    out = await _call("forge_register_webhook", args)
    assert out["ok"], out["error"]
    assert out["payload"]["id"] == "w1"
    assert upstream.last.method == "POST"
    assert upstream.last.url.path == "/v1/webhooks"
    assert upstream.bodies[-1] == args


async def test_webhook_register_omits_an_unset_secret(upstream):
    out = await _call("forge_register_webhook", {"url": "https://x.invalid/h", "events": ["alert"]})
    assert out["ok"], out["error"]
    assert upstream.bodies[-1] == {"url": "https://x.invalid/h", "events": ["alert"]}


@pytest.mark.parametrize("events", [[], ["alerts"], ["alert", "bogus"]])
async def test_webhook_register_refuses_unknown_events_before_upstream(upstream, events):
    """forge-prod silently DROPS an unknown name when another is valid."""
    out = await _call("forge_register_webhook", {"url": "https://x.invalid/h", "events": events})
    assert not out["ok"]
    assert out["error"]["error"] == "invalid_argument" and out["error"]["field"] == "events"
    assert upstream.forge_requests == []


def test_webhook_events_mirror_forge_prod_and_description_is_honest():
    import mcp_server as M

    assert set(M.WEBHOOK_EVENTS) == {"alert", "reading", "approval", "shift_report",
                                     "normalize", "predict_breach", "guardrail_triggered"}
    doc = " ".join((M.forge_register_webhook.__doc__ or "").split())
    assert "`reading` and `shift_report` are accepted but are currently NEVER emitted" in doc
    assert "Readings attested with forge_attest_readings emit NO webhook event" in doc


# ── forge_attest_readings ──────────────────────────────────────────────────────────

async def test_attest_readings_sends_the_body_and_returns_the_record(upstream):
    filed = {"nte_hash": NTE, "all_valid": True,
             "readings": [{"field": "spindle_speed_rpm", "value": 1200.0, "status": "valid"}]}
    _respond(upstream, filed)
    args = {"machine_id": "MINT-1",
            "readings": [{"field": "spindle_speed_rpm", "value": 1200},
                         {"field": "sensor_readings.coolant_temp", "value": 95, "unit": "degF"}],
            "observed_at": "2026-12-16T00:00:00Z", "oem": "haas",
            "idempotency_key": "batch-7", "locale": "de_DE"}
    out = await _call("forge_attest_readings", args)
    assert out["ok"], out["error"]
    assert out["payload"] == filed
    assert upstream.last.method == "POST"
    assert upstream.last.url.path == "/v1/attest/readings"
    assert upstream.bodies[-1] == args


async def test_attest_readings_omits_unset_optionals(upstream):
    args = {"machine_id": "MINT-1", "readings": [{"field": "spindle_speed_rpm", "value": 1}]}
    out = await _call("forge_attest_readings", args)
    assert out["ok"], out["error"]
    assert upstream.bodies[-1] == args


@pytest.mark.parametrize("readings", [[], [{"value": 1}], [{"field": "", "value": 1}],
                                      [{"field": "spindle_speed_rpm"}]])
async def test_attest_readings_refuses_malformed_readings_before_upstream(upstream, readings):
    out = await _call("forge_attest_readings", {"machine_id": "MINT-1", "readings": readings})
    assert not out["ok"]
    assert out["error"]["error"] == "invalid_argument"
    assert upstream.forge_requests == []


async def test_attest_readings_is_not_retried_after_a_lost_response(upstream):
    """Billed and filed: a lost response is not proof nothing was filed."""
    upstream.responder = lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("x", request=req))
    out = await _call("forge_attest_readings", {"machine_id": "MINT-1",
                                          "readings": [{"field": "spindle_speed_rpm", "value": 1}]})
    assert not out["ok"]
    assert len(upstream.forge_requests) == 1
    assert out["error"].get("retry_withheld") == "non_idempotent_method_delivery_unknown"


def test_attest_readings_is_priced_per_reading():
    import gating

    assert gating.TOOL_COSTS["forge_attest_readings"] == pytest.approx(0.25 / 1000)


def test_machine_records_description_names_the_dependency():
    import mcp_server as M

    assert "REQUIRES forge-prod PR #386" in (M.forge_get_records.__doc__ or "")
    json.dumps(M.WEBHOOK_EVENTS)  # plain data, serializable into error payloads


# ── tiers (owner decision 2026-12-16) ────────────────────────────────────────

def test_the_five_reads_are_free_and_the_writes_are_not():
    import gating
    reads = {"forge_verify_chain", "forge_get_proof", "forge_list_fields",
             "forge_list_machines", "forge_get_records"}
    writes = {"forge_attest_readings", "forge_register_webhook"}
    assert reads <= gating.FREE_TOOLS
    assert not (writes & gating.FREE_TOOLS) and writes <= gating.ALL_TOOLS
    # billed: off the free tier
    assert "detect_anomalies" not in gating.FREE_TOOLS
    assert "detect_anomalies" in gating.ALL_TOOLS


def test_no_tool_keeps_a_pre_rename_name():
    import gating
    old = {"chain_verify", "proof_lookup", "canonical_fields", "machine_list",
           "machine_records", "webhook_register", "attest_readings"}
    assert not (old & gating.ALL_TOOLS)
    assert not (old & set(gating.TOOL_COSTS))
