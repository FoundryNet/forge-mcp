"""Every tool declares its side effects, and the declaration is what tools/list
actually serializes.

A flag set on a decorator proves nothing about the wire: FastMCP could drop it,
rename it, or nest it somewhere no host reads. So every assertion here goes
through a real `tools/list` over the Streamable HTTP transport, through the
gate, exactly as a host sees it.

THE RULE (also in mcp_server.py, next to `_effects`): read_only is true only
when the forge-prod endpoint the tool calls neither BILLS nor WRITES account
data. The table below is the classification, checked endpoint by endpoint
against forge-prod (see the PR for the per-tool evidence). It is written out
in full rather than derived, so a tool changing class must change this file.
"""
from __future__ import annotations

import pytest

from identities import TENANT_A_KEY
from mcp_client import app_client, session

# name -> (read_only, destructive, idempotent). destructive/idempotent are only
# asserted for tools that are not read-only (the spec gives them no meaning
# otherwise).
EXPECTED = {
    # ── read-only: no bill, no write ─────────────────────────────────────────
    "query_machine_history": (True, None, None),
    "list_automations":      (True, None, None),
    "list_guardrails":       (True, None, None),
    "check_guardrail":       (True, None, None),   # forge-prod: dry run, writes nothing
    "query_webhook_history": (True, None, None),
    "get_coverage":          (True, None, None),
    "prediction_accuracy":   (True, None, None),
    "calculate_oee":         (True, None, None),
    "fleet_oee":             (True, None, None),
    "energy_consumption":    (True, None, None),
    "shift_report":          (True, None, None),   # persist=False on every live route
    "get_agent_card":        (True, None, None),
    "list_agents":           (True, None, None),
    "list_alerts":           (True, None, None),
    "alert_history":         (True, None, None),
    # Owner decision 2026-12-16: create_automation is a WRITE (it sets up a
    # trigger that fires) and detect_anomalies is BILLED (it runs analysis).
    "create_automation":     (False, False, False),
    "detect_anomalies":      (False, False, False),
    "forge_verify_chain":          (True, None, None),
    "forge_get_proof":          (True, None, None),
    "forge_list_fields":      (True, None, None),
    "forge_list_machines":          (True, None, None),
    "forge_get_records":       (True, None, None),
    "forge_get_agent_usage":   (True, None, None),
    "forge_list_agent_usage":  (True, None, None),
    # ── writes ───────────────────────────────────────────────────────────────
    "identify_machine":      (False, False, True),   # provisions; same triple -> same id
    "normalize_telemetry":   (False, False, False),  # signs, chains, bills
    "activate_automation":   (False, False, False),
    "disable_automation":    (False, False, True),
    "delete_automation":     (False, True, True),
    "restore_automation":    (False, False, True),
    "verify_record":         (False, False, False),
    "fire_sandbox":          (False, False, False),
    "correct_mapping":       (False, False, False),
    "set_alert":             (False, False, False),
    "delete_alert":          (False, True, True),
    "forge_register_webhook":      (False, False, False),
    "forge_attest_readings":       (False, False, False),  # billed $0.25 / 1k readings
    # ── billed (and some persist) ────────────────────────────────────────────
    "predict":               (False, False, False),
    "predict_breach":        (False, False, False),  # + prediction_history row
    "remaining_life":        (False, False, False),
    "predict_batch":         (False, False, False),
    "fleet_health":          (False, False, False),
    "diagnose_machine":      (False, False, False),  # + diagnoses row
    "health_index":          (False, False, False),  # $2.00; may settle a parametric contract
    "machine_intelligence":  (False, False, False),  # writes the LLM mapping cache
}


@pytest.fixture
async def listed():
    async with session(TENANT_A_KEY) as s:
        tools = await s.list_tools()
    return {t["name"]: t for t in tools}


async def test_the_classification_covers_exactly_the_registered_tools(listed):
    assert len(listed) == 45, len(listed)
    assert set(listed) == set(EXPECTED), (
        f"unclassified: {sorted(set(listed) - set(EXPECTED))}; "
        f"classified but not a tool: {sorted(set(EXPECTED) - set(listed))}")


async def test_every_tool_carries_read_only_in_tools_list(listed):
    """Both carriers, on the wire, for all 45."""
    wrong = []
    for name, (ro, _, _) in sorted(EXPECTED.items()):
        t = listed[name]
        ann = t.get("annotations") or {}
        meta = t.get("_meta") or {}
        if ann.get("readOnlyHint") is not ro:
            wrong.append((name, "annotations.readOnlyHint", ann.get("readOnlyHint"), ro))
        if meta.get("read_only") is not ro:
            wrong.append((name, "_meta.read_only", meta.get("read_only"), ro))
    assert not wrong, f"{len(wrong)} wrong declarations: {wrong}"


async def test_every_write_states_destructive_and_idempotent_explicitly(listed):
    """An ABSENT destructiveHint means true per the MCP spec, so a write that
    omits it tells the host it is destructive."""
    wrong = []
    for name, (ro, destructive, idempotent) in sorted(EXPECTED.items()):
        if ro:
            continue
        ann = listed[name].get("annotations") or {}
        if ann.get("destructiveHint") is not destructive:
            wrong.append((name, "destructiveHint", ann.get("destructiveHint"), destructive))
        if ann.get("idempotentHint") is not idempotent:
            wrong.append((name, "idempotentHint", ann.get("idempotentHint"), idempotent))
    assert not wrong, wrong


async def test_counts():
    ro = sum(1 for v in EXPECTED.values() if v[0])
    assert (ro, len(EXPECTED) - ro) == (22, 23), (ro, len(EXPECTED) - ro)


async def test_no_billed_tool_is_declared_read_only():
    """The rule's billing half, checked against the price table itself."""
    import gating

    billed_ro = [n for n, c in gating.TOOL_COSTS.items() if c > 0 and EXPECTED[n][0]]
    assert not billed_ro, f"priced tools declared read-only: {billed_ro}"


async def test_the_server_card_carries_the_same_flag():
    async with app_client() as client:
        r = await client.get("/.well-known/mcp/server-card.json")
    assert r.status_code == 200
    card = {t["name"]: t for t in r.json()["tools"]}
    wrong = [(n, card[n].get("read_only"), ro) for n, (ro, _, _) in EXPECTED.items()
             if card[n].get("read_only") is not ro]
    assert not wrong, wrong
