"""/.well-known/glama.json: Glama connector ownership metadata."""
from __future__ import annotations

import re

from mcp_client import app_client


async def test_glama_json_names_the_inbound_maintainer_email(monkeypatch):
    monkeypatch.delenv("GLAMA_CLAIM", raising=False)
    async with app_client() as client:
        r = await client.get("/.well-known/glama.json")
    assert r.status_code == 200
    body = r.json()
    assert body["$schema"] == "https://glama.ai/mcp/schemas/connector.json"
    # forge@foundrynet.io is send-only and bounces inbound: never list it.
    assert body["maintainers"] == [{"email": "foundrynet@proton.me"}]
    assert "claim" not in body


async def test_glama_json_carries_the_claim_token_when_set(monkeypatch):
    tok = "glama_claim_" + "A" * 32
    monkeypatch.setenv("GLAMA_CLAIM", tok)
    async with app_client() as client:
        body = (await client.get("/.well-known/glama.json")).json()
    assert re.fullmatch(r"glama_claim_[A-Za-z0-9_-]{32}", body["claim"])
    assert body["claim"] == tok
