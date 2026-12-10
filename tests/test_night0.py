import asyncio
import json
from pathlib import Path

import httpx
import pytest

from app.compiler import compile_ruleset
from app.main import create_app

NIGHT0_PATH = Path(__file__).resolve().parent.parent / "docs" / "Night_Watch_Night_0.json"


@pytest.mark.asyncio
async def test_night_0_exact_replay_with_real_ooo_wave() -> None:
    if not NIGHT0_PATH.exists():
        pytest.skip("Night_Watch_Night_0.json not present in docs/")

    fixture = json.loads(NIGHT0_PATH.read_text(encoding="utf-8"))
    deliveries = fixture["deliveries"]
    by_seq = {d["event"]["seq"]: d for d in deliveries}

    app = create_app(ruleset_compiler=compile_ruleset)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # seq 1 & 2 sequential
        for seq in (1, 2):
            d = by_seq[seq]
            resp = await client.post("/decide", json=d["event"])
            assert resp.status_code == d["status"]
            assert resp.json() == d["body"]

        # Real OOO wave from Night 0: send seq 4 FIRST, then 40ms later send seq 3!
        d4 = by_seq[4]
        d3 = by_seq[3]
        task4 = asyncio.create_task(client.post("/decide", json=d4["event"]))
        await asyncio.sleep(0.04)
        resp3 = await client.post("/decide", json=d3["event"])
        resp4 = await task4

        assert resp3.status_code == d3["status"]
        assert resp3.json() == d3["body"]
        assert resp4.status_code == d4["status"]
        assert resp4.json() == d4["body"]

        # seq 5, 6, 7 sequential
        for seq in (5, 6, 7):
            d = by_seq[seq]
            resp = await client.post("/decide", json=d["event"])
            assert resp.status_code == d["status"]
            got = resp.json()
            expected = d["body"]
            # Check every graded field strictly (explanation is ungraded human-readable text)
            for key in ("decision", "reason_codes", "matched_rules", "actions", "balance_after", "facts"):
                if key in expected:
                    assert got.get(key) == expected[key], f"seq={seq} field={key}: got={got.get(key)} exp={expected[key]}"
            if "explanation" in expected:
                assert isinstance(got.get("explanation"), str) and len(got["explanation"]) > 0
