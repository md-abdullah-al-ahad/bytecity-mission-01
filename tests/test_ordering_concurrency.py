import asyncio
import httpx
import pytest

from app.main import create_app
from app.state import CompiledRule, CompiledRuleset


def _cust(cid: str = "C-1") -> dict:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 365,
        "last_active_days": 1,
        "avg_monthly_out": 30000,
        "home_geo": "Dhaka",
    }


def _start(sid: str, balance: int = 10000, gap_ms: int = 120) -> dict:
    return {
        "session_id": sid,
        "seq": 1,
        "type": "SESSION_START",
        "ts": "2026-12-10T22:00:00+06:00",
        "received_at": "2026-12-10T22:00:00+06:00",
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": 5,
            "gap_timeout_ms": gap_ms,
            "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": balance}],
            "rules": {
                "version": "R-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [],
            },
        },
    }


def _transfer(sid: str, seq: int, ts: str, amount: int) -> dict:
    return {
        "session_id": sid,
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": ts,
        "customer": _cust("C-1"),
        "account_id": "A-1",
        "amount": amount,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-1", "bank": "B", "name": "N", "first_seen": None},
    }


async def _stub_compiler(raw_rules: dict) -> CompiledRuleset | None:
    if raw_rules.get("version") == "FAIL":
        return None
    rules = []
    if raw_rules.get("version") == "HOLD_ALL":
        rules.append(
            CompiledRule(
                id="R-ALL",
                priority=10,
                enabled=True,
                when={"all": []},
                decision="HOLD",
                reason="ACCOUNT_TAKEOVER",
                freeze=False,
                stop=True,
                referenced_facts=frozenset(),
            )
        )
    return CompiledRuleset(
        version=raw_rules["version"],
        default_decision=raw_rules["default"]["decision"],
        default_reason=raw_rules["default"]["reason"],
        rules=tuple(rules),
    )


@pytest.mark.asyncio
async def test_ooo_wave_reorders_and_duplicate_replays_after_rules_update() -> None:
    app = create_app(ruleset_compiler=_stub_compiler)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post("/decide", json=_start("S-OOO", balance=10000, gap_ms=300))
        assert r1.status_code == 200 and r1.json()["decision"] == "ACK"

        # Send seq=3 BEFORE seq=2 (seq=3 needs balance after seq=2=6000 -> 4000, so seq=3 of 5000 fails INSUFFICIENT_FUNDS!)
        ev2 = _transfer("S-OOO", 2, "2026-12-10T22:01:00+06:00", 6000)
        ev3 = _transfer("S-OOO", 3, "2026-12-10T22:02:00+06:00", 5000)

        t3 = asyncio.create_task(client.post("/decide", json=ev3))
        await asyncio.sleep(0.03)
        r2 = await client.post("/decide", json=ev2)
        r3 = await t3

        assert r2.status_code == 200 and r2.json()["decision"] == "APPROVE"
        assert r2.json()["balance_after"] == 4000
        assert r3.status_code == 200 and r3.json()["decision"] == "DECLINE"
        assert r3.json()["reason_codes"] == ["INSUFFICIENT_FUNDS"]
        assert r3.json()["balance_after"] == 4000

        # Push RULES_UPDATE to HOLD_ALL at seq=4
        r4 = await client.post(
            "/decide",
            json={
                "session_id": "S-OOO",
                "seq": 4,
                "type": "RULES_UPDATE",
                "ts": "2026-12-10T22:03:00+06:00",
                "received_at": "2026-12-10T22:03:00+06:00",
                "rules": {"version": "HOLD_ALL", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
            },
        )
        assert r4.status_code == 200

        # Duplicate seq=2 must replay EXACT first response (APPROVE, balance_after=4000) even after HOLD_ALL!
        r2_dup = await client.post("/decide", json=ev2)
        assert r2_dup.status_code == 200
        assert r2_dup.json() == r2.json()

        # Different payload for seq=2 -> 409 PAYLOAD_MISMATCH
        ev2_mut = {**ev2, "amount": 5999}
        r2_mis = await client.post("/decide", json=ev2_mut)
        assert r2_mis.status_code == 409
        assert r2_mis.json() == {"error": "PAYLOAD_MISMATCH"}


@pytest.mark.asyncio
async def test_gap_timeout_advances_and_late_arrival_gets_stale_seq() -> None:
    app = create_app(ruleset_compiler=_stub_compiler)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        await client.post("/decide", json=_start("S-GAP", balance=10000, gap_ms=100))

        # seq=2 is dropped; send seq=3 -> waits ~100ms then executes!
        ev3 = _transfer("S-GAP", 3, "2026-12-10T22:02:00+06:00", 3000)
        r3 = await client.post("/decide", json=ev3)
        assert r3.status_code == 200
        assert r3.json()["decision"] == "APPROVE"
        assert r3.json()["balance_after"] == 7000

        # Late arrival of seq=2 -> 409 STALE_SEQ
        ev2_late = _transfer("S-GAP", 2, "2026-12-10T22:01:00+06:00", 2000)
        r2_late = await client.post("/decide", json=ev2_late)
        assert r2_late.status_code == 409
        assert r2_late.json() == {"error": "STALE_SEQ"}


@pytest.mark.asyncio
async def test_invalid_400_does_not_consume_seq_and_422_does_consume_seq() -> None:
    app = create_app(ruleset_compiler=_stub_compiler)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Malformed JSON -> 400 MALFORMED_JSON
        r_bad = await client.post("/decide", content=b"{bad", headers={"Content-Type": "application/json"})
        assert r_bad.status_code == 400 and r_bad.json() == {"error": "MALFORMED_JSON"}

        await client.post("/decide", json=_start("S-ERR", balance=10000, gap_ms=100))

        # Send invalid seq=2 (negative amount -> 400 INVALID_FIELD)
        bad2 = _transfer("S-ERR", 2, "2026-12-10T22:01:00+06:00", -50)
        r_inv = await client.post("/decide", json=bad2)
        assert r_inv.status_code == 400 and r_inv.json() == {"error": "INVALID_FIELD"}

        # Valid seq=2 MUST still succeed (400 did not consume seq=2)
        ok2 = _transfer("S-ERR", 2, "2026-12-10T22:01:00+06:00", 1000)
        r_ok2 = await client.post("/decide", json=ok2)
        assert r_ok2.status_code == 200 and r_ok2.json()["balance_after"] == 9000

        # 422 COMPILATION_FAILED on RULES_UPDATE consumes seq=3 and replays 422 on duplicate
        fail_upd = {
            "session_id": "S-ERR",
            "seq": 3,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:02:00+06:00",
            "received_at": "2026-12-10T22:02:00+06:00",
            "rules": {"version": "FAIL", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
        }
        r_422 = await client.post("/decide", json=fail_upd)
        assert r_422.status_code == 422 and r_422.json() == {"error": "COMPILATION_FAILED"}
        r_422_dup = await client.post("/decide", json=fail_upd)
        assert r_422_dup.status_code == 422 and r_422_dup.json() == {"error": "COMPILATION_FAILED"}

        # seq=4 proceeds immediately without waiting for seq=3
        ok4 = _transfer("S-ERR", 4, "2026-12-10T22:03:00+06:00", 1000)
        r_ok4 = await client.post("/decide", json=ok4)
        assert r_ok4.status_code == 200 and r_ok4.json()["balance_after"] == 8000


@pytest.mark.asyncio
async def test_rush_hour_30_concurrent_requests_and_session_isolation() -> None:
    app = create_app(ruleset_compiler=_stub_compiler)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Session A: balance 10000, 30 concurrent transfers of 1000 each -> exactly 10 APPROVE, 20 INSUFFICIENT_FUNDS
        # Session B: balance 5000, 10 concurrent transfers of 1000 each -> exactly 5 APPROVE, 5 INSUFFICIENT_FUNDS
        await asyncio.gather(
            client.post("/decide", json=_start("S-RUSH-A", balance=10000, gap_ms=500)),
            client.post("/decide", json=_start("S-RUSH-B", balance=5000, gap_ms=500)),
        )

        # Deliberately shuffle submission order!
        tasks_a = [
            client.post(
                "/decide",
                json=_transfer("S-RUSH-A", seq, f"2026-12-10T22:{seq:02d}:00+06:00", 1000),
            )
            for seq in reversed(range(2, 32))
        ]
        tasks_b = [
            client.post(
                "/decide",
                json=_transfer("S-RUSH-B", seq, f"2026-12-10T22:{seq:02d}:00+06:00", 1000),
            )
            for seq in reversed(range(2, 12))
        ]
        res_all = await asyncio.gather(*(tasks_a + tasks_b))
        res_a = res_all[:30]
        res_b = res_all[30:]

        assert all(r.status_code == 200 for r in res_all)
        assert sum(1 for r in res_a if r.json()["decision"] == "APPROVE") == 10
        assert sum(1 for r in res_a if r.json()["reason_codes"] == ["INSUFFICIENT_FUNDS"]) == 20
        assert sum(1 for r in res_b if r.json()["decision"] == "APPROVE") == 5
        assert sum(1 for r in res_b if r.json()["reason_codes"] == ["INSUFFICIENT_FUNDS"]) == 5
