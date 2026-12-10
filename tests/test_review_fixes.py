import asyncio
import time

import httpx
import pytest

from app.compiler import compile_ruleset, parse_rule_deterministic
from app.features import compute_feature
from app.main import create_app
from app.state import AccountState, CompiledRuleset, SessionState
from app.validation import parse_dhaka_ts


def test_c1_post_window_threshold_and_embedded_filter_numbers() -> None:
    r_post = parse_rule_deterministic(
        "R-POST",
        10,
        True,
        "If the number of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 10 minutes before this event is 3 or more, then hold it for the analysts as mule activity, and keep checking the rest.",
    )
    assert r_post is not None
    assert r_post.when == {"fact": "f.out_count_10m", "op": "gte", "value": 3}

    r_dev_big = parse_rule_deterministic(
        "R-DEV",
        10,
        True,
        "If the number of earlier transfers or MFS cash-outs from the same device whose amount is at least 10000 in the 60 minutes before this event is 2 or more, then decline it as an account takeover, and don't check any further rules.",
    )
    assert r_dev_big is not None
    assert r_dev_big.when == {"fact": "f.dev_big_60m", "op": "gte", "value": 2}

    r_small_card = parse_rule_deterministic(
        "R-CARD",
        10,
        True,
        "If the number of earlier card payments on the same card whose amount is at most 100 in the 10 minutes before this event is more than 2, then decline it as card testing, and don't check any further rules.",
    )
    assert r_small_card is not None
    assert r_small_card.when == {"fact": "f.small_card_10m", "op": "gt", "value": 2}


def test_c2_outcome_not_hijacked_by_condition_or_quotes() -> None:
    r_hold_word = parse_rule_deterministic(
        "R-APP",
        10,
        True,
        "Approve it with no fraud reason when three things hold: the customer's account age is 365 days or more, the amount is less than 5000 Taka, and the customer is not elderly, and keep checking the rest.",
    )
    assert r_hold_word is not None
    assert r_hold_word.decision == "APPROVE"
    assert r_hold_word.reason == "NONE"

    r_quoted = parse_rule_deterministic(
        "R-Q",
        10,
        True,
        'If the memo contains any of these, ignoring case: "sim swap", "decline", then approve it with no fraud reason, and keep checking the rest.',
    )
    assert r_quoted is not None
    assert r_quoted.decision == "APPROVE"
    assert r_quoted.when == {"fact": "event.memo", "op": "contains_any", "value": ["sim swap", "decline"]}


def test_c3_grouping_comma_or_list_colon_conjunct_and_not_over_group() -> None:
    r_any = parse_rule_deterministic(
        "R-ANY",
        10,
        True,
        "If any one of these: the customer is an elderly customer, the amount is at least 50000 Taka, or the payee is new, then hold it for the analysts as a social engineering scam, and keep checking the rest.",
    )
    assert r_any is not None
    assert r_any.when == {
        "any": [
            {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
            {"fact": "event.amount", "op": "gte", "value": 50000},
            {"fact": "counterparty.is_new", "op": "eq", "value": True},
        ]
    }

    r_colon = parse_rule_deterministic(
        "R-COL",
        10,
        True,
        'If the customer is an elderly customer, the memo contains any of these, ignoring case: "urgent", "bonus", and the amount is at least 10000 Taka, then hold it for the analysts as a social engineering scam, and keep checking the rest.',
    )
    assert r_colon is not None
    assert r_colon.when == {
        "all": [
            {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
            {"fact": "event.memo", "op": "contains_any", "value": ["urgent", "bonus"]},
            {"fact": "event.amount", "op": "gte", "value": 10000},
        ]
    }

    r_not_grp = parse_rule_deterministic(
        "R-NOT-G",
        10,
        True,
        "If it is not the case that all of these: the amount is at least 50000 Taka, and the payee is new, then approve it with no fraud reason, and keep checking the rest.",
    )
    assert r_not_grp is not None
    assert r_not_grp.when == {
        "not": {
            "all": [
                {"fact": "event.amount", "op": "gte", "value": 50000},
                {"fact": "counterparty.is_new", "op": "eq", "value": True},
            ]
        }
    }


def test_c4_outcome_first_comma_stop_and_non_it_object() -> None:
    r1 = parse_rule_deterministic(
        "R-OF",
        10,
        True,
        "Hold it for the analysts as an account takeover when the amount is 50000 Taka or more, and keep checking the rest.",
    )
    assert r1 is not None
    assert r1.decision == "HOLD"
    assert r1.stop is False
    assert r1.when == {"fact": "event.amount", "op": "gte", "value": 50000}

    r2 = parse_rule_deterministic(
        "R-THIS",
        10,
        True,
        "If the amount is 50000 Taka or more, decline this transfer as an account takeover, and don't check any further rules.",
    )
    assert r2 is not None
    assert r2.decision == "DECLINE"
    assert r2.stop is True
    assert r2.when == {"fact": "event.amount", "op": "gte", "value": 50000}


def test_c5_i8_i9_facts_strict_types_undefined_and_phrasings() -> None:
    # home_geo vs geo_is_home
    r_home = parse_rule_deterministic(
        "R-HOME",
        10,
        True,
        'If the customer\'s usual city is "Dhaka", then approve it with no fraud reason, and keep checking the rest.',
    )
    assert r_home is not None
    assert r_home.when == {"fact": "event.customer.home_geo", "op": "eq", "value": "Dhaka"}

    # Undefined concept ("trust score") maps to f.__unknown__ rather than 422
    r_trust = parse_rule_deterministic(
        "R-TRUST",
        10,
        True,
        "If the customer's trust score is less than 50, then hold it as mule activity, and keep checking the rest.",
    )
    assert r_trust is not None
    assert r_trust.when["fact"].startswith("f.__unknown__")

    # "is the number 1" preserves int 1 on boolean fact
    r_num = parse_rule_deterministic(
        "R-NUM",
        10,
        True,
        "If whether the payee is new is the number 1, then decline it as mule activity, and don't check any further rules.",
    )
    assert r_num is not None
    assert r_num.when == {"fact": "counterparty.is_new", "op": "eq", "value": 1}
    assert type(r_num.when["value"]) is int

    # entry_mode list
    r_em = parse_rule_deterministic(
        "R-EM",
        10,
        True,
        "If the card's entry mode is one of online, point of sale, then hold it as card testing, and keep checking the rest.",
    )
    assert r_em is not None
    assert r_em.when == {"fact": "event.entry_mode", "op": "in", "value": ["ONLINE", "POS"]}

    # Non-boolean "or" inside either..or ("transfers or logins")
    r_or = parse_rule_deterministic(
        "R-OR",
        10,
        True,
        'If either the total amount of earlier transfers or logins of the same customer in the 60 minutes before this event is at least 50000 Taka, or the memo contains any of these, ignoring case: "scam", then hold it as a social engineering scam, and keep checking the rest.',
    )
    assert r_or is not None
    assert r_or.when == {
        "any": [
            {"fact": "f.cust_amt_60m", "op": "gte", "value": 50000},
            {"fact": "event.memo", "op": "contains_any", "value": ["scam"]},
        ]
    }

    # "the current event also counts" + "last transfer's memo" + "highest" + "an MFS cash-out"
    r_inc = parse_rule_deterministic(
        "R-INC",
        10,
        True,
        "If the number of different accounts among earlier transfers to the same payee in the 60 minutes before this event (the current event also counts) is 3 or more, then hold it as mule activity, and keep checking the rest.",
    )
    assert r_inc is not None
    assert r_inc.when == {"fact": "f.senders_to_cp_60m", "op": "gte", "value": 3}

    r_last = parse_rule_deterministic(
        "R-LAST",
        10,
        True,
        'If the last transfer\'s memo contains any of these, ignoring case: "loan", then hold it as a social engineering scam, and keep checking the rest.',
    )
    assert r_last is not None
    assert r_last.when == {"fact": "f.last_memo", "op": "contains_any", "value": ["loan"]}

    r_mfs = parse_rule_deterministic(
        "R-MFS",
        10,
        True,
        "If it's an MFS cash-out, then hold it as mule activity, and keep checking the rest.",
    )
    assert r_mfs is not None
    assert r_mfs.when == {"fact": "event.type", "op": "eq", "value": "MFS_CASHOUT"}


def test_txn_geo_is_home_ignores_unlisted_geo_on_card_txn() -> None:
    sess = SessionState(
        session_id="S-G",
        night_start_ts=parse_dhaka_ts("2026-12-10T22:00:00+06:00"),
        night_end_ts=parse_dhaka_ts("2026-12-11T04:00:00+06:00"),
        hold_capacity_per_hour=5,
        gap_timeout_ms=1500,
        accounts={"A-1": AccountState("A-1", "C-1", 50000)},
    )
    card_with_unlisted_geo = {
        "type": "CARD_TXN",
        "customer": {"id": "C-1", "home_geo": "Dhaka"},
        "account_id": "A-1",
        "amount": 500,
        "geo": "Dhaka",  # unlisted extra field on CARD_TXN!
    }
    assert compute_feature("txn.geo_is_home", sess, card_with_unlisted_geo, parse_dhaka_ts("2026-12-10T23:00:00+06:00")) is None


@pytest.mark.asyncio
async def test_c7_i10_ooo_rules_update_not_skipped_during_compile_and_multi_gap_bounded() -> None:
    compile_calls = 0

    async def slow_compiler(raw_rules: dict) -> CompiledRuleset | None:
        nonlocal compile_calls
        compile_calls += 1
        if raw_rules.get("version") == "R-SLOW":
            await asyncio.sleep(0.25)  # slower than gap_timeout_ms=100ms!
        return await compile_ruleset(raw_rules)

    app = create_app(ruleset_compiler=slow_compiler)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        start_ev = {
            "session_id": "S-SLOW",
            "seq": 1,
            "type": "SESSION_START",
            "ts": "2026-12-10T22:00:00+06:00",
            "received_at": "2026-12-10T22:00:00+06:00",
            "config": {
                "night_start": "2026-12-10T22:00:00+06:00",
                "night_end": "2026-12-11T04:00:00+06:00",
                "hold_capacity_per_hour": 5,
                "gap_timeout_ms": 100,
                "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 50000}],
                "rules": {"version": "R-1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
            },
        }
        assert (await client.post("/decide", json=start_ev)).status_code == 200

        # seq=2 is dropped; seq=3 is a slow RULES_UPDATE; seq=4 arrives 20ms after seq=3
        upd3 = {
            "session_id": "S-SLOW",
            "seq": 3,
            "type": "RULES_UPDATE",
            "ts": "2026-12-10T22:02:00+06:00",
            "received_at": "2026-12-10T22:02:00+06:00",
            "rules": {
                "version": "R-SLOW",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {
                        "id": "R-HOLD-ALL",
                        "priority": 10,
                        "enabled": True,
                        "text": "If the amount is 1 Taka or more, then hold it as mule activity, and don't check any further rules.",
                    }
                ],
            },
        }
        tr4 = {
            "session_id": "S-SLOW",
            "seq": 4,
            "type": "TRANSFER",
            "ts": "2026-12-10T22:03:00+06:00",
            "received_at": "2026-12-10T22:03:00+06:00",
            "customer": {
                "id": "C-1",
                "segment": "SALARIED",
                "age_band": "26-35",
                "account_age_days": 365,
                "last_active_days": 1,
                "avg_monthly_out": 30000,
                "home_geo": "Dhaka",
            },
            "account_id": "A-1",
            "amount": 1000,
            "rail": "NPSB",
            "device_id": "D-1",
            "geo": "Dhaka",
            "counterparty": {"account_id": "X-1", "bank": "B", "name": "N", "first_seen": None},
        }

        t3 = asyncio.create_task(client.post("/decide", json=upd3))
        await asyncio.sleep(0.02)
        t3_dup = asyncio.create_task(client.post("/decide", json=upd3))  # in-flight duplicate!
        t4 = asyncio.create_task(client.post("/decide", json=tr4))
        r3, r3_dup, r4 = await asyncio.gather(t3, t3_dup, t4)

        # seq=3 MUST NOT be marked STALE_SEQ and seq=4 MUST run under R-HOLD-ALL!
        assert r3.status_code == 200
        assert r3_dup.status_code == 200
        assert r4.status_code == 200
        assert r4.json()["decision"] == "HOLD"
        assert r4.json()["matched_rules"] == ["R-HOLD-ALL"]
        # In-flight duplicate should not trigger a second slow compile (only SESSION_START + 1 R-SLOW)
        assert compile_calls == 2

        # Multi-gap bounded wait: seq=5 dropped, seq=7 dropped; seq=6 and seq=8 arrive together
        # Both should finish within ~1x gap_timeout_ms (not 2x sequential!)
        t0 = time.perf_counter()
        tr6 = {**tr4, "seq": 6, "ts": "2026-12-10T22:05:00+06:00", "received_at": "2026-12-10T22:05:00+06:00"}
        tr8 = {**tr4, "seq": 8, "ts": "2026-12-10T22:07:00+06:00", "received_at": "2026-12-10T22:07:00+06:00"}
        r6, r8 = await asyncio.gather(
            client.post("/decide", json=tr6),
            client.post("/decide", json=tr8),
        )
        elapsed = time.perf_counter() - t0
        assert r6.status_code == 200 and r8.status_code == 200
        assert elapsed < 0.18, f"Multi-gap wait compounded: {elapsed:.3f}s"
