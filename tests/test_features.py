from app.features import (
    ALL_BUILTIN_FACTS,
    ALL_FEATURE_NAMES,
    compute_facts_for_ruleset,
    compute_feature,
    resolve_event_field,
)
from app.state import AccountState, CompiledRule, CompiledRuleset, HistoryEntry, SessionState
from app.validation import parse_dhaka_ts


def _cust(cid: str = "C-1", avg_out: int = 30000, home_geo: str = "Rajshahi") -> dict:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 500,
        "last_active_days": 1,
        "avg_monthly_out": avg_out,
        "home_geo": home_geo,
    }


def _sess() -> SessionState:
    return SessionState(
        session_id="S-F",
        night_start_ts=parse_dhaka_ts("2026-12-10T22:00:00+06:00"),
        night_end_ts=parse_dhaka_ts("2026-12-11T04:00:00+06:00"),
        hold_capacity_per_hour=5,
        gap_timeout_ms=1500,
        accounts={
            "A-1": AccountState("A-1", "C-1", 80000),
            "A-2": AccountState("A-2", "C-2", 50000),
        },
    )


def _add(sess: SessionState, seq: int, ts_str: str, ev: dict, decision: str = "ACK") -> None:
    ts_epoch = parse_dhaka_ts(ts_str)
    full = {"session_id": "S-F", "seq": seq, "ts": ts_str, "received_at": ts_str, **ev}
    entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=full, decision=decision)
    sess.history.append(entry)
    sess.events_by_seq[seq] = entry


def test_keyword_table_completeness() -> None:
    assert len(ALL_BUILTIN_FACTS) == 8
    # 39 rows in PDF, with {N} expansions (4 + 5 + 4 = 13 -> 36 + 13 = 49)
    assert len(ALL_FEATURE_NAMES) == 49
    for n in (20, 30, 45, 60):
        assert f"f.failed_logins_{n}m" in ALL_FEATURE_NAMES
    for n in (10, 15, 20, 25, 30):
        assert f"f.out_count_{n}m" in ALL_FEATURE_NAMES
    for n in (15, 30, 60, 90):
        assert f"f.out_sum_{n}m" in ALL_FEATURE_NAMES
    assert "f.out_count_45m" not in ALL_FEATURE_NAMES


def test_builtin_facts_on_transfer_and_bill_pay() -> None:
    sess = _sess()
    sess.confirmed_fraud_payees.add("X-BAD")
    _add(
        sess,
        1,
        "2026-12-10T23:00:30+06:00",
        {
            "type": "BENEFICIARY_ADD",
            "customer": _cust("C-1"),
            "beneficiary": {"account_id": "X-BAD", "bank": "EBL", "name": "Bad"},
        },
    )
    transfer = {
        "type": "TRANSFER",
        "customer": _cust("C-1", avg_out=0, home_geo="Rajshahi"),
        "account_id": "A-1",
        "amount": 15000,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {
            "account_id": "X-BAD",
            "bank": "EBL",
            "name": "Bad",
            "first_seen": "2026-12-08",
        },
    }
    ts = parse_dhaka_ts("2026-12-11T00:15:00+06:00")
    assert compute_feature("account.balance", sess, transfer, ts) == 80000
    assert compute_feature("txn.hour", sess, transfer, ts) == 0
    assert compute_feature("txn.geo_is_home", sess, transfer, ts) is False
    # avg_monthly_out=0 -> max(1, 0)=1 -> 15000*100//1 = 1500000
    assert compute_feature("txn.amount_pct_of_monthly_avg", sess, transfer, ts) == 1500000
    assert compute_feature("counterparty.is_new", sess, transfer, ts) is False
    # Dhaka date 2026-12-11 minus 2026-12-08 = 3 days
    assert compute_feature("counterparty.first_seen_days", sess, transfer, ts) == 3
    assert compute_feature("counterparty.confirmed_fraud", sess, transfer, ts) is True
    # 74m30s -> rounded down to 74
    assert compute_feature("counterparty.mins_since_beneficiary_add", sess, transfer, ts) == 74

    # BILL_PAY has no geo and is not a TRANSFER
    bill = {
        "type": "BILL_PAY",
        "customer": _cust("C-1", avg_out=30000),
        "account_id": "A-1",
        "amount": 1000,
        "biller_category": "GAS",
    }
    assert compute_feature("txn.geo_is_home", sess, bill, ts) is None
    assert compute_feature("counterparty.is_new", sess, bill, ts) is None
    assert compute_feature("txn.amount_pct_of_monthly_avg", sess, bill, ts) == 3  # floor(100000/30000)


def test_window_inclusivity_and_includes_current_features() -> None:
    sess = _sess()
    # At 23:00:00 (exact 10m boundary before 23:10:00) and 22:59:59 (1s outside 10m window)
    _add(
        sess,
        1,
        "2026-12-10T22:59:59+06:00",
        {"type": "BILL_PAY", "customer": _cust("C-1"), "account_id": "A-1", "amount": 500, "biller_category": "GAS"},
        decision="DECLINE",  # Declined events STILL count in history!
    )
    _add(
        sess,
        2,
        "2026-12-10T23:00:00+06:00",
        {
            "type": "MFS_CASHOUT",
            "customer": _cust("C-1"),
            "account_id": "A-1",
            "amount": 1000,
            "agent_id": "AG-1",
            "geo": "Dhaka",
        },
        decision="APPROVE",
    )
    curr = {
        "type": "MFS_CASHOUT",
        "customer": _cust("C-1"),
        "account_id": "A-1",
        "amount": 2000,
        "agent_id": "AG-2",
        "geo": "Dhaka",
    }
    t = parse_dhaka_ts("2026-12-10T23:10:00+06:00")
    # 23:00:00 is inside [23:00:00, 23:10:00], 22:59:59 is outside 10m but inside 15m
    assert compute_feature("f.out_count_10m", sess, curr, t) == 1
    assert compute_feature("f.out_count_15m", sess, curr, t) == 2
    assert compute_feature("f.out_sum_30m", sess, curr, t) == 1500
    # f.out_sum_30m_inc INCLUDES current event (+2000 = 3500)
    assert compute_feature("f.out_sum_30m_inc", sess, curr, t) == 3500
    # f.agents_90m INCLUDES current event ({AG-1, AG-2} -> 2)
    assert compute_feature("f.agents_90m", sess, curr, t) == 2
    # Missing key on current event -> feature is None (not 0)
    assert compute_feature("f.card_count_10m", sess, curr, t) is None
    assert compute_feature("f.dev_fail_30m", sess, curr, t) is None
    assert compute_feature("f.senders_15m", sess, curr, t) is None


def test_latest_memo_and_card_and_cp_senders_features() -> None:
    sess = _sess()
    _add(
        sess,
        1,
        "2026-12-10T22:50:00+06:00",
        {
            "type": "TRANSFER",
            "customer": _cust("C-1"),
            "account_id": "A-1",
            "amount": 10000,
            "rail": "NPSB",
            "device_id": "D-1",
            "geo": "Dhaka",
            "counterparty": {"account_id": "X-1", "bank": "B", "name": "N", "first_seen": None},
            "memo": "first memo",
        },
    )
    # Latest transfer has NO memo -> f.last_memo must be None (do not fall back to seq 1!)
    _add(
        sess,
        2,
        "2026-12-10T22:55:00+06:00",
        {
            "type": "TRANSFER",
            "customer": _cust("C-1"),
            "account_id": "A-1",
            "amount": 5000,
            "rail": "NPSB",
            "device_id": "D-1",
            "geo": "Dhaka",
            "counterparty": {"account_id": "X-1", "bank": "B", "name": "N", "first_seen": "2026-01-01"},
        },
    )
    _add(
        sess,
        3,
        "2026-12-10T22:58:00+06:00",
        {
            "type": "CARD_TXN",
            "customer": _cust("C-1"),
            "account_id": "A-1",
            "amount": 100,
            "card_id": "CARD-9",
            "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
            "entry_mode": "ONLINE",
        },
    )
    curr_tr = {
        "type": "TRANSFER",
        "customer": _cust("C-2"),
        "account_id": "A-2",
        "amount": 3000,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-1", "bank": "B", "name": "N", "first_seen": None},
    }
    t = parse_dhaka_ts("2026-12-10T23:00:00+06:00")
    # Distinct senders to X-1: earlier A-1, current A-2
    assert compute_feature("f.payers_60m", sess, curr_tr, t) == 1  # excludes current
    assert compute_feature("f.senders_15m", sess, curr_tr, t) == 2  # includes current
    assert compute_feature("f.senders_to_cp_60m", sess, curr_tr, t) == 2  # includes current
    assert compute_feature("f.cp_senders_30m", sess, curr_tr, t) == 2  # includes current
    # Same device D-1: earlier transfer had amount 10000 (>=10000) and 5000 (<10000)
    assert compute_feature("f.dev_big_60m", sess, curr_tr, t) == 1
    assert compute_feature("f.dev_people_60m", sess, curr_tr, t) == 1  # excludes current C-2

    # Check A-1 last_memo (seq 2 had no memo -> None) and out_new_sum_90m (seq 1 had first_seen=None -> 10000)
    curr_a1 = {**curr_tr, "customer": _cust("C-1"), "account_id": "A-1"}
    assert compute_feature("f.last_memo", sess, curr_a1, t) is None
    assert compute_feature("f.out_new_sum_90m", sess, curr_a1, t) == 10000
    assert compute_feature("f.tr_max_60m", sess, curr_a1, t) == 10000

    # Card features
    curr_card = {
        "type": "CARD_TXN",
        "customer": _cust("C-1"),
        "account_id": "A-1",
        "amount": 500,
        "card_id": "CARD-9",
        "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
        "entry_mode": "ONLINE",
    }
    assert compute_feature("f.small_card_10m", sess, curr_card, t) == 1
    assert compute_feature("f.card_max_30m", sess, curr_card, t) == 100  # excludes current
    assert compute_feature("f.card_max_120m", sess, curr_card, t) == 500  # includes current


def test_compute_facts_for_ruleset_excludes_event_fields_and_disabled_rules() -> None:
    sess = _sess()
    rs = CompiledRuleset(
        version="R-1",
        default_decision="APPROVE",
        default_reason="NONE",
        rules=(
            CompiledRule(
                id="R-1",
                priority=10,
                enabled=True,
                when={},
                decision="HOLD",
                reason="ACCOUNT_TAKEOVER",
                freeze=False,
                stop=False,
                referenced_facts=frozenset({"event.amount", "f.mins_since_sim_swap", "counterparty.is_new", "f.unknown_xyz"}),
            ),
            CompiledRule(
                id="R-2",
                priority=20,
                enabled=False,
                when={},
                decision="DECLINE",
                reason="MULE_ACTIVITY",
                freeze=False,
                stop=True,
                referenced_facts=frozenset({"f.out_count_10m"}),
            ),
        ),
    )
    transfer = {
        "type": "TRANSFER",
        "customer": _cust("C-1"),
        "account_id": "A-1",
        "amount": 5000,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-1", "bank": "B", "name": "N", "first_seen": None},
    }
    facts = compute_facts_for_ruleset(sess, transfer, parse_dhaka_ts("2026-12-10T23:00:00+06:00"), rs)
    assert facts == {"counterparty.is_new": True, "f.mins_since_sim_swap": None}
    assert resolve_event_field("event.customer.segment", transfer) == "SALARIED"
    assert resolve_event_field("event.memo", transfer) is None
