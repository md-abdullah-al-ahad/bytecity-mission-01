import unicodedata

from app.engine import evaluate_condition, process_ordered_event
from app.state import AccountState, CompiledRule, CompiledRuleset, SessionState
from app.validation import parse_dhaka_ts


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


def _sess(hold_cap: int = 2) -> SessionState:
    return SessionState(
        session_id="S-E",
        night_start_ts=parse_dhaka_ts("2026-12-10T22:00:00+06:00"),
        night_end_ts=parse_dhaka_ts("2026-12-11T04:00:00+06:00"),
        hold_capacity_per_hour=hold_cap,
        gap_timeout_ms=1500,
        accounts={
            "A-1": AccountState("A-1", "C-1", 50000),
            "A-2": AccountState("A-2", "C-2", 10000),
        },
    )


def _transfer(seq: int, ts: str, amount: int, rail: str = "NPSB", cp: str = "X-1", memo: str | None = None) -> dict:
    ev = {
        "session_id": "S-E",
        "seq": seq,
        "type": "TRANSFER",
        "ts": ts,
        "received_at": ts,
        "customer": _cust("C-1"),
        "account_id": "A-1",
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": cp, "bank": "B", "name": "N", "first_seen": None},
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def test_condition_operators_strict_types_missing_and_unicode_nfc() -> None:
    sess = _sess()
    # Decomposed Unicode (NFD) vs NFC in contains_any
    nfd_cafe = unicodedata.normalize("NFD", "Café BONUS")
    ev = _transfer(1, "2026-12-10T23:00:00+06:00", 5000, memo=nfd_cafe)
    ts = parse_dhaka_ts(ev["ts"])
    pre: dict = {}

    # Strict type: bool True != int 1 for BOTH eq and neq
    assert evaluate_condition({"fact": "counterparty.is_new", "op": "eq", "value": 1}, sess, ev, ts, pre) is False
    assert evaluate_condition({"fact": "counterparty.is_new", "op": "neq", "value": 1}, sess, ev, ts, pre) is False
    assert evaluate_condition({"fact": "counterparty.is_new", "op": "eq", "value": True}, sess, ev, ts, pre) is True

    # Missing fact: false for neq and not_in, true for is_missing, true under not
    assert evaluate_condition({"fact": "f.mins_since_sim_swap", "op": "neq", "value": 0}, sess, ev, ts, pre) is False
    assert evaluate_condition({"fact": "f.mins_since_sim_swap", "op": "not_in", "value": [1, 2]}, sess, ev, ts, pre) is False
    assert evaluate_condition({"fact": "f.mins_since_sim_swap", "op": "is_missing", "value": None}, sess, ev, ts, pre) is True
    assert evaluate_condition({"not": {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60}}, sess, ev, ts, pre) is True

    # Empty all -> True, empty any -> False, empty in -> False, empty not_in -> True (when fact present)
    assert evaluate_condition({"all": []}, sess, ev, ts, pre) is True
    assert evaluate_condition({"any": []}, sess, ev, ts, pre) is False
    assert evaluate_condition({"fact": "event.rail", "op": "in", "value": []}, sess, ev, ts, pre) is False
    assert evaluate_condition({"fact": "event.rail", "op": "not_in", "value": []}, sess, ev, ts, pre) is True

    # contains_any Unicode NFC + lowercase + empty string matches present string
    assert evaluate_condition({"fact": "event.memo", "op": "contains_any", "value": ["café"]}, sess, ev, ts, pre) is True
    assert evaluate_condition({"fact": "event.memo", "op": "contains_any", "value": [""]}, sess, ev, ts, pre) is True
    assert evaluate_condition({"fact": "event.memo", "op": "contains_any", "value": []}, sess, ev, ts, pre) is False


def test_pipeline_hold_capacity_freeze_and_credit_when_frozen() -> None:
    sess = _sess(hold_cap=1)
    sess.live_ruleset = CompiledRuleset(
        version="R-1",
        default_decision="APPROVE",
        default_reason="NONE",
        rules=(
            CompiledRule(
                id="R-HOLD",
                priority=10,
                enabled=True,
                when={"fact": "event.amount", "op": "lte", "value": 10000},
                decision="HOLD",
                reason="SOCIAL_ENGINEERING_SCAM",
                freeze=False,
                stop=False,
                referenced_facts=frozenset({"event.amount"}),
            ),
            CompiledRule(
                id="R-DECLINE",
                priority=20,
                enabled=True,
                when={"fact": "event.amount", "op": "gte", "value": 20000},
                decision="DECLINE",
                reason="ACCOUNT_TAKEOVER",
                freeze=True,
                stop=True,
                referenced_facts=frozenset({"event.amount"}),
            ),
        ),
    )

    # 1st HOLD in hour 23 -> uses capacity (1/1), reserves 5000 (50000 -> 45000)
    ev1 = _transfer(1, "2026-12-10T23:05:00+06:00", 5000)
    st1, b1 = process_ordered_event(sess, ev1, parse_dhaka_ts(ev1["ts"]))
    assert st1 == 200
    assert b1["decision"] == "HOLD"
    assert b1["reason_codes"] == ["SOCIAL_ENGINEERING_SCAM"]
    assert b1["matched_rules"] == ["R-HOLD"]
    assert b1["balance_after"] == 45000

    # 2nd HOLD in SAME Dhaka hour 23 -> capacity exceeded -> APPROVE + HOLD_CAPACITY_EXCEEDED, matched_rules UNCHANGED!
    ev2 = _transfer(2, "2026-12-10T23:10:00+06:00", 5000)
    st2, b2 = process_ordered_event(sess, ev2, parse_dhaka_ts(ev2["ts"]))
    assert st2 == 200
    assert b2["decision"] == "APPROVE"
    assert b2["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
    assert b2["matched_rules"] == ["R-HOLD"]
    assert b2["balance_after"] == 40000

    # DECLINE with freeze=true -> freezes A-1, balance unchanged (40000)
    ev3 = _transfer(3, "2026-12-10T23:15:00+06:00", 25000)
    st3, b3 = process_ordered_event(sess, ev3, parse_dhaka_ts(ev3["ts"]))
    assert b3["decision"] == "DECLINE"
    assert b3["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]
    assert b3["balance_after"] == 40000

    # Money-out while frozen -> Step 2 ACCOUNT_FROZEN, no rules
    ev4 = _transfer(4, "2026-12-10T23:20:00+06:00", 1000)
    st4, b4 = process_ordered_event(sess, ev4, parse_dhaka_ts(ev4["ts"]))
    assert b4["decision"] == "DECLINE"
    assert b4["reason_codes"] == ["ACCOUNT_FROZEN"]
    assert b4["matched_rules"] == []
    assert b4["actions"] == []
    assert b4["balance_after"] == 40000

    # Money-in while frozen -> STILL credited!
    sal = {
        "session_id": "S-E",
        "seq": 5,
        "type": "SALARY_CREDIT",
        "ts": "2026-12-10T23:25:00+06:00",
        "received_at": "2026-12-10T23:25:00+06:00",
        "customer": _cust("C-1"),
        "account_id": "A-1",
        "amount": 10000,
        "source": "Corp",
    }
    st5, b5 = process_ordered_event(sess, sal, parse_dhaka_ts(sal["ts"]))
    assert b5["decision"] == "APPROVE"
    assert b5["reason_codes"] == ["NONE"]
    assert b5["balance_after"] == 50000


def test_internal_transfer_hold_verdicts_and_confirmed_fraud_on_non_hold() -> None:
    sess = _sess(hold_cap=5)
    sess.live_ruleset = CompiledRuleset(
        version="R-1",
        default_decision="APPROVE",
        default_reason="NONE",
        rules=(
            CompiledRule(
                id="R-HOLD-SMALL",
                priority=10,
                enabled=True,
                when={"fact": "event.amount", "op": "lte", "value": 5000},
                decision="HOLD",
                reason="MULE_ACTIVITY",
                freeze=False,
                stop=True,
                referenced_facts=frozenset({"event.amount"}),
            ),
        ),
    )

    # INTERNAL transfer held (A-1: 50000 -> 45000, A-2 stays 10000 until LEGIT)
    ev1 = _transfer(1, "2026-12-10T23:00:00+06:00", 5000, rail="INTERNAL", cp="A-2")
    process_ordered_event(sess, ev1, parse_dhaka_ts(ev1["ts"]))
    assert sess.accounts["A-1"].balance == 45000
    assert sess.accounts["A-2"].balance == 10000

    # ANALYST_VERDICT LEGIT captures hold and credits A-2 (10000 -> 15000)
    v1 = {
        "session_id": "S-E",
        "seq": 2,
        "type": "ANALYST_VERDICT",
        "ts": "2026-12-10T23:01:00+06:00",
        "received_at": "2026-12-10T23:01:00+06:00",
        "ref_seq": 1,
        "verdict": "LEGIT",
    }
    st_v1, b_v1 = process_ordered_event(sess, v1, parse_dhaka_ts(v1["ts"]))
    assert b_v1 == {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
    assert sess.accounts["A-2"].balance == 15000

    # Approved transfer to X-SCAM (not a HOLD)
    ev2 = _transfer(3, "2026-12-10T23:02:00+06:00", 8000, rail="NPSB", cp="X-SCAM")
    _, b2 = process_ordered_event(sess, ev2, parse_dhaka_ts(ev2["ts"]))
    assert b2["decision"] == "APPROVE"
    assert sess.accounts["A-1"].balance == 37000

    # FRAUD verdict on an APPROVED transfer -> no balance refund, BUT X-SCAM becomes confirmed_fraud!
    v2 = {
        "session_id": "S-E",
        "seq": 4,
        "type": "ANALYST_VERDICT",
        "ts": "2026-12-10T23:03:00+06:00",
        "received_at": "2026-12-10T23:03:00+06:00",
        "ref_seq": 3,
        "verdict": "FRAUD",
    }
    process_ordered_event(sess, v2, parse_dhaka_ts(v2["ts"]))
    assert sess.accounts["A-1"].balance == 37000
    assert "X-SCAM" in sess.confirmed_fraud_payees

    # Held transfer released on FRAUD -> balance restored
    ev3 = _transfer(5, "2026-12-10T23:04:00+06:00", 4000, rail="NPSB", cp="X-2")
    process_ordered_event(sess, ev3, parse_dhaka_ts(ev3["ts"]))
    assert sess.accounts["A-1"].balance == 33000
    v3 = {
        "session_id": "S-E",
        "seq": 6,
        "type": "ANALYST_VERDICT",
        "ts": "2026-12-10T23:05:00+06:00",
        "received_at": "2026-12-10T23:05:00+06:00",
        "ref_seq": 5,
        "verdict": "FRAUD",
    }
    process_ordered_event(sess, v3, parse_dhaka_ts(v3["ts"]))
    assert sess.accounts["A-1"].balance == 37000
    assert "X-2" in sess.confirmed_fraud_payees
