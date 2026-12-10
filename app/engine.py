"""Rule evaluation, 7-step decision pipeline, holds, freezes, and bank ledger."""

from __future__ import annotations

import unicodedata
from datetime import datetime
from typing import Any

from app.features import compute_facts_for_ruleset, resolve_fact
from app.state import (
    CompiledRule,
    CompiledRuleset,
    HistoryEntry,
    OpenHold,
    SessionState,
)
from app.validation import DHAKA_TZ, MONEY_IN_TYPES, MONEY_OUT_TYPES

DECISION_SEVERITY: dict[str, int] = {
    "APPROVE": 1,
    "HOLD": 2,
    "DECLINE": 3,
}

ACK_RESPONSE: dict[str, Any] = {
    "decision": "ACK",
    "reason_codes": ["NONE"],
    "matched_rules": [],
    "actions": [],
}


def _strict_eq(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b


def _nfc_lower(s: str) -> str:
    return unicodedata.normalize("NFC", s).lower()


def evaluate_condition(
    cond: dict[str, Any],
    session: SessionState,
    event: dict[str, Any],
    ts_epoch: int,
    precomputed: dict[str, Any],
) -> bool:
    if "all" in cond:
        children = cond["all"]
        return all(
            evaluate_condition(c, session, event, ts_epoch, precomputed)
            for c in children
        )
    if "any" in cond:
        children = cond["any"]
        return any(
            evaluate_condition(c, session, event, ts_epoch, precomputed)
            for c in children
        )
    if "not" in cond:
        return not evaluate_condition(cond["not"], session, event, ts_epoch, precomputed)

    fact_name = cond.get("fact")
    op = cond.get("op")
    target = cond.get("value")
    if type(fact_name) is not str or type(op) is not str:
        return False

    val = resolve_fact(fact_name, session, event, ts_epoch, precomputed)

    if op == "is_missing":
        return val is None

    if val is None:
        return False

    if op == "eq":
        return _strict_eq(val, target)
    if op == "neq":
        if type(val) is not type(target):
            return False
        return val != target
    if op in ("gt", "gte", "lt", "lte"):
        if type(val) is not int or type(target) is not int:
            return False
        if op == "gt":
            return val > target
        if op == "gte":
            return val >= target
        if op == "lt":
            return val < target
        return val <= target
    if op == "in":
        if type(target) is not list:
            return False
        return any(_strict_eq(val, elem) for elem in target)
    if op == "not_in":
        if type(target) is not list:
            return False
        return not any(_strict_eq(val, elem) for elem in target)
    if op == "contains_any":
        if type(val) is not str or type(target) is not list:
            return False
        norm_val = _nfc_lower(val)
        for elem in target:
            if type(elem) is str and _nfc_lower(elem) in norm_val:
                return True
        return False

    return False


def _format_explanation(
    decision: str,
    matched_rules: list[str],
    reason_codes: list[str],
    facts: dict[str, Any] | None = None,
) -> str:
    rules_part = f" by {', '.join(matched_rules)}" if matched_rules else ""
    reasons_part = ", ".join(reason_codes)
    if facts:
        fact_items = ", ".join(
            f"{k}={'null' if v is None else ('true' if v is True else 'false' if v is False else v)}"
            for k, v in facts.items()
        )
        return f"{decision}{rules_part} ({reasons_part}); facts: {fact_items}."
    return f"{decision}{rules_part} ({reasons_part})."


def _dhaka_hour_bucket(ts_epoch: int) -> str:
    dt = datetime.fromtimestamp(ts_epoch, tz=DHAKA_TZ)
    return f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}"


def _evaluate_ruleset(
    session: SessionState,
    event: dict[str, Any],
    ts_epoch: int,
    ruleset: CompiledRuleset,
) -> tuple[str, list[str], list[str], list[CompiledRule], dict[str, Any]]:
    facts = compute_facts_for_ruleset(session, event, ts_epoch, ruleset)
    eval_cache = dict(facts)

    matched: list[CompiledRule] = []
    for rule in ruleset.rules:
        if not rule.enabled:
            continue
        if evaluate_condition(rule.when, session, event, ts_epoch, eval_cache):
            matched.append(rule)
            if rule.stop:
                break

    if not matched:
        return (
            ruleset.default_decision,
            [ruleset.default_reason],
            [],
            [],
            facts,
        )

    decision = max(matched, key=lambda r: DECISION_SEVERITY.get(r.decision, 0)).decision
    matched_ids = [r.id for r in matched]

    reasons_ordered: list[str] = []
    for r in matched:
        if r.reason != "NONE" and r.reason not in reasons_ordered:
            reasons_ordered.append(r.reason)
    if not reasons_ordered:
        reasons_ordered = ["NONE"]

    return decision, reasons_ordered, matched_ids, matched, facts


def _handle_analyst_verdict(session: SessionState, event: dict[str, Any]) -> None:
    ref_seq = event["ref_seq"]
    verdict = event["verdict"]

    hold = session.open_holds.get(ref_seq)
    if hold is not None and not hold.resolved:
        hold.resolved = True
        if verdict == "FRAUD":
            session.accounts[hold.account_id].balance += hold.amount
        elif verdict == "LEGIT":
            if (
                hold.event_type == "TRANSFER"
                and hold.rail == "INTERNAL"
                and hold.counterparty_account_id is not None
                and hold.counterparty_account_id in session.accounts
            ):
                session.accounts[hold.counterparty_account_id].balance += hold.amount

    # §10.4: FRAUD verdict on a TRANSFER marks payee as confirmed_fraud regardless of prior decision
    if verdict == "FRAUD":
        ref_entry = session.events_by_seq.get(ref_seq)
        if ref_entry is not None and ref_entry.event.get("type") == "TRANSFER":
            cp = ref_entry.event.get("counterparty")
            if type(cp) is dict and type(cp.get("account_id")) is str:
                session.confirmed_fraud_payees.add(cp["account_id"])


def process_ordered_event(
    session: SessionState,
    event: dict[str, Any],
    ts_epoch: int,
    compiled_ruleset: CompiledRuleset | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute one validated event in strict seq order and mutate session state."""
    seq = event["seq"]
    ev_type = event["type"]

    if ev_type == "RULES_UPDATE":
        if compiled_ruleset is not None:
            session.live_ruleset = compiled_ruleset
        entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision="ACK")
        session.history.append(entry)
        session.events_by_seq[seq] = entry
        return 200, dict(ACK_RESPONSE)

    if ev_type == "ANALYST_VERDICT":
        _handle_analyst_verdict(session, event)
        entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision="ACK")
        session.history.append(entry)
        session.events_by_seq[seq] = entry
        return 200, dict(ACK_RESPONSE)

    # Non-money events (SESSION_START, SESSION_END, LOGIN, SIM_SWAP, DEVICE_CHANGE, PASSWORD_RESET, BENEFICIARY_ADD)
    if ev_type not in MONEY_IN_TYPES and ev_type not in MONEY_OUT_TYPES:
        entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision="ACK")
        session.history.append(entry)
        session.events_by_seq[seq] = entry
        return 200, dict(ACK_RESPONSE)

    acct = session.accounts[event["account_id"]]
    amount: int = event["amount"]

    # Step 1: Money coming in (always credited, even into a frozen account)
    if ev_type in MONEY_IN_TYPES:
        acct.balance += amount
        body = {
            "decision": "APPROVE",
            "reason_codes": ["NONE"],
            "matched_rules": [],
            "actions": [],
            "balance_after": acct.balance,
            "explanation": _format_explanation("APPROVE", [], ["NONE"]),
        }
        entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision="APPROVE")
        session.history.append(entry)
        session.events_by_seq[seq] = entry
        return 200, body

    # Step 2: Frozen account
    if acct.frozen:
        body = {
            "decision": "DECLINE",
            "reason_codes": ["ACCOUNT_FROZEN"],
            "matched_rules": [],
            "actions": [],
            "balance_after": acct.balance,
            "explanation": _format_explanation("DECLINE", [], ["ACCOUNT_FROZEN"]),
        }
        entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision="DECLINE")
        session.history.append(entry)
        session.events_by_seq[seq] = entry
        return 200, body

    # Step 3: Insufficient funds
    if acct.balance < amount:
        body = {
            "decision": "DECLINE",
            "reason_codes": ["INSUFFICIENT_FUNDS"],
            "matched_rules": [],
            "actions": [],
            "balance_after": acct.balance,
            "explanation": _format_explanation("DECLINE", [], ["INSUFFICIENT_FUNDS"]),
        }
        entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision="DECLINE")
        session.history.append(entry)
        session.events_by_seq[seq] = entry
        return 200, body

    # Step 4: Rule engine
    decision, reason_codes, matched_ids, matched_rules, facts = _evaluate_ruleset(
        session, event, ts_epoch, session.live_ruleset
    )

    # Step 5: Hold capacity (by Dhaka clock hour of event ts; never refunded)
    if decision == "HOLD":
        bucket = _dhaka_hour_bucket(ts_epoch)
        used = session.holds_per_dhaka_hour.get(bucket, 0)
        if used >= session.hold_capacity_per_hour:
            decision = "APPROVE"
            reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
        else:
            session.holds_per_dhaka_hour[bucket] = used + 1

    # Step 6: Freeze (final decision is DECLINE and any matched DECLINE rule has freeze=true)
    actions: list[dict[str, str]] = []
    if decision == "DECLINE" and any(
        r.decision == "DECLINE" and r.freeze for r in matched_rules
    ):
        acct.frozen = True
        actions = [{"type": "FREEZE", "account_id": acct.account_id}]

    # Step 7: Apply money effect and record history
    if decision == "APPROVE":
        acct.balance -= amount
        if ev_type == "TRANSFER" and event.get("rail") == "INTERNAL":
            cp_acct = event["counterparty"]["account_id"]
            session.accounts[cp_acct].balance += amount
    elif decision == "HOLD":
        acct.balance -= amount
        session.open_holds[seq] = OpenHold(
            seq=seq,
            account_id=acct.account_id,
            amount=amount,
            event_type=ev_type,
            rail=event.get("rail"),
            counterparty_account_id=(
                event["counterparty"]["account_id"]
                if ev_type == "TRANSFER"
                else None
            ),
        )

    body = {
        "decision": decision,
        "reason_codes": reason_codes,
        "matched_rules": matched_ids,
        "actions": actions,
        "balance_after": acct.balance,
        "facts": facts,
        "explanation": _format_explanation(decision, matched_ids, reason_codes, facts),
    }
    entry = HistoryEntry(seq=seq, ts_epoch=ts_epoch, event=event, decision=decision)
    session.history.append(entry)
    session.events_by_seq[seq] = entry
    return 200, body
