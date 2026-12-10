#!/usr/bin/env python3
"""
Clean-room specification oracle and generator for Night Watch hostile testcases.
Strictly derived ONLY from Night_Watch_Problem_Statement.pdf,
Night_Watch_Rule_Language.pdf, and Night_Watch_Night_0.json.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import math
import os
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

DHAKA_TZ = dt.timezone(dt.timedelta(hours=6))

VALID_EVENT_TYPES = {
    "ANALYST_VERDICT",
    "BENEFICIARY_ADD",
    "BILL_PAY",
    "CARD_TXN",
    "DEVICE_CHANGE",
    "LOGIN",
    "MFS_CASHOUT",
    "PASSWORD_RESET",
    "REMITTANCE_IN",
    "RULES_UPDATE",
    "SALARY_CREDIT",
    "SESSION_END",
    "SESSION_START",
    "SIM_SWAP",
    "TRANSFER",
}

MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_TYPES = MONEY_IN_TYPES | MONEY_OUT_TYPES

VALID_RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
VALID_ENTRY_MODES = {"ONLINE", "POS"}
VALID_VERDICTS = {"FRAUD", "LEGIT"}
VALID_SEGMENTS = {
    "STUDENT",
    "SALARIED",
    "BUSINESS",
    "ELDERLY",
    "EXPAT_FAMILY",
    "GENERAL",
}
VALID_AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}

BUILTIN_FACTS = {
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}

DEFINED_FEATURES = {
    "f.agents_90m",
    "f.bills_20m",
    "f.card_30m",
    "f.card_cnt_5m",
    "f.card_count_10m",
    "f.card_max_120m",
    "f.card_max_30m",
    "f.card_txn_15m",
    "f.cash_count_60m",
    "f.cash_max_45m",
    "f.cashouts_10m",
    "f.cp_senders_30m",
    "f.cust_amt_60m",
    "f.dev_big_60m",
    "f.dev_fail_30m",
    "f.dev_people_60m",
    "f.devices_60m",
    "f.failed_25m",
    "f.failed_logins_20m",
    "f.failed_logins_30m",
    "f.failed_logins_45m",
    "f.failed_logins_60m",
    "f.last_memo",
    "f.last_out_memo",
    "f.last_reset_method",
    "f.mins_since_device_change",
    "f.mins_since_fail",
    "f.mins_since_login",
    "f.mins_since_out",
    "f.mins_since_reset",
    "f.mins_since_sim_swap",
    "f.new_device",
    "f.out_cnt_60m",
    "f.out_count_10m",
    "f.out_count_15m",
    "f.out_count_20m",
    "f.out_count_25m",
    "f.out_count_30m",
    "f.out_new_sum_90m",
    "f.out_sum_30m_inc",
    "f.out_sum_15m",
    "f.out_sum_30m",
    "f.out_sum_60m",
    "f.out_sum_90m",
    "f.payers_60m",
    "f.senders_15m",
    "f.senders_to_cp_60m",
    "f.small_card_10m",
    "f.tr_max_60m",
}

DEFINED_EVENT_FIELDS = {
    "event.type",
    "event.amount",
    "event.account_id",
    "event.customer.id",
    "event.customer.segment",
    "event.customer.age_band",
    "event.customer.account_age_days",
    "event.customer.last_active_days",
    "event.customer.avg_monthly_out",
    "event.customer.home_geo",
    "event.geo",
    "event.device_id",
    "event.rail",
    "event.memo",
    "event.counterparty.account_id",
    "event.counterparty.bank",
    "event.counterparty.name",
    "event.counterparty.first_seen",
    "event.agent_id",
    "event.card_id",
    "event.merchant.id",
    "event.merchant.category",
    "event.merchant.country",
    "event.entry_mode",
    "event.biller_category",
    "event.source",
    "event.source_country",
    "event.success",
    "event.old_device_id",
    "event.new_device_id",
    "event.method",
    "event.beneficiary.account_id",
    "event.beneficiary.bank",
    "event.beneficiary.name",
    "event.ref_seq",
    "event.verdict",
}

ALL_KEYWORDS = BUILTIN_FACTS | DEFINED_FEATURES | DEFINED_EVENT_FIELDS
DECISION_RANK = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_strict_bool(val: Any) -> bool:
    return isinstance(val, bool)


def is_strict_str(val: Any) -> bool:
    return isinstance(val, str)


def parse_dhaka_ts(s: Any) -> Optional[dt.datetime]:
    if not is_strict_str(s) or len(s) != 25:
        return None
    if not s.endswith("+06:00") or s[10] != "T":
        return None
    try:
        d = dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
        return d.replace(tzinfo=DHAKA_TZ)
    except ValueError:
        return None


def parse_iso_date(s: Any) -> Optional[dt.date]:
    if not is_strict_str(s) or len(s) != 10 or s[4] != "-" or s[7] != "-":
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


def json_type_tag(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict):
        return "dict"
    return "other"


def strict_json_eq(a: Any, b: Any) -> bool:
    return json_type_tag(a) == json_type_tag(b) and a == b


def canonical_event_json(ev: Dict[str, Any]) -> str:
    return json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class CleanRoomNightEngine:
    """
    Reference state machine for a single Night / multi-session simulation.
    Used ONLY to verify ground-truth expected responses for generated testcases.
    compiled_registry maps exact English rule text -> compiled AST so there is
    zero NLP ambiguity in ground-truth computation.
    """

    def __init__(self, compiled_registry: Dict[str, Dict[str, Any]]):
        self.compiled_registry = compiled_registry
        self.sessions: Dict[str, Dict[str, Any]] = {}

    def validate_customer(self, cust: Any) -> Optional[str]:
        if cust is None:
            return "MISSING_FIELD"
        if not isinstance(cust, dict):
            return "INVALID_FIELD"
        req = [
            "id",
            "segment",
            "age_band",
            "account_age_days",
            "last_active_days",
            "avg_monthly_out",
            "home_geo",
        ]
        for k in req:
            if k not in cust or cust[k] is None:
                return "MISSING_FIELD"
        if not is_strict_str(cust["id"]) or not cust["id"]:
            return "INVALID_FIELD"
        if cust["segment"] not in VALID_SEGMENTS:
            return "INVALID_FIELD"
        if cust["age_band"] not in VALID_AGE_BANDS:
            return "INVALID_FIELD"
        if not is_strict_int(cust["account_age_days"]) or cust["account_age_days"] < 0:
            return "INVALID_FIELD"
        if not is_strict_int(cust["last_active_days"]) or cust["last_active_days"] < 0:
            return "INVALID_FIELD"
        if not is_strict_int(cust["avg_monthly_out"]) or cust["avg_monthly_out"] < 0:
            return "INVALID_FIELD"
        if not is_strict_str(cust["home_geo"]) or not cust["home_geo"]:
            return "INVALID_FIELD"
        return None

    def validate_event(self, event: Any) -> Tuple[Optional[int], Optional[str]]:
        if not isinstance(event, dict):
            return 400, "MALFORMED_JSON"

        for env_key in ("session_id", "seq", "type", "ts", "received_at"):
            if env_key not in event or event[env_key] is None:
                return 400, "MISSING_FIELD"

        if not is_strict_str(event["session_id"]) or not event["session_id"]:
            return 400, "INVALID_FIELD"
        if not is_strict_int(event["seq"]) or event["seq"] < 1:
            return 400, "INVALID_FIELD"
        if not is_strict_str(event["type"]):
            return 400, "INVALID_FIELD"
        if event["type"] not in VALID_EVENT_TYPES:
            return 400, "UNKNOWN_TYPE"

        ts_dt = parse_dhaka_ts(event["ts"])
        rec_dt = parse_dhaka_ts(event["received_at"])
        if ts_dt is None or rec_dt is None or rec_dt < ts_dt:
            return 400, "INVALID_FIELD"

        etype = event["type"]
        sid = event["session_id"]

        if etype != "SESSION_START" and sid not in self.sessions:
            return 400, "UNKNOWN_SESSION"

        sess = self.sessions.get(sid)

        def req_str(obj: Dict[str, Any], key: str) -> Optional[str]:
            if key not in obj or obj[key] is None:
                return "MISSING_FIELD"
            if not is_strict_str(obj[key]) or not obj[key]:
                return "INVALID_FIELD"
            return None

        if etype == "SESSION_START":
            if event["seq"] != 1:
                return 400, "INVALID_FIELD"
            if "config" not in event or event["config"] is None:
                return 400, "MISSING_FIELD"
            cfg = event["config"]
            if not isinstance(cfg, dict):
                return 400, "INVALID_FIELD"
            for k in (
                "night_start",
                "night_end",
                "hold_capacity_per_hour",
                "gap_timeout_ms",
                "accounts",
                "rules",
            ):
                if k not in cfg or cfg[k] is None:
                    return 400, "MISSING_FIELD"
            if parse_dhaka_ts(cfg["night_start"]) is None or parse_dhaka_ts(cfg["night_end"]) is None:
                return 400, "INVALID_FIELD"
            if not is_strict_int(cfg["hold_capacity_per_hour"]) or cfg["hold_capacity_per_hour"] < 0:
                return 400, "INVALID_FIELD"
            if not is_strict_int(cfg["gap_timeout_ms"]) or cfg["gap_timeout_ms"] < 0:
                return 400, "INVALID_FIELD"
            if not isinstance(cfg["accounts"], list):
                return 400, "INVALID_FIELD"
        elif etype == "SESSION_END":
            pass
        elif etype == "RULES_UPDATE":
            if "rules" not in event or event["rules"] is None:
                return 400, "MISSING_FIELD"
            if not isinstance(event["rules"], dict):
                return 400, "INVALID_FIELD"
        elif etype == "ANALYST_VERDICT":
            if "ref_seq" not in event or event["ref_seq"] is None:
                return 400, "MISSING_FIELD"
            if "verdict" not in event or event["verdict"] is None:
                return 400, "MISSING_FIELD"
            if not is_strict_int(event["ref_seq"]) or event["ref_seq"] < 1:
                return 400, "INVALID_FIELD"
            if event["verdict"] not in VALID_VERDICTS:
                return 400, "INVALID_FIELD"
        elif etype == "SIM_SWAP":
            err = self.validate_customer(event.get("customer") if "customer" in event else None)
            if err:
                return 400, err
        elif etype == "LOGIN":
            err = self.validate_customer(event.get("customer") if "customer" in event else None)
            if err:
                return 400, err
            for k in ("device_id", "geo"):
                err = req_str(event, k)
                if err:
                    return 400, err
            if "success" not in event or event["success"] is None:
                return 400, "MISSING_FIELD"
            if not is_strict_bool(event["success"]):
                return 400, "INVALID_FIELD"
        elif etype == "DEVICE_CHANGE":
            err = self.validate_customer(event.get("customer") if "customer" in event else None)
            if err:
                return 400, err
            for k in ("old_device_id", "new_device_id"):
                err = req_str(event, k)
                if err:
                    return 400, err
        elif etype == "PASSWORD_RESET":
            err = self.validate_customer(event.get("customer") if "customer" in event else None)
            if err:
                return 400, err
            for k in ("device_id", "method"):
                err = req_str(event, k)
                if err:
                    return 400, err
        elif etype == "BENEFICIARY_ADD":
            err = self.validate_customer(event.get("customer") if "customer" in event else None)
            if err:
                return 400, err
            if "beneficiary" not in event or event["beneficiary"] is None:
                return 400, "MISSING_FIELD"
            ben = event["beneficiary"]
            if not isinstance(ben, dict):
                return 400, "INVALID_FIELD"
            for k in ("account_id", "bank", "name"):
                err = req_str(ben, k)
                if err:
                    return 400, err
        elif etype in MONEY_TYPES:
            err = self.validate_customer(event.get("customer") if "customer" in event else None)
            if err:
                return 400, err
            err = req_str(event, "account_id")
            if err:
                return 400, err
            if "amount" not in event or event["amount"] is None:
                return 400, "MISSING_FIELD"
            if not is_strict_int(event["amount"]) or event["amount"] <= 0:
                return 400, "INVALID_FIELD"

            if etype == "SALARY_CREDIT":
                err = req_str(event, "source")
                if err:
                    return 400, err
            elif etype == "REMITTANCE_IN":
                err = req_str(event, "source_country")
                if err:
                    return 400, err
            elif etype == "BILL_PAY":
                err = req_str(event, "biller_category")
                if err:
                    return 400, err
            elif etype == "MFS_CASHOUT":
                for k in ("agent_id", "geo"):
                    err = req_str(event, k)
                    if err:
                        return 400, err
                if "memo" in event and event["memo"] is not None and not is_strict_str(event["memo"]):
                    return 400, "INVALID_FIELD"
            elif etype == "CARD_TXN":
                err = req_str(event, "card_id")
                if err:
                    return 400, err
                if "merchant" not in event or event["merchant"] is None:
                    return 400, "MISSING_FIELD"
                merch = event["merchant"]
                if not isinstance(merch, dict):
                    return 400, "INVALID_FIELD"
                for k in ("id", "category", "country"):
                    err = req_str(merch, k)
                    if err:
                        return 400, err
                if "entry_mode" not in event or event["entry_mode"] is None:
                    return 400, "MISSING_FIELD"
                if event["entry_mode"] not in VALID_ENTRY_MODES:
                    return 400, "INVALID_FIELD"
            elif etype == "TRANSFER":
                if "rail" not in event or event["rail"] is None:
                    return 400, "MISSING_FIELD"
                if event["rail"] not in VALID_RAILS:
                    return 400, "INVALID_FIELD"
                for k in ("device_id", "geo"):
                    err = req_str(event, k)
                    if err:
                        return 400, err
                if "counterparty" not in event or event["counterparty"] is None:
                    return 400, "MISSING_FIELD"
                cp = event["counterparty"]
                if not isinstance(cp, dict):
                    return 400, "INVALID_FIELD"
                for k in ("account_id", "bank", "name"):
                    err = req_str(cp, k)
                    if err:
                        return 400, err
                # Spec 7.6: counterparty.first_seen may be null, but the key itself is required!
                if "first_seen" not in cp:
                    return 400, "MISSING_FIELD"
                if cp["first_seen"] is not None and parse_iso_date(cp["first_seen"]) is None:
                    return 400, "INVALID_FIELD"
                if "memo" in event and event["memo"] is not None and not is_strict_str(event["memo"]):
                    return 400, "INVALID_FIELD"

            assert sess is not None
            if event["account_id"] not in sess["accounts"]:
                return 400, "UNKNOWN_ACCOUNT"
            if etype == "TRANSFER" and event["rail"] == "INTERNAL":
                if event["counterparty"]["account_id"] not in sess["accounts"]:
                    return 400, "UNKNOWN_ACCOUNT"

        return None, None

    def compile_ruleset(self, ruleset: Dict[str, Any]) -> Dict[str, Any]:
        compiled_rules = []
        for r in ruleset["rules"]:
            text = r["text"]
            if text not in self.compiled_registry:
                raise KeyError(f"Unregistered rule text in oracle: {text}")
            spec = copy.deepcopy(self.compiled_registry[text])
            compiled_rules.append(
                {
                    "id": r["id"],
                    "priority": r["priority"],
                    "enabled": r["enabled"],
                    "when": spec["when"],
                    "then": spec["then"],
                    "stop": spec["stop"],
                }
            )
        compiled_rules.sort(key=lambda x: (x["priority"], x["id"]))
        return {
            "version": ruleset["version"],
            "default": copy.deepcopy(ruleset["default"]),
            "rules": compiled_rules,
        }

    def collect_referenced_facts(self, cond: Dict[str, Any], out: Set[str]) -> None:
        if "fact" in cond:
            f = cond["fact"]
            if f in BUILTIN_FACTS or f in DEFINED_FEATURES:
                out.add(f)
        elif "all" in cond:
            for c in cond["all"]:
                self.collect_referenced_facts(c, out)
        elif "any" in cond:
            for c in cond["any"]:
                self.collect_referenced_facts(c, out)
        elif "not" in cond:
            self.collect_referenced_facts(cond["not"], out)

    def get_event_path(self, event: Dict[str, Any], dotted: str) -> Tuple[bool, Any]:
        if dotted not in DEFINED_EVENT_FIELDS:
            return False, None
        parts = dotted.split(".")[1:]
        cur: Any = event
        for p in parts:
            if not isinstance(cur, dict) or p not in cur:
                return False, None
            cur = cur[p]
        if cur is None:
            return False, None
        return True, cur

    def compute_fact(self, sess: Dict[str, Any], event: Dict[str, Any], keyword: str) -> Tuple[bool, Any]:
        if keyword not in ALL_KEYWORDS:
            return False, None
        if keyword.startswith("event."):
            return self.get_event_path(event, keyword)

        etype = event["type"]
        ts_now = parse_dhaka_ts(event["ts"])
        assert ts_now is not None
        history: List[Dict[str, Any]] = sess["history"]

        # Built-in facts (Rule Language 1.5 & 2)
        if keyword in BUILTIN_FACTS:
            if etype not in MONEY_OUT_TYPES:
                return False, None
            if keyword == "account.balance":
                return True, sess["accounts"][event["account_id"]]["balance"]
            if keyword == "txn.hour":
                return True, ts_now.hour
            if keyword == "txn.geo_is_home":
                if "geo" not in event or event["geo"] is None:
                    return False, None
                return True, event["geo"] == event["customer"]["home_geo"]
            if keyword == "txn.amount_pct_of_monthly_avg":
                avg_m = event["customer"]["avg_monthly_out"]
                denom = max(1, avg_m)
                return True, (event["amount"] * 100) // denom
            # Remaining 4 built-in facts are TRANSFER only
            if etype != "TRANSFER":
                return False, None
            cp = event["counterparty"]
            if keyword == "counterparty.is_new":
                return True, cp["first_seen"] is None
            if keyword == "counterparty.first_seen_days":
                if cp["first_seen"] is None:
                    return False, None
                fs_date = parse_iso_date(cp["first_seen"])
                assert fs_date is not None
                return True, (ts_now.date() - fs_date).days
            if keyword == "counterparty.confirmed_fraud":
                return True, cp["account_id"] in sess["confirmed_fraud_payees"]
            if keyword == "counterparty.mins_since_beneficiary_add":
                cust_id = event["customer"]["id"]
                cp_acc = cp["account_id"]
                latest_ts: Optional[dt.datetime] = None
                for h in history:
                    if (
                        h["type"] == "BENEFICIARY_ADD"
                        and h["customer"]["id"] == cust_id
                        and h["beneficiary"]["account_id"] == cp_acc
                    ):
                        latest_ts = parse_dhaka_ts(h["ts"])
                if latest_ts is None:
                    return False, None
                mins = int((ts_now - latest_ts).total_seconds()) // 60
                return True, mins

        # Features f.* (Rule Language 1.6 & 2)
        def extract_key(ev: Dict[str, Any], key_kind: str) -> Tuple[bool, Any]:
            if key_kind == "account_id":
                v = ev.get("account_id")
                return (v is not None), v
            if key_kind == "customer.id":
                c = ev.get("customer")
                v = c.get("id") if isinstance(c, dict) else None
                return (v is not None), v
            if key_kind == "card_id":
                v = ev.get("card_id")
                return (v is not None), v
            if key_kind == "device_id":
                v = ev.get("device_id")
                return (v is not None), v
            if key_kind == "counterparty.account_id":
                cp_blk = ev.get("counterparty")
                v = cp_blk.get("account_id") if isinstance(cp_blk, dict) else None
                return (v is not None), v
            raise ValueError(key_kind)

        def in_window(ev: Dict[str, Any], minutes: int) -> bool:
            ev_ts = parse_dhaka_ts(ev["ts"])
            assert ev_ts is not None
            lo = ts_now - dt.timedelta(minutes=minutes)
            return lo <= ev_ts <= ts_now

        def iter_matching(
            key_kind: str,
            allowed_types: Set[str],
            window_min: Optional[int],
            include_current: bool,
        ) -> Tuple[bool, List[Dict[str, Any]]]:
            has_k, cur_k = extract_key(event, key_kind)
            if not has_k:
                return False, []
            pool = list(history)
            if include_current:
                pool.append(event)
            matched = []
            for h in pool:
                if h["type"] not in allowed_types:
                    continue
                hk_ok, hk_val = extract_key(h, key_kind)
                if not hk_ok or not strict_json_eq(hk_val, cur_k):
                    continue
                if window_min is not None and not in_window(h, window_min):
                    continue
                matched.append(h)
            return True, matched

        def distinct_typed_count(items: List[Any]) -> int:
            seen: List[Any] = []
            for x in items:
                if not any(strict_json_eq(x, s) for s in seen):
                    seen.append(x)
            return len(seen)

        out_types = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}

        if keyword == "f.agents_90m":
            ok, rows = iter_matching("account_id", {"MFS_CASHOUT"}, 90, True)
            if not ok:
                return False, None
            vals = [r["agent_id"] for r in rows if r.get("agent_id") is not None]
            return True, distinct_typed_count(vals)

        if keyword == "f.bills_20m":
            ok, rows = iter_matching("account_id", {"BILL_PAY"}, 20, False)
            return (True, len(rows)) if ok else (False, None)

        if keyword in ("f.card_cnt_5m", "f.card_count_10m", "f.card_txn_15m", "f.card_30m"):
            win = {
                "f.card_cnt_5m": 5,
                "f.card_count_10m": 10,
                "f.card_txn_15m": 15,
                "f.card_30m": 30,
            }[keyword]
            ok, rows = iter_matching("card_id", {"CARD_TXN"}, win, False)
            return (True, len(rows)) if ok else (False, None)

        if keyword == "f.card_max_120m":
            ok, rows = iter_matching("card_id", {"CARD_TXN"}, 120, True)
            if not ok or not rows:
                return False, None
            return True, max(r["amount"] for r in rows)

        if keyword == "f.card_max_30m":
            ok, rows = iter_matching("card_id", {"CARD_TXN"}, 30, False)
            if not ok or not rows:
                return False, None
            return True, max(r["amount"] for r in rows)

        if keyword == "f.small_card_10m":
            ok, rows = iter_matching("card_id", {"CARD_TXN"}, 10, False)
            if not ok:
                return False, None
            return True, sum(1 for r in rows if r["amount"] <= 100)

        if keyword == "f.cash_count_60m":
            ok, rows = iter_matching("customer.id", {"MFS_CASHOUT"}, 60, False)
            return (True, len(rows)) if ok else (False, None)

        if keyword == "f.cash_max_45m":
            ok, rows = iter_matching("account_id", {"MFS_CASHOUT"}, 45, False)
            if not ok or not rows:
                return False, None
            return True, max(r["amount"] for r in rows)

        if keyword == "f.cashouts_10m":
            ok, rows = iter_matching("account_id", {"MFS_CASHOUT"}, 10, False)
            return (True, len(rows)) if ok else (False, None)

        if keyword in ("f.cp_senders_30m", "f.senders_15m", "f.senders_to_cp_60m", "f.payers_60m"):
            cfg_map = {
                "f.cp_senders_30m": (30, True),
                "f.senders_15m": (15, True),
                "f.senders_to_cp_60m": (60, True),
                "f.payers_60m": (60, False),
            }
            win, inc = cfg_map[keyword]
            ok, rows = iter_matching("counterparty.account_id", {"TRANSFER"}, win, inc)
            if not ok:
                return False, None
            vals = [r["account_id"] for r in rows if r.get("account_id") is not None]
            return True, distinct_typed_count(vals)

        if keyword == "f.cust_amt_60m":
            ok, rows = iter_matching("customer.id", {"TRANSFER", "LOGIN"}, 60, False)
            if not ok:
                return False, None
            return True, sum(r["amount"] for r in rows if is_strict_int(r.get("amount")))

        if keyword == "f.dev_big_60m":
            ok, rows = iter_matching("device_id", {"TRANSFER", "MFS_CASHOUT"}, 60, False)
            if not ok:
                return False, None
            return True, sum(1 for r in rows if r["amount"] >= 10000)

        if keyword == "f.dev_fail_30m":
            ok, rows = iter_matching("device_id", {"LOGIN"}, 30, False)
            if not ok:
                return False, None
            return True, sum(1 for r in rows if r.get("success") is False)

        if keyword == "f.dev_people_60m":
            ok, rows = iter_matching("device_id", {"LOGIN", "TRANSFER"}, 60, False)
            if not ok:
                return False, None
            vals = [r["customer"]["id"] for r in rows if isinstance(r.get("customer"), dict) and r["customer"].get("id") is not None]
            return True, distinct_typed_count(vals)

        if keyword == "f.devices_60m":
            ok, rows = iter_matching("customer.id", {"LOGIN"}, 60, False)
            if not ok:
                return False, None
            vals = [r["device_id"] for r in rows if r.get("device_id") is not None]
            return True, distinct_typed_count(vals)

        if keyword in (
            "f.failed_25m",
            "f.failed_logins_20m",
            "f.failed_logins_30m",
            "f.failed_logins_45m",
            "f.failed_logins_60m",
        ):
            win = {
                "f.failed_25m": 25,
                "f.failed_logins_20m": 20,
                "f.failed_logins_30m": 30,
                "f.failed_logins_45m": 45,
                "f.failed_logins_60m": 60,
            }[keyword]
            ok, rows = iter_matching("customer.id", {"LOGIN"}, win, False)
            if not ok:
                return False, None
            return True, sum(1 for r in rows if r.get("success") is False)

        if keyword == "f.last_memo":
            ok, rows = iter_matching("account_id", {"TRANSFER"}, None, False)
            if not ok or not rows:
                return False, None
            last_ev = rows[-1]
            m = last_ev.get("memo")
            return (True, m) if m is not None else (False, None)

        if keyword == "f.last_out_memo":
            ok, rows = iter_matching("account_id", {"TRANSFER", "MFS_CASHOUT"}, None, False)
            if not ok or not rows:
                return False, None
            last_ev = rows[-1]
            m = last_ev.get("memo")
            return (True, m) if m is not None else (False, None)

        if keyword == "f.last_reset_method":
            ok, rows = iter_matching("customer.id", {"PASSWORD_RESET"}, None, False)
            if not ok or not rows:
                return False, None
            m = rows[-1].get("method")
            return (True, m) if m is not None else (False, None)

        if keyword == "f.new_device":
            ok, rows = iter_matching("customer.id", {"DEVICE_CHANGE"}, None, False)
            if not ok or not rows:
                return False, None
            nd = rows[-1].get("new_device_id")
            return (True, nd) if nd is not None else (False, None)

        if keyword in (
            "f.mins_since_device_change",
            "f.mins_since_fail",
            "f.mins_since_login",
            "f.mins_since_out",
            "f.mins_since_reset",
            "f.mins_since_sim_swap",
        ):
            if keyword == "f.mins_since_device_change":
                ok, rows = iter_matching("customer.id", {"DEVICE_CHANGE"}, None, False)
            elif keyword == "f.mins_since_fail":
                ok, rows = iter_matching("customer.id", {"LOGIN"}, None, False)
                rows = [r for r in rows if r.get("success") is False]
            elif keyword == "f.mins_since_login":
                ok, rows = iter_matching("customer.id", {"LOGIN"}, None, False)
                rows = [r for r in rows if r.get("success") is True]
            elif keyword == "f.mins_since_out":
                ok, rows = iter_matching("account_id", out_types, None, False)
            elif keyword == "f.mins_since_reset":
                ok, rows = iter_matching("customer.id", {"PASSWORD_RESET"}, None, False)
            else:
                ok, rows = iter_matching("customer.id", {"SIM_SWAP"}, None, False)
            if not ok or not rows:
                return False, None
            last_ts = parse_dhaka_ts(rows[-1]["ts"])
            assert last_ts is not None
            return True, int((ts_now - last_ts).total_seconds()) // 60

        if keyword in (
            "f.out_cnt_60m",
            "f.out_count_10m",
            "f.out_count_15m",
            "f.out_count_20m",
            "f.out_count_25m",
            "f.out_count_30m",
        ):
            win = {
                "f.out_cnt_60m": 60,
                "f.out_count_10m": 10,
                "f.out_count_15m": 15,
                "f.out_count_20m": 20,
                "f.out_count_25m": 25,
                "f.out_count_30m": 30,
            }[keyword]
            ok, rows = iter_matching("account_id", out_types, win, False)
            return (True, len(rows)) if ok else (False, None)

        if keyword == "f.out_new_sum_90m":
            ok, rows = iter_matching("account_id", {"TRANSFER"}, 90, False)
            if not ok:
                return False, None
            total = 0
            for r in rows:
                cp_b = r.get("counterparty")
                fs = cp_b.get("first_seen") if isinstance(cp_b, dict) else None
                if fs is None and is_strict_int(r.get("amount")):
                    total += r["amount"]
            return True, total

        if keyword == "f.out_sum_30m_inc":
            ok, rows = iter_matching("account_id", out_types, 30, True)
            if not ok:
                return False, None
            return True, sum(r["amount"] for r in rows if is_strict_int(r.get("amount")))

        if keyword in ("f.out_sum_15m", "f.out_sum_30m", "f.out_sum_60m", "f.out_sum_90m"):
            win = {
                "f.out_sum_15m": 15,
                "f.out_sum_30m": 30,
                "f.out_sum_60m": 60,
                "f.out_sum_90m": 90,
            }[keyword]
            ok, rows = iter_matching("account_id", out_types, win, False)
            if not ok:
                return False, None
            return True, sum(r["amount"] for r in rows if is_strict_int(r.get("amount")))

        if keyword == "f.tr_max_60m":
            ok, rows = iter_matching("account_id", {"TRANSFER"}, 60, False)
            if not ok or not rows:
                return False, None
            return True, max(r["amount"] for r in rows)

        return False, None

    def eval_condition(self, sess: Dict[str, Any], event: Dict[str, Any], cond: Dict[str, Any]) -> bool:
        if "all" in cond:
            return all(self.eval_condition(sess, event, c) for c in cond["all"])
        if "any" in cond:
            return any(self.eval_condition(sess, event, c) for c in cond["any"])
        if "not" in cond:
            return not self.eval_condition(sess, event, cond["not"])

        fact_name = cond["fact"]
        op = cond["op"]
        val = cond.get("value")

        present, fact_val = self.compute_fact(sess, event, fact_name)
        if op == "is_missing":
            return not present or fact_val is None

        if not present or fact_val is None:
            return False

        if op == "eq":
            if json_type_tag(fact_val) != json_type_tag(val):
                return False
            return fact_val == val
        if op == "neq":
            if json_type_tag(fact_val) != json_type_tag(val):
                return False
            return fact_val != val
        if op in ("gt", "gte", "lt", "lte"):
            if not is_strict_int(fact_val) or not is_strict_int(val):
                return False
            if op == "gt":
                return fact_val > val
            if op == "gte":
                return fact_val >= val
            if op == "lt":
                return fact_val < val
            return fact_val <= val
        if op == "in":
            if not isinstance(val, list):
                return False
            return any(strict_json_eq(fact_val, elem) for elem in val)
        if op == "not_in":
            if not isinstance(val, list):
                return False
            return not any(strict_json_eq(fact_val, elem) for elem in val)
        if op == "contains_any":
            if not is_strict_str(fact_val) or not isinstance(val, list):
                return False
            norm_fact = unicodedata.normalize("NFC", fact_val).lower()
            for elem in val:
                if not is_strict_str(elem):
                    continue
                norm_elem = unicodedata.normalize("NFC", elem).lower()
                if norm_elem in norm_fact:
                    return True
            return False

        return False

    def process_in_order_event(
        self,
        event: Dict[str, Any],
        mark_skipped_up_to: bool = True,
    ) -> Tuple[int, Dict[str, Any]]:
        status_err, code_err = self.validate_event(event)
        if status_err is not None:
            return status_err, {"error": code_err}

        sid = event["session_id"]
        seq = event["seq"]
        etype = event["type"]

        if etype == "SESSION_START":
            if sid in self.sessions:
                sess = self.sessions[sid]
                if seq in sess["stored"]:
                    prev_canon, prev_status, prev_body = sess["stored"][seq]
                    if prev_canon == canonical_event_json(event):
                        return prev_status, copy.deepcopy(prev_body)
                    return 409, {"error": "PAYLOAD_MISMATCH"}
                return 409, {"error": "STALE_SEQ"}

            cfg = event["config"]
            accounts = {}
            for acc in cfg["accounts"]:
                accounts[acc["account_id"]] = {
                    "account_id": acc["account_id"],
                    "customer_id": acc["customer_id"],
                    "balance": acc["balance"],
                    "frozen": False,
                }
            compiled = self.compile_ruleset(cfg["rules"])
            body = {
                "decision": "ACK",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
            }
            self.sessions[sid] = {
                "config": copy.deepcopy(cfg),
                "accounts": accounts,
                "ruleset": compiled,
                "history": [copy.deepcopy(event)],
                "stored": {1: (canonical_event_json(event), 200, copy.deepcopy(body))},
                "max_processed_seq": 1,
                "abandoned_seqs": set(),
                "holds": {},
                "holds_per_hour": {},
                "confirmed_fraud_payees": set(),
            }
            return 200, body

        sess = self.sessions[sid]

        # Duplicate / payload mismatch check
        if seq in sess["stored"]:
            prev_canon, prev_status, prev_body = sess["stored"][seq]
            if prev_canon == canonical_event_json(event):
                return prev_status, copy.deepcopy(prev_body)
            return 409, {"error": "PAYLOAD_MISMATCH"}

        if seq in sess["abandoned_seqs"] or seq < sess["max_processed_seq"]:
            return 409, {"error": "STALE_SEQ"}

        if mark_skipped_up_to and seq > sess["max_processed_seq"] + 1:
            for missing_s in range(sess["max_processed_seq"] + 1, seq):
                sess["abandoned_seqs"].add(missing_s)

        # Non-money events
        if etype not in MONEY_TYPES:
            if etype == "RULES_UPDATE":
                sess["ruleset"] = self.compile_ruleset(event["rules"])
            elif etype == "ANALYST_VERDICT":
                ref_seq = event["ref_seq"]
                verdict = event["verdict"]
                # Open hold resolution
                hold_info = sess["holds"].get(ref_seq)
                if hold_info is not None and hold_info["open"]:
                    hold_info["open"] = False
                    if verdict == "FRAUD":
                        sess["accounts"][hold_info["account_id"]]["balance"] += hold_info["amount"]
                    elif verdict == "LEGIT" and hold_info["rail"] == "INTERNAL":
                        sess["accounts"][hold_info["cp_account_id"]]["balance"] += hold_info["amount"]

                # Spec 10.4: A FRAUD verdict on a TRANSFER also marks payee confirmed_fraud,
                # whatever you decided about that transfer (if ref_seq was processed).
                if verdict == "FRAUD":
                    for h in sess["history"]:
                        if h["seq"] == ref_seq and h["type"] == "TRANSFER":
                            sess["confirmed_fraud_payees"].add(h["counterparty"]["account_id"])
                            break

            body = {
                "decision": "ACK",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
            }
            sess["history"].append(copy.deepcopy(event))
            sess["stored"][seq] = (canonical_event_json(event), 200, copy.deepcopy(body))
            sess["max_processed_seq"] = max(sess["max_processed_seq"], seq)
            return 200, body

        # Money events pipeline (Section 10.2)
        acc = sess["accounts"][event["account_id"]]
        amt = event["amount"]

        # Step 1: Money coming in
        if etype in MONEY_IN_TYPES:
            acc["balance"] += amt
            body = {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "explanation": f"APPROVE incoming {etype} credit of {amt} Taka.",
            }
            sess["history"].append(copy.deepcopy(event))
            sess["stored"][seq] = (canonical_event_json(event), 200, copy.deepcopy(body))
            sess["max_processed_seq"] = max(sess["max_processed_seq"], seq)
            return 200, body

        # Step 2: Frozen account
        if acc["frozen"]:
            body = {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "explanation": f"DECLINE because account {acc['account_id']} is frozen.",
            }
            sess["history"].append(copy.deepcopy(event))
            sess["stored"][seq] = (canonical_event_json(event), 200, copy.deepcopy(body))
            sess["max_processed_seq"] = max(sess["max_processed_seq"], seq)
            return 200, body

        # Step 3: Insufficient funds
        if acc["balance"] < amt:
            body = {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "explanation": f"DECLINE due to insufficient funds ({acc['balance']} < {amt}).",
            }
            sess["history"].append(copy.deepcopy(event))
            sess["stored"][seq] = (canonical_event_json(event), 200, copy.deepcopy(body))
            sess["max_processed_seq"] = max(sess["max_processed_seq"], seq)
            return 200, body

        # Step 4: Rule engine
        ruleset = sess["ruleset"]
        referenced_facts: Set[str] = set()
        for r in ruleset["rules"]:
            if r["enabled"]:
                self.collect_referenced_facts(r["when"], referenced_facts)

        facts_dict: Dict[str, Any] = {}
        for fk in sorted(referenced_facts):
            present, fval = self.compute_fact(sess, event, fk)
            facts_dict[fk] = fval if present else None

        matched_rules: List[str] = []
        matched_objs: List[Dict[str, Any]] = []
        for r in ruleset["rules"]:
            if not r["enabled"]:
                continue
            if self.eval_condition(sess, event, r["when"]):
                matched_rules.append(r["id"])
                matched_objs.append(r)
                if r["stop"]:
                    break

        if not matched_objs:
            decision = ruleset["default"]["decision"]
            def_reason = ruleset["default"]["reason"]
            reason_codes = [def_reason] if def_reason else ["NONE"]
        else:
            best_dec = "APPROVE"
            for m in matched_objs:
                d = m["then"]["decision"]
                if DECISION_RANK[d] > DECISION_RANK[best_dec]:
                    best_dec = d
            decision = best_dec
            reasons: List[str] = []
            for m in matched_objs:
                rc = m["then"]["reason"]
                if rc != "NONE" and rc not in reasons:
                    reasons.append(rc)
            reason_codes = reasons if reasons else ["NONE"]

        # Step 5: Hold capacity (per Dhaka clock hour of event.ts)
        ts_now = parse_dhaka_ts(event["ts"])
        assert ts_now is not None
        hour_bucket = ts_now.strftime("%Y-%m-%dT%H")
        used_holds = sess["holds_per_hour"].get(hour_bucket, 0)
        cap = sess["config"]["hold_capacity_per_hour"]

        if decision == "HOLD":
            if used_holds >= cap:
                decision = "APPROVE"
                reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
            else:
                sess["holds_per_hour"][hour_bucket] = used_holds + 1

        # Step 6: Freeze
        actions: List[Dict[str, str]] = []
        if decision == "DECLINE" and any(
            m["then"]["decision"] == "DECLINE" and m["then"].get("freeze", False)
            for m in matched_objs
        ):
            acc["frozen"] = True
            actions = [{"type": "FREEZE", "account_id": acc["account_id"]}]

        # Step 7: Apply money effect & store
        if decision == "APPROVE":
            acc["balance"] -= amt
            if etype == "TRANSFER" and event["rail"] == "INTERNAL":
                cp_acc = event["counterparty"]["account_id"]
                sess["accounts"][cp_acc]["balance"] += amt
        elif decision == "HOLD":
            acc["balance"] -= amt
            sess["holds"][seq] = {
                "open": True,
                "account_id": acc["account_id"],
                "amount": amt,
                "etype": etype,
                "rail": event.get("rail"),
                "cp_account_id": event["counterparty"]["account_id"] if etype == "TRANSFER" else None,
            }

        facts_str = ", ".join(f"{k}={json.dumps(v)}" for k, v in facts_dict.items())
        rule_str = ",".join(matched_rules) if matched_rules else "default"
        explanation = f"{decision} by {rule_str} ({','.join(reason_codes)}); facts: {facts_str}."

        body = {
            "decision": decision,
            "reason_codes": reason_codes,
            "matched_rules": matched_rules,
            "actions": actions,
            "balance_after": acc["balance"],
            "facts": facts_dict,
            "explanation": explanation,
        }
        sess["history"].append(copy.deepcopy(event))
        sess["stored"][seq] = (canonical_event_json(event), 200, copy.deepcopy(body))
        sess["max_processed_seq"] = max(sess["max_processed_seq"], seq)
        return 200, body


def simulate_deliveries(
    engine: CleanRoomNightEngine,
    raw_deliveries: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Simulates deliveries respecting Night Watch wave mechanics:
    - 'seq': delivered and processed immediately.
    - 'ooo' / 'burst': consecutive deliveries sharing (wave, block) arrive within
      <100ms, so valid non-duplicate events in that block reorder by seq up to
      any unfillable gap, while duplicates inside the block get the response of
      that seq and 400 errors fail immediately without taking a seq slot.
    - 'stale': delivered after gap timeout already expired on earlier wave.
    """
    out_deliveries = copy.deepcopy(raw_deliveries)
    i = 0
    n = len(out_deliveries)

    while i < n:
        d = out_deliveries[i]
        w = d.get("wave", "seq")
        if w in ("ooo", "burst") and "block" in d:
            blk = d["block"]
            j = i
            while j < n and out_deliveries[j].get("wave") == w and out_deliveries[j].get("block") == blk:
                j += 1
            group_indices = list(range(i, j))
            # First check syntax/400 validation or immediate payload mismatch within the block,
            # buffering valid distinct seqs in arrival order, then executing in seq order.
            buffered_first: Dict[int, Tuple[int, Dict[str, Any]]] = {}
            duplicate_followers: List[Tuple[int, int, Dict[str, Any]]] = []
            for idx in group_indices:
                ev = out_deliveries[idx]["event"]
                st_err, cd_err = engine.validate_event(ev)
                if st_err is not None:
                    out_deliveries[idx]["status"] = st_err
                    out_deliveries[idx]["body"] = {"error": cd_err}
                    continue
                s = ev["seq"]
                sid = ev["session_id"]
                sess = engine.sessions[sid]
                if s in sess["stored"]:
                    st, bd = engine.process_in_order_event(ev)
                    out_deliveries[idx]["status"] = st
                    out_deliveries[idx]["body"] = bd
                elif s in buffered_first:
                    first_idx, first_ev = buffered_first[s]
                    if canonical_event_json(first_ev) == canonical_event_json(ev):
                        duplicate_followers.append((idx, s, ev))
                    else:
                        out_deliveries[idx]["status"] = 409
                        out_deliveries[idx]["body"] = {"error": "PAYLOAD_MISMATCH"}
                else:
                    buffered_first[s] = (idx, ev)

            for s in sorted(buffered_first.keys()):
                idx, ev = buffered_first[s]
                st, bd = engine.process_in_order_event(ev)
                out_deliveries[idx]["status"] = st
                out_deliveries[idx]["body"] = bd

            for idx, s, ev in duplicate_followers:
                st, bd = engine.process_in_order_event(ev)
                out_deliveries[idx]["status"] = st
                out_deliveries[idx]["body"] = bd

            i = j
        else:
            ev = d["event"]
            st, bd = engine.process_in_order_event(ev)
            d["status"] = st
            d["body"] = bd
            i += 1

    return out_deliveries


def verify_against_night_0() -> None:
    night0_path = Path(
        "/home/abdullah/Downloads/BYTECITY_AIHackathon_RUET_CSEFEST_2K27/problem_set/Night_Watch_Night_0.json"
    )
    data = json.loads(night0_path.read_text(encoding="utf-8"))

    r_ato_02_ast = {
        "when": {
            "all": [
                {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
                {"fact": "counterparty.is_new", "op": "eq", "value": True},
                {
                    "any": [
                        {"fact": "event.amount", "op": "gte", "value": 50000},
                        {"fact": "f.out_count_10m", "op": "gte", "value": 1},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    }
    r_ato_03_ast = {
        "when": {
            "all": [
                {"fact": "f.failed_logins_45m", "op": "gte", "value": 2},
                {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    }

    reg = {
        data["deliveries"][0]["event"]["config"]["rules"]["rules"][0]["text"]: r_ato_02_ast,
        data["deliveries"][4]["event"]["rules"]["rules"][0]["text"]: r_ato_02_ast,
        data["deliveries"][4]["event"]["rules"]["rules"][1]["text"]: r_ato_03_ast,
    }

    eng = CleanRoomNightEngine(reg)
    sim = simulate_deliveries(eng, data["deliveries"])
    for idx, (got, exp) in enumerate(zip(sim, data["deliveries"])):
        assert got["status"] == exp["status"], f"Night 0 idx {idx} status mismatch: {got['status']} != {exp['status']}"
        for key in ("decision", "reason_codes", "matched_rules", "actions", "balance_after", "facts"):
            if key in exp["body"]:
                assert got["body"].get(key) == exp["body"][key], (
                    f"Night 0 idx {idx} field {key} mismatch:\n"
                    f"  got={got['body'].get(key)}\n  exp={exp['body'][key]}"
                )
    print("[PASS] Clean-room oracle verified 100% exact match against official Night_Watch_Night_0.json")


if __name__ == "__main__":
    verify_against_night_0()
