"""Built-in facts and Keyword Table sliding-window features (Rule Language §1.5-1.6, §2)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable

from app.state import CompiledRuleset, SessionState
from app.validation import DHAKA_TZ, MONEY_OUT_TYPES, parse_ymd_date

ALL_BUILTIN_FACTS: frozenset[str] = frozenset(
    {
        "account.balance",
        "txn.hour",
        "txn.geo_is_home",
        "txn.amount_pct_of_monthly_avg",
        "counterparty.is_new",
        "counterparty.first_seen_days",
        "counterparty.confirmed_fraud",
        "counterparty.mins_since_beneficiary_add",
    }
)

OUTGOING_TYPES: frozenset[str] = MONEY_OUT_TYPES


def get_dotted(obj: dict[str, Any], path: str) -> Any:
    """Resolve a dotted path on a dict. Returns None if absent or null; never indexes arrays."""
    cur: Any = obj
    for part in path.split("."):
        if type(cur) is not dict or part not in cur:
            return None
        cur = cur[part]
        if cur is None:
            return None
    return cur


def resolve_event_field(keyword: str, event: dict[str, Any]) -> Any:
    """Resolve event.<path> from the current event."""
    if not keyword.startswith("event."):
        return None
    return get_dotted(event, keyword[6:])


@dataclass(frozen=True)
class FeatureSpec:
    kind: str  # "count", "sum", "max", "distinct", "latest_field", "mins_since"
    event_types: frozenset[str]
    key_path: str
    window_mins: int | None = None
    includes_current: bool = False
    target_path: str | None = None
    predicate: Callable[[dict[str, Any]], bool] | None = None


def _pred_failed_login(ev: dict[str, Any]) -> bool:
    return ev.get("success") is False


def _pred_success_login(ev: dict[str, Any]) -> bool:
    return ev.get("success") is True


def _pred_amount_gte_10000(ev: dict[str, Any]) -> bool:
    amt = ev.get("amount")
    return type(amt) is int and amt >= 10000


def _pred_amount_lte_100(ev: dict[str, Any]) -> bool:
    amt = ev.get("amount")
    return type(amt) is int and amt <= 100


def _pred_new_counterparty(ev: dict[str, Any]) -> bool:
    cp = ev.get("counterparty")
    return type(cp) is dict and cp.get("first_seen") is None


def _build_feature_specs() -> dict[str, FeatureSpec]:
    specs: dict[str, FeatureSpec] = {
        "f.agents_90m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"MFS_CASHOUT"}),
            key_path="account_id",
            window_mins=90,
            includes_current=True,
            target_path="agent_id",
        ),
        "f.bills_20m": FeatureSpec(
            kind="count",
            event_types=frozenset({"BILL_PAY"}),
            key_path="account_id",
            window_mins=20,
        ),
        "f.card_30m": FeatureSpec(
            kind="count",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=30,
        ),
        "f.card_cnt_5m": FeatureSpec(
            kind="count",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=5,
        ),
        "f.card_count_10m": FeatureSpec(
            kind="count",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=10,
        ),
        "f.card_max_120m": FeatureSpec(
            kind="max",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=120,
            includes_current=True,
            target_path="amount",
        ),
        "f.card_max_30m": FeatureSpec(
            kind="max",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=30,
            target_path="amount",
        ),
        "f.card_txn_15m": FeatureSpec(
            kind="count",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=15,
        ),
        "f.cash_count_60m": FeatureSpec(
            kind="count",
            event_types=frozenset({"MFS_CASHOUT"}),
            key_path="customer.id",
            window_mins=60,
        ),
        "f.cash_max_45m": FeatureSpec(
            kind="max",
            event_types=frozenset({"MFS_CASHOUT"}),
            key_path="account_id",
            window_mins=45,
            target_path="amount",
        ),
        "f.cashouts_10m": FeatureSpec(
            kind="count",
            event_types=frozenset({"MFS_CASHOUT"}),
            key_path="account_id",
            window_mins=10,
        ),
        "f.cp_senders_30m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"TRANSFER"}),
            key_path="counterparty.account_id",
            window_mins=30,
            includes_current=True,
            target_path="account_id",
        ),
        "f.cust_amt_60m": FeatureSpec(
            kind="sum",
            event_types=frozenset({"TRANSFER", "LOGIN"}),
            key_path="customer.id",
            window_mins=60,
            target_path="amount",
        ),
        "f.dev_big_60m": FeatureSpec(
            kind="count",
            event_types=frozenset({"TRANSFER", "MFS_CASHOUT"}),
            key_path="device_id",
            window_mins=60,
            predicate=_pred_amount_gte_10000,
        ),
        "f.dev_fail_30m": FeatureSpec(
            kind="count",
            event_types=frozenset({"LOGIN"}),
            key_path="device_id",
            window_mins=30,
            predicate=_pred_failed_login,
        ),
        "f.dev_people_60m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"LOGIN", "TRANSFER"}),
            key_path="device_id",
            window_mins=60,
            target_path="customer.id",
        ),
        "f.devices_60m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"LOGIN"}),
            key_path="customer.id",
            window_mins=60,
            target_path="device_id",
        ),
        "f.failed_25m": FeatureSpec(
            kind="count",
            event_types=frozenset({"LOGIN"}),
            key_path="customer.id",
            window_mins=25,
            predicate=_pred_failed_login,
        ),
        "f.last_memo": FeatureSpec(
            kind="latest_field",
            event_types=frozenset({"TRANSFER"}),
            key_path="account_id",
            target_path="memo",
        ),
        "f.last_out_memo": FeatureSpec(
            kind="latest_field",
            event_types=frozenset({"TRANSFER", "MFS_CASHOUT"}),
            key_path="account_id",
            target_path="memo",
        ),
        "f.last_reset_method": FeatureSpec(
            kind="latest_field",
            event_types=frozenset({"PASSWORD_RESET"}),
            key_path="customer.id",
            target_path="method",
        ),
        "f.mins_since_device_change": FeatureSpec(
            kind="mins_since",
            event_types=frozenset({"DEVICE_CHANGE"}),
            key_path="customer.id",
        ),
        "f.mins_since_fail": FeatureSpec(
            kind="mins_since",
            event_types=frozenset({"LOGIN"}),
            key_path="customer.id",
            predicate=_pred_failed_login,
        ),
        "f.mins_since_login": FeatureSpec(
            kind="mins_since",
            event_types=frozenset({"LOGIN"}),
            key_path="customer.id",
            predicate=_pred_success_login,
        ),
        "f.mins_since_out": FeatureSpec(
            kind="mins_since",
            event_types=OUTGOING_TYPES,
            key_path="account_id",
        ),
        "f.mins_since_reset": FeatureSpec(
            kind="mins_since",
            event_types=frozenset({"PASSWORD_RESET"}),
            key_path="customer.id",
        ),
        "f.mins_since_sim_swap": FeatureSpec(
            kind="mins_since",
            event_types=frozenset({"SIM_SWAP"}),
            key_path="customer.id",
        ),
        "f.new_device": FeatureSpec(
            kind="latest_field",
            event_types=frozenset({"DEVICE_CHANGE"}),
            key_path="customer.id",
            target_path="new_device_id",
        ),
        "f.out_cnt_60m": FeatureSpec(
            kind="count",
            event_types=OUTGOING_TYPES,
            key_path="account_id",
            window_mins=60,
        ),
        "f.out_new_sum_90m": FeatureSpec(
            kind="sum",
            event_types=frozenset({"TRANSFER"}),
            key_path="account_id",
            window_mins=90,
            target_path="amount",
            predicate=_pred_new_counterparty,
        ),
        "f.out_sum_30m_inc": FeatureSpec(
            kind="sum",
            event_types=OUTGOING_TYPES,
            key_path="account_id",
            window_mins=30,
            includes_current=True,
            target_path="amount",
        ),
        "f.payers_60m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"TRANSFER"}),
            key_path="counterparty.account_id",
            window_mins=60,
            target_path="account_id",
        ),
        "f.senders_15m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"TRANSFER"}),
            key_path="counterparty.account_id",
            window_mins=15,
            includes_current=True,
            target_path="account_id",
        ),
        "f.senders_to_cp_60m": FeatureSpec(
            kind="distinct",
            event_types=frozenset({"TRANSFER"}),
            key_path="counterparty.account_id",
            window_mins=60,
            includes_current=True,
            target_path="account_id",
        ),
        "f.small_card_10m": FeatureSpec(
            kind="count",
            event_types=frozenset({"CARD_TXN"}),
            key_path="card_id",
            window_mins=10,
            predicate=_pred_amount_lte_100,
        ),
        "f.tr_max_60m": FeatureSpec(
            kind="max",
            event_types=frozenset({"TRANSFER"}),
            key_path="account_id",
            window_mins=60,
            target_path="amount",
        ),
    }

    for n in (20, 30, 45, 60):
        specs[f"f.failed_logins_{n}m"] = FeatureSpec(
            kind="count",
            event_types=frozenset({"LOGIN"}),
            key_path="customer.id",
            window_mins=n,
            predicate=_pred_failed_login,
        )

    for n in (10, 15, 20, 25, 30):
        specs[f"f.out_count_{n}m"] = FeatureSpec(
            kind="count",
            event_types=OUTGOING_TYPES,
            key_path="account_id",
            window_mins=n,
        )

    for n in (15, 30, 60, 90):
        specs[f"f.out_sum_{n}m"] = FeatureSpec(
            kind="sum",
            event_types=OUTGOING_TYPES,
            key_path="account_id",
            window_mins=n,
            target_path="amount",
        )

    return specs


FEATURE_SPECS: dict[str, FeatureSpec] = _build_feature_specs()
ALL_FEATURE_NAMES: frozenset[str] = frozenset(FEATURE_SPECS.keys())
ALL_ECHOABLE_FACTS: frozenset[str] = ALL_BUILTIN_FACTS | ALL_FEATURE_NAMES


def _compute_builtin(
    name: str, session: SessionState, event: dict[str, Any], ts_epoch: int
) -> Any:
    ev_type = event.get("type")
    if name == "account.balance":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        acct = session.accounts.get(event.get("account_id", ""))
        return acct.balance if acct is not None else None

    if name == "txn.hour":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        return datetime.fromtimestamp(ts_epoch, tz=DHAKA_TZ).hour

    if name == "txn.geo_is_home":
        if ev_type not in ("TRANSFER", "MFS_CASHOUT"):
            return None
        geo = event.get("geo")
        home_geo = get_dotted(event, "customer.home_geo")
        if geo is None or home_geo is None:
            return None
        return geo == home_geo

    if name == "txn.amount_pct_of_monthly_avg":
        if ev_type not in MONEY_OUT_TYPES:
            return None
        amount = event.get("amount")
        avg_out = get_dotted(event, "customer.avg_monthly_out")
        if type(amount) is not int or type(avg_out) is not int:
            return None
        return (amount * 100) // max(1, avg_out)

    if ev_type != "TRANSFER":
        return None

    cp = event.get("counterparty")
    if type(cp) is not dict:
        return None

    if name == "counterparty.is_new":
        return cp.get("first_seen") is None

    if name == "counterparty.first_seen_days":
        first_seen = cp.get("first_seen")
        if first_seen is None:
            return None
        fs_date = parse_ymd_date(first_seen)
        ev_date = datetime.fromtimestamp(ts_epoch, tz=DHAKA_TZ).date()
        return (ev_date - fs_date).days

    if name == "counterparty.confirmed_fraud":
        return cp.get("account_id") in session.confirmed_fraud_payees

    if name == "counterparty.mins_since_beneficiary_add":
        cust_id = get_dotted(event, "customer.id")
        cp_acct = cp.get("account_id")
        if cust_id is None or cp_acct is None:
            return None
        for entry in reversed(session.history):
            hev = entry.event
            if hev.get("type") != "BENEFICIARY_ADD":
                continue
            if get_dotted(hev, "customer.id") != cust_id:
                continue
            if get_dotted(hev, "beneficiary.account_id") != cp_acct:
                continue
            return (ts_epoch - entry.ts_epoch) // 60
        return None

    return None


def compute_feature(
    name: str, session: SessionState, event: dict[str, Any], ts_epoch: int
) -> Any:
    """Compute any built-in fact or Keyword Table feature. Unknown names return None."""
    if name in ALL_BUILTIN_FACTS:
        return _compute_builtin(name, session, event, ts_epoch)

    spec = FEATURE_SPECS.get(name)
    if spec is None:
        return None

    curr_key = get_dotted(event, spec.key_path)
    if curr_key is None:
        return None

    if spec.kind in ("latest_field", "mins_since"):
        for entry in reversed(session.history):
            hev = entry.event
            if hev.get("type") not in spec.event_types:
                continue
            if get_dotted(hev, spec.key_path) != curr_key:
                continue
            if spec.predicate is not None and not spec.predicate(hev):
                continue
            if spec.kind == "mins_since":
                return (ts_epoch - entry.ts_epoch) // 60
            assert spec.target_path is not None
            return get_dotted(hev, spec.target_path)
        return None

    assert spec.window_mins is not None
    window_start = ts_epoch - spec.window_mins * 60

    matched_events: list[dict[str, Any]] = []
    for entry in session.history:
        if entry.ts_epoch < window_start or entry.ts_epoch > ts_epoch:
            continue
        hev = entry.event
        if hev.get("type") not in spec.event_types:
            continue
        if get_dotted(hev, spec.key_path) != curr_key:
            continue
        if spec.predicate is not None and not spec.predicate(hev):
            continue
        matched_events.append(hev)

    if spec.includes_current:
        if (
            event.get("type") in spec.event_types
            and (spec.predicate is None or spec.predicate(event))
        ):
            matched_events.append(event)

    if spec.kind == "count":
        return len(matched_events)

    if spec.kind == "sum":
        assert spec.target_path is not None
        total = 0
        for ev in matched_events:
            val = get_dotted(ev, spec.target_path)
            if type(val) is int:
                total += val
        return total

    if spec.kind == "max":
        assert spec.target_path is not None
        best: int | None = None
        for ev in matched_events:
            val = get_dotted(ev, spec.target_path)
            if type(val) is int:
                if best is None or val > best:
                    best = val
        return best

    if spec.kind == "distinct":
        assert spec.target_path is not None
        seen: set[tuple[type, Any]] = set()
        for ev in matched_events:
            val = get_dotted(ev, spec.target_path)
            if val is not None:
                seen.add((type(val), val))
        return len(seen)

    return None


def compute_facts_for_ruleset(
    session: SessionState,
    event: dict[str, Any],
    ts_epoch: int,
    ruleset: CompiledRuleset,
) -> dict[str, Any]:
    """Compute the exact `facts` dict to echo on responses reaching the rule engine."""
    result: dict[str, Any] = {}
    for fact_name in ruleset.active_fact_names:
        if fact_name in ALL_ECHOABLE_FACTS:
            result[fact_name] = compute_feature(fact_name, session, event, ts_epoch)
    return result


def resolve_fact(
    fact_name: str,
    session: SessionState,
    event: dict[str, Any],
    ts_epoch: int,
    precomputed: dict[str, Any],
) -> Any:
    """Resolve any fact for leaf condition evaluation."""
    if fact_name.startswith("event."):
        return resolve_event_field(fact_name, event)
    if fact_name in precomputed:
        return precomputed[fact_name]
    if fact_name in ALL_ECHOABLE_FACTS:
        val = compute_feature(fact_name, session, event, ts_epoch)
        precomputed[fact_name] = val
        return val
    return None
