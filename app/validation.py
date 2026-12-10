"""Strict request envelope and field validation."""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any

from app.state import SessionState

DHAKA_TZ = timezone(timedelta(hours=6))
TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\+06:00$")
DATE_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")

VALID_EVENT_TYPES = frozenset(
    {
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
)

MONEY_IN_TYPES = frozenset({"SALARY_CREDIT", "REMITTANCE_IN"})
MONEY_OUT_TYPES = frozenset({"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"})
MONEY_TYPES = MONEY_IN_TYPES | MONEY_OUT_TYPES

VALID_RAILS = frozenset({"NPSB", "BEFTN", "RTGS", "INTERNAL"})
VALID_ENTRY_MODES = frozenset({"ONLINE", "POS"})
VALID_VERDICTS = frozenset({"FRAUD", "LEGIT"})
VALID_SEGMENTS = frozenset(
    {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
)
VALID_AGE_BANDS = frozenset({"18-25", "26-35", "36-45", "46-59", "60+"})


class ValidationError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        super().__init__(code)
        self.status_code = status_code
        self.code = code


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _is_strict_bool(value: Any) -> bool:
    return type(value) is bool


def _is_strict_str(value: Any) -> bool:
    return type(value) is str


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    if not raw_body:
        raise ValidationError(400, "MALFORMED_JSON")
    try:
        parsed = json.loads(raw_body)
    except Exception as exc:
        raise ValidationError(400, "MALFORMED_JSON") from exc
    if type(parsed) is not dict:
        raise ValidationError(400, "MALFORMED_JSON")
    return parsed


def parse_dhaka_ts(value: Any) -> int:
    if not _is_strict_str(value):
        raise ValidationError(400, "INVALID_FIELD")
    m = TS_RE.match(value)
    if not m:
        raise ValidationError(400, "INVALID_FIELD")
    try:
        dt = datetime(
            int(m.group(1)),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
            tzinfo=DHAKA_TZ,
        )
    except ValueError as exc:
        raise ValidationError(400, "INVALID_FIELD") from exc
    return int(dt.timestamp())


def parse_ymd_date(value: Any) -> date:
    if not _is_strict_str(value):
        raise ValidationError(400, "INVALID_FIELD")
    m = DATE_RE.match(value)
    if not m:
        raise ValidationError(400, "INVALID_FIELD")
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError as exc:
        raise ValidationError(400, "INVALID_FIELD") from exc


def _require(obj: dict[str, Any], key: str) -> Any:
    if key not in obj or obj[key] is None:
        raise ValidationError(400, "MISSING_FIELD")
    return obj[key]


def _require_str(obj: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    val = _require(obj, key)
    if not _is_strict_str(val):
        raise ValidationError(400, "INVALID_FIELD")
    if not allow_empty and val == "":
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_int(obj: dict[str, Any], key: str, *, min_value: int | None = None) -> int:
    val = _require(obj, key)
    if not _is_strict_int(val):
        raise ValidationError(400, "INVALID_FIELD")
    if min_value is not None and val < min_value:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_enum(obj: dict[str, Any], key: str, allowed: frozenset[str]) -> str:
    val = _require(obj, key)
    if not _is_strict_str(val) or val not in allowed:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _require_dict(obj: dict[str, Any], key: str) -> dict[str, Any]:
    val = _require(obj, key)
    if type(val) is not dict:
        raise ValidationError(400, "INVALID_FIELD")
    return val


def _validate_customer(event: dict[str, Any]) -> None:
    cust = _require_dict(event, "customer")
    _require_str(cust, "id")
    _require_enum(cust, "segment", VALID_SEGMENTS)
    _require_enum(cust, "age_band", VALID_AGE_BANDS)
    _require_int(cust, "account_age_days", min_value=0)
    _require_int(cust, "last_active_days", min_value=0)
    _require_int(cust, "avg_monthly_out", min_value=0)
    _require_str(cust, "home_geo")


def _validate_optional_memo(event: dict[str, Any]) -> None:
    if "memo" in event and event["memo"] is not None:
        if not _is_strict_str(event["memo"]):
            raise ValidationError(400, "INVALID_FIELD")


def _validate_counterparty(event: dict[str, Any]) -> None:
    cp = _require_dict(event, "counterparty")
    _require_str(cp, "account_id")
    _require_str(cp, "bank")
    _require_str(cp, "name", allow_empty=True)
    if "first_seen" not in cp:
        raise ValidationError(400, "MISSING_FIELD")
    if cp["first_seen"] is not None:
        parse_ymd_date(cp["first_seen"])


def _validate_beneficiary(event: dict[str, Any]) -> None:
    ben = _require_dict(event, "beneficiary")
    _require_str(ben, "account_id")
    _require_str(ben, "bank")
    _require_str(ben, "name", allow_empty=True)


def _validate_merchant(event: dict[str, Any]) -> None:
    merch = _require_dict(event, "merchant")
    _require_str(merch, "id")
    _require_str(merch, "category")
    _require_str(merch, "country")


def _validate_ruleset_shape(rules: Any) -> None:
    if type(rules) is not dict:
        raise ValidationError(400, "INVALID_FIELD")
    _require_str(rules, "version")
    default = _require_dict(rules, "default")
    _require_str(default, "decision")
    _require_str(default, "reason")
    rule_list = _require(rules, "rules")
    if type(rule_list) is not list:
        raise ValidationError(400, "INVALID_FIELD")
    for item in rule_list:
        if type(item) is not dict:
            raise ValidationError(400, "INVALID_FIELD")
        _require_str(item, "id")
        _require_int(item, "priority")
        enabled = _require(item, "enabled")
        if not _is_strict_bool(enabled):
            raise ValidationError(400, "INVALID_FIELD")
        _require_str(item, "text", allow_empty=True)


def _validate_session_start_config(event: dict[str, Any]) -> None:
    cfg = _require_dict(event, "config")
    ns_epoch = parse_dhaka_ts(_require(cfg, "night_start"))
    ne_epoch = parse_dhaka_ts(_require(cfg, "night_end"))
    if ne_epoch < ns_epoch:
        raise ValidationError(400, "INVALID_FIELD")
    _require_int(cfg, "hold_capacity_per_hour", min_value=0)
    _require_int(cfg, "gap_timeout_ms", min_value=0)
    accounts = _require(cfg, "accounts")
    if type(accounts) is not list:
        raise ValidationError(400, "INVALID_FIELD")
    for acct in accounts:
        if type(acct) is not dict:
            raise ValidationError(400, "INVALID_FIELD")
        _require_str(acct, "account_id")
        _require_str(acct, "customer_id")
        _require_int(acct, "balance", min_value=0)
    _validate_ruleset_shape(_require(cfg, "rules"))


def validate_event(event: dict[str, Any]) -> int:
    """Validate envelope and type-specific fields. Returns ts as Unix epoch seconds."""
    _require_str(event, "session_id")
    _require_int(event, "seq", min_value=1)
    event_type = _require(event, "type")
    if not _is_strict_str(event_type):
        raise ValidationError(400, "INVALID_FIELD")
    if event_type not in VALID_EVENT_TYPES:
        raise ValidationError(400, "UNKNOWN_TYPE")

    ts_epoch = parse_dhaka_ts(_require(event, "ts"))
    received_epoch = parse_dhaka_ts(_require(event, "received_at"))
    if received_epoch < ts_epoch:
        raise ValidationError(400, "INVALID_FIELD")

    if event_type == "SESSION_START":
        _validate_session_start_config(event)
    elif event_type == "SESSION_END":
        pass
    elif event_type == "RULES_UPDATE":
        _validate_ruleset_shape(_require(event, "rules"))
    elif event_type == "ANALYST_VERDICT":
        _require_int(event, "ref_seq", min_value=1)
        _require_enum(event, "verdict", VALID_VERDICTS)
    elif event_type == "SIM_SWAP":
        _validate_customer(event)
    elif event_type == "LOGIN":
        _validate_customer(event)
        _require_str(event, "device_id")
        _require_str(event, "geo")
        success = _require(event, "success")
        if not _is_strict_bool(success):
            raise ValidationError(400, "INVALID_FIELD")
    elif event_type == "DEVICE_CHANGE":
        _validate_customer(event)
        _require_str(event, "old_device_id")
        _require_str(event, "new_device_id")
    elif event_type == "PASSWORD_RESET":
        _validate_customer(event)
        _require_str(event, "device_id")
        _require_str(event, "method")
    elif event_type == "BENEFICIARY_ADD":
        _validate_customer(event)
        _validate_beneficiary(event)
    elif event_type == "TRANSFER":
        _validate_customer(event)
        _require_str(event, "account_id")
        _require_int(event, "amount", min_value=1)
        _require_enum(event, "rail", VALID_RAILS)
        _require_str(event, "device_id")
        _require_str(event, "geo")
        _validate_counterparty(event)
        _validate_optional_memo(event)
    elif event_type == "MFS_CASHOUT":
        _validate_customer(event)
        _require_str(event, "account_id")
        _require_int(event, "amount", min_value=1)
        _require_str(event, "agent_id")
        _require_str(event, "geo")
        _validate_optional_memo(event)
    elif event_type == "CARD_TXN":
        _validate_customer(event)
        _require_str(event, "account_id")
        _require_int(event, "amount", min_value=1)
        _require_str(event, "card_id")
        _validate_merchant(event)
        _require_enum(event, "entry_mode", VALID_ENTRY_MODES)
    elif event_type == "BILL_PAY":
        _validate_customer(event)
        _require_str(event, "account_id")
        _require_int(event, "amount", min_value=1)
        _require_str(event, "biller_category")
    elif event_type == "SALARY_CREDIT":
        _validate_customer(event)
        _require_str(event, "account_id")
        _require_int(event, "amount", min_value=1)
        _require_str(event, "source")
    elif event_type == "REMITTANCE_IN":
        _validate_customer(event)
        _require_str(event, "account_id")
        _require_int(event, "amount", min_value=1)
        _require_str(event, "source_country")

    return ts_epoch


def validate_session_and_account(
    event: dict[str, Any], session: SessionState | None
) -> None:
    """Validate session existence and account membership for money events."""
    event_type = event["type"]
    if event_type == "SESSION_START":
        return
    if session is None:
        raise ValidationError(400, "UNKNOWN_SESSION")
    if event_type in MONEY_TYPES:
        account_id = event["account_id"]
        if account_id not in session.accounts:
            raise ValidationError(400, "UNKNOWN_ACCOUNT")
        if event_type == "TRANSFER" and event["rail"] == "INTERNAL":
            cp_acct = event["counterparty"]["account_id"]
            if cp_acct not in session.accounts:
                raise ValidationError(400, "UNKNOWN_ACCOUNT")
