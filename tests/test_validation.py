import pytest

from app.state import AccountState, SessionState
from app.validation import (
    ValidationError,
    parse_json_object,
    parse_dhaka_ts,
    validate_event,
    validate_session_and_account,
)


def _customer() -> dict:
    return {
        "id": "C-101",
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 365,
        "last_active_days": 2,
        "avg_monthly_out": 30000,
        "home_geo": "Dhaka",
    }


def _base(event_type: str, seq: int = 2) -> dict:
    return {
        "session_id": "S-1",
        "seq": seq,
        "type": event_type,
        "ts": "2026-12-10T22:40:00+06:00",
        "received_at": "2026-12-10T22:40:02+06:00",
    }


def _transfer() -> dict:
    e = _base("TRANSFER", seq=2)
    e.update(
        {
            "customer": _customer(),
            "account_id": "A-101",
            "amount": 5000,
            "rail": "NPSB",
            "device_id": "D-1",
            "geo": "Dhaka",
            "counterparty": {
                "account_id": "X-900",
                "bank": "City Bank",
                "name": "Rahim",
                "first_seen": None,
            },
        }
    )
    return e


def _session() -> SessionState:
    return SessionState(
        session_id="S-1",
        night_start_ts=parse_dhaka_ts("2026-12-10T22:30:00+06:00"),
        night_end_ts=parse_dhaka_ts("2026-12-11T04:00:00+06:00"),
        hold_capacity_per_hour=5,
        gap_timeout_ms=1500,
        accounts={
            "A-101": AccountState(account_id="A-101", customer_id="C-101", balance=50000),
            "A-102": AccountState(account_id="A-102", customer_id="C-102", balance=10000),
        },
    )


@pytest.mark.parametrize("raw", [b"", b"{bad", b"[]", b"123", b'"str"', b"null", b"true"])
def test_malformed_json_raises_400(raw: bytes) -> None:
    with pytest.raises(ValidationError) as exc:
        parse_json_object(raw)
    assert exc.value.status_code == 400
    assert exc.value.code == "MALFORMED_JSON"


def test_missing_envelope_field_or_null_raises_missing_field() -> None:
    for field in ("session_id", "seq", "type", "ts", "received_at"):
        ev = _base("SESSION_END")
        del ev[field]
        with pytest.raises(ValidationError) as exc:
            validate_event(ev)
        assert exc.value.status_code == 400
        assert exc.value.code == "MISSING_FIELD"

        ev2 = _base("SESSION_END")
        ev2[field] = None
        with pytest.raises(ValidationError) as exc2:
            validate_event(ev2)
        assert exc2.value.status_code == 400
        assert exc2.value.code == "MISSING_FIELD"


def test_unknown_type_raises_400() -> None:
    ev = _base("WIRE_TRANSFER")
    with pytest.raises(ValidationError) as exc:
        validate_event(ev)
    assert exc.value.status_code == 400
    assert exc.value.code == "UNKNOWN_TYPE"


def test_strict_type_and_value_checks_raise_invalid_field() -> None:
    # bool is not int for seq and amount
    for bad_seq in (True, False, 0, -1, 1.5, "2"):
        ev = _base("SESSION_END")
        ev["seq"] = bad_seq
        with pytest.raises(ValidationError) as exc:
            validate_event(ev)
        assert exc.value.code == "INVALID_FIELD"

    for bad_amount in (0, -100, True, 100.5, "500"):
        ev = _transfer()
        ev["amount"] = bad_amount
        with pytest.raises(ValidationError) as exc:
            validate_event(ev)
        assert exc.value.code == "INVALID_FIELD"

    # Bad rail
    ev = _transfer()
    ev["rail"] = "SWIFT"
    with pytest.raises(ValidationError) as exc:
        validate_event(ev)
    assert exc.value.code == "INVALID_FIELD"

    # Bad timestamp formats
    for bad_ts in (
        "2026-12-10T22:40:00Z",
        "2026-12-10T22:40:00.123+06:00",
        "2026-13-40T22:40:00+06:00",
        "not-a-ts",
    ):
        ev = _base("SESSION_END")
        ev["ts"] = bad_ts
        with pytest.raises(ValidationError) as exc:
            validate_event(ev)
        assert exc.value.code == "INVALID_FIELD"


def test_counterparty_first_seen_key_required_but_value_nullable() -> None:
    # null value is valid
    ev = _transfer()
    ev["counterparty"]["first_seen"] = None
    validate_event(ev)

    # YYYY-MM-DD value is valid
    ev["counterparty"]["first_seen"] = "2026-10-01"
    validate_event(ev)

    # bad date raises INVALID_FIELD
    ev["counterparty"]["first_seen"] = "2026-02-30"
    with pytest.raises(ValidationError) as exc:
        validate_event(ev)
    assert exc.value.code == "INVALID_FIELD"

    # missing key raises MISSING_FIELD
    del ev["counterparty"]["first_seen"]
    with pytest.raises(ValidationError) as exc2:
        validate_event(ev)
    assert exc2.value.code == "MISSING_FIELD"


def test_memo_optional_and_nullable_and_extra_fields_ignored() -> None:
    ev = _transfer()
    ev["extra_unlisted_field"] = {"nested": 123}
    validate_event(ev)  # memo absent

    ev["memo"] = None
    validate_event(ev)  # memo null

    ev["memo"] = "ভালোবাসা send money"
    validate_event(ev)  # memo string

    ev["memo"] = 12345
    with pytest.raises(ValidationError) as exc:
        validate_event(ev)
    assert exc.value.code == "INVALID_FIELD"


def test_all_15_valid_event_types_pass_validation() -> None:
    events = [
        {
            **_base("SESSION_START", seq=1),
            "config": {
                "night_start": "2026-12-10T22:30:00+06:00",
                "night_end": "2026-12-11T04:00:00+06:00",
                "hold_capacity_per_hour": 5,
                "gap_timeout_ms": 1500,
                "accounts": [{"account_id": "A-101", "customer_id": "C-101", "balance": 50000}],
                "rules": {"version": "R-1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
            },
        },
        _base("SESSION_END", seq=15),
        {
            **_base("RULES_UPDATE", seq=2),
            "rules": {"version": "R-2", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
        },
        _transfer(),
        {
            **_base("MFS_CASHOUT", seq=3),
            "customer": _customer(),
            "account_id": "A-101",
            "amount": 2000,
            "agent_id": "AG-1",
            "geo": "Dhaka",
        },
        {
            **_base("CARD_TXN", seq=4),
            "customer": _customer(),
            "account_id": "A-101",
            "amount": 500,
            "card_id": "CARD-1",
            "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
            "entry_mode": "POS",
        },
        {
            **_base("BILL_PAY", seq=5),
            "customer": _customer(),
            "account_id": "A-101",
            "amount": 1200,
            "biller_category": "ELECTRICITY",
        },
        {
            **_base("SALARY_CREDIT", seq=6),
            "customer": _customer(),
            "account_id": "A-101",
            "amount": 40000,
            "source": "Acme Ltd",
        },
        {
            **_base("REMITTANCE_IN", seq=7),
            "customer": _customer(),
            "account_id": "A-101",
            "amount": 60000,
            "source_country": "UAE",
        },
        {
            **_base("LOGIN", seq=8),
            "customer": _customer(),
            "device_id": "D-1",
            "geo": "Dhaka",
            "success": True,
        },
        {
            **_base("DEVICE_CHANGE", seq=9),
            "customer": _customer(),
            "old_device_id": "D-1",
            "new_device_id": "D-2",
        },
        {**_base("SIM_SWAP", seq=10), "customer": _customer()},
        {
            **_base("PASSWORD_RESET", seq=11),
            "customer": _customer(),
            "device_id": "D-2",
            "method": "SMS_OTP",
        },
        {
            **_base("BENEFICIARY_ADD", seq=12),
            "customer": _customer(),
            "beneficiary": {"account_id": "X-900", "bank": "City Bank", "name": "Rahim"},
        },
        {**_base("ANALYST_VERDICT", seq=13), "ref_seq": 2, "verdict": "FRAUD"},
    ]
    for ev in events:
        ts_epoch = validate_event(ev)
        assert isinstance(ts_epoch, int)


def test_unknown_session_and_unknown_account() -> None:
    ev = _transfer()
    with pytest.raises(ValidationError) as exc:
        validate_session_and_account(ev, None)
    assert exc.value.code == "UNKNOWN_SESSION"

    sess = _session()
    ev_bad_acct = _transfer()
    ev_bad_acct["account_id"] = "A-999"
    with pytest.raises(ValidationError) as exc2:
        validate_session_and_account(ev_bad_acct, sess)
    assert exc2.value.code == "UNKNOWN_ACCOUNT"

    # INTERNAL transfer counterparty must also exist in config.accounts
    ev_internal_bad = _transfer()
    ev_internal_bad["rail"] = "INTERNAL"
    ev_internal_bad["counterparty"]["account_id"] = "A-999"
    with pytest.raises(ValidationError) as exc3:
        validate_session_and_account(ev_internal_bad, sess)
    assert exc3.value.code == "UNKNOWN_ACCOUNT"

    # INTERNAL transfer to known account passes
    ev_internal_ok = _transfer()
    ev_internal_ok["rail"] = "INTERNAL"
    ev_internal_ok["counterparty"]["account_id"] = "A-102"
    validate_session_and_account(ev_internal_ok, sess)


def test_received_at_earlier_than_ts_raises_invalid_field() -> None:
    ev = _transfer()
    ev["ts"] = "2026-12-10T22:05:00+06:00"
    ev["received_at"] = "2026-12-10T22:04:59+06:00"
    with pytest.raises(ValidationError) as exc:
        validate_event(ev)
    assert exc.value.status_code == 400
    assert exc.value.code == "INVALID_FIELD"

    # Equal ts and received_at remains valid
    ev["received_at"] = "2026-12-10T22:05:00+06:00"
    assert isinstance(validate_event(ev), int)
