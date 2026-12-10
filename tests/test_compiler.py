import pytest

from app.compiler import compile_ruleset, parse_rule_deterministic, validate_ast_condition


def test_deterministic_compiler_compiles_night0_r1_and_r2_verbatim() -> None:
    r1_text = (
        "If the customer's SIM was swapped 60 minutes ago or less, and it's a transfer "
        "to a payee they have never paid before, and on top of both of those either the "
        "amount is 50000 Taka or more or the account has already sent 1 or more outgoing "
        "payments (transfers, MFS cash-outs, card payments or bill payments) in the 10 "
        "minutes before this one, then decline it as an account takeover, freeze the "
        "account, and don't check any further rules."
    )
    rule1 = parse_rule_deterministic("R-ATO-02", 10, True, r1_text)
    assert rule1 is not None
    assert rule1.decision == "DECLINE"
    assert rule1.reason == "ACCOUNT_TAKEOVER"
    assert rule1.freeze is True
    assert rule1.stop is True
    assert rule1.when == {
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
    }

    r2_text_ato2 = (
        "Decline it as an account takeover and freeze the account when three things come "
        "together: the customer's latest SIM swap was 60 minutes ago or less, it's a "
        "transfer to a payee this customer has never paid before, and either the amount "
        "is at least 50000 Taka or this account already made at least 1 outgoing payment "
        "(a transfer, MFS cash-out, card payment or bill payment) in the 10 minutes "
        "before this one. Once that matches, don't check any further rules."
    )
    rule2 = parse_rule_deterministic("R-ATO-02", 10, True, r2_text_ato2)
    assert rule2 is not None
    assert rule2.when == rule1.when
    assert rule2.decision == "DECLINE"
    assert rule2.freeze is True
    assert rule2.stop is True

    r2_text_ato3 = (
        "If the customer has failed to log in 2 or more times in the 45 minutes before "
        "this event, and their SIM was swapped 60 minutes ago or less, hold it for the "
        "analysts as an account takeover, and keep checking the rest."
    )
    rule3 = parse_rule_deterministic("R-ATO-03", 20, True, r2_text_ato3)
    assert rule3 is not None
    assert rule3.decision == "HOLD"
    assert rule3.reason == "ACCOUNT_TAKEOVER"
    assert rule3.freeze is False
    assert rule3.stop is False
    assert rule3.when == {
        "all": [
            {"fact": "f.failed_logins_45m", "op": "gte", "value": 2},
            {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
        ]
    }


def test_deterministic_compiler_traps_not_lists_contains_type_mismatch_and_unknown_fact() -> None:
    # 1. contains_any with Bangla & English quoted terms + elderly segment
    r_scam = parse_rule_deterministic(
        "R-SCAM-1",
        10,
        True,
        'If the customer is an elderly customer, and the memo contains any of these, ignoring case: "urgent", "বিকাশ", "bonus", then hold it for the analysts as a social engineering scam, and keep checking the rest.',
    )
    assert r_scam is not None
    assert r_scam.when == {
        "all": [
            {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
            {"fact": "event.memo", "op": "contains_any", "value": ["urgent", "বিকাশ", "bonus"]},
        ]
    }
    assert r_scam.decision == "HOLD"
    assert r_scam.reason == "SOCIAL_ENGINEERING_SCAM"

    # 2. Intentional type mismatch ("the number 1" on boolean fact)
    r_type = parse_rule_deterministic(
        "R-TYPE",
        10,
        True,
        "If whether the payee is new equals the number 1, then decline it as mule activity, and don't check any further rules.",
    )
    assert r_type is not None
    assert r_type.when == {"fact": "counterparty.is_new", "op": "eq", "value": 1}
    assert type(r_type.when["value"]) is int

    # 3. not + is_missing + not_in single-element list
    r_not = parse_rule_deterministic(
        "R-NOT",
        15,
        True,
        'If it is not the case that the merchant\'s country is none of these: "BD", and the customer\'s SIM swap time is missing or null, then approve it with no fraud reason, and keep checking the rest.',
    )
    assert r_not is not None
    assert r_not.when == {
        "all": [
            {"not": {"fact": "event.merchant.country", "op": "not_in", "value": ["BD"]}},
            {"fact": "f.mins_since_sim_swap", "op": "is_missing", "value": None},
        ]
    }
    assert r_not.decision == "APPROVE"
    assert r_not.reason == "NONE"

    # 4. Empty list & empty group
    r_empty = parse_rule_deterministic(
        "R-EMPTY",
        30,
        True,
        "If all of an empty list of conditions are met, which is always true, then approve it with no fraud reason, and don't check any further rules.",
    )
    assert r_empty is not None
    assert r_empty.when == {"all": []}

    # 5. Undefined window (45m outgoing count is NOT in Keyword Table!) -> maps to unknown fact (never f.out_count_30m!)
    r_undef = parse_rule_deterministic(
        "R-UNDEF",
        40,
        True,
        "If the account has already sent 3 or more outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 45 minutes before this one, then hold it as mule activity, and keep checking the rest.",
    )
    assert r_undef is not None
    assert r_undef.when["fact"].startswith("f.__unknown__")
    assert r_undef.referenced_facts == frozenset()


@pytest.mark.asyncio
async def test_compile_ruleset_sorts_by_priority_then_id_and_skips_disabled() -> None:
    rs = await compile_ruleset(
        {
            "version": "V-TEST",
            "default": {"decision": "APPROVE", "reason": "NONE"},
            "rules": [
                {
                    "id": "R-B",
                    "priority": 10,
                    "enabled": True,
                    "text": "If the amount is more than 10000 Taka, then hold it as mule activity, and keep checking the rest.",
                },
                {
                    "id": "R-A",
                    "priority": 10,
                    "enabled": True,
                    "text": "If the amount is less than 500 Taka, then approve it with no fraud reason, and don't check any further rules.",
                },
                {
                    "id": "R-OFF",
                    "priority": 1,
                    "enabled": False,
                    "text": "completely unparseable disabled rule gibberish",
                },
            ],
        }
    )
    assert rs is not None
    assert [r.id for r in rs.rules] == ["R-OFF", "R-A", "R-B"]
    assert [r.id for r in rs.enabled_rules] == ["R-A", "R-B"]


def test_compound_empty_condition_groups_do_not_short_circuit_parent() -> None:
    r_nfc = parse_rule_deterministic(
        "R-NFC",
        10,
        True,
        'If the customer\'s memo on this event contains any of these, ignoring case: "caf\u00e9", "\u09b2\u09cb\u09a3", and all of an empty list of conditions are met, which is always true, decline it as a social engineering scam, and don\'t check any further rules.',
    )
    assert r_nfc is not None
    assert r_nfc.when == {
        "all": [
            {"fact": "event.memo", "op": "contains_any", "value": ["caf\u00e9", "\u09b2\u09cb\u09a3"]},
            {"all": []},
        ]
    }

    r_deep = parse_rule_deterministic(
        "R-DEEP",
        15,
        True,
        "If all of these hold: the customer belongs to elderly customers, the transfer is sent by RTGS, and it is not the case that either any one of an empty list of conditions is met, which is never true, or it is not the case that the customer is aged 60 or more, decline it as a dormant reactivation, and don't check any further rules.",
    )
    assert r_deep is not None
    assert r_deep.when == {
        "all": [
            {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
            {"fact": "event.rail", "op": "eq", "value": "RTGS"},
            {
                "not": {
                    "any": [
                        {"any": []},
                        {"not": {"fact": "event.customer.age_band", "op": "eq", "value": "60+"}},
                    ]
                }
            },
        ]
    }


def test_group_headers_with_hold_and_participial_counting_clauses() -> None:
    r_vel = parse_rule_deterministic(
        "R-VEL",
        10,
        True,
        "If the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 60 minutes before this event is at least 28, and the sum of amounts of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 60 minutes before this event, not counting this event, is at least 280000 Taka, hold it for the analysts as an account takeover, and don't check any further rules.",
    )
    assert r_vel is not None
    assert r_vel.when == {
        "all": [
            {"fact": "f.out_cnt_60m", "op": "gte", "value": 28},
            {"fact": "f.out_sum_60m", "op": "gte", "value": 280000},
        ]
    }

    r_twins = parse_rule_deterministic(
        "R-TWINS",
        20,
        True,
        "If all of these hold: the number of different source accounts among earlier transfers to the same payee account in the 60 minutes before this event, not counting this event, is equal to 1, the number of different source accounts among transfers to the same payee account in the 60 minutes before this event, counting this event as well if it qualifies, is equal to 2, the sum of amounts of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event, not counting this event, is equal to 0, and the sum of amounts of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event, counting this event as well if it qualifies, is at least 1000, hold it for the analysts as mule activity, and keep checking the rest.",
    )
    assert r_twins is not None
    assert r_twins.when == {
        "all": [
            {"fact": "f.payers_60m", "op": "eq", "value": 1},
            {"fact": "f.senders_to_cp_60m", "op": "eq", "value": 2},
            {"fact": "f.out_sum_30m", "op": "eq", "value": 0},
            {"fact": "f.out_sum_30m_inc", "op": "gte", "value": 1000},
        ]
    }


def test_keyword_mappings_new_device_senders_pct_monthly_hour_first_seen_days_and_embedded_filters() -> None:
    r_dev = parse_rule_deterministic(
        "R-DEV",
        10,
        True,
        'If the method of the latest earlier password reset of the same customer is equal to "SMS_OTP", and the new device after the latest earlier device change of the same customer is equal to "D-ATTACK", decline it as an account takeover, freeze the account, and don\'t check any further rules.',
    )
    assert r_dev is not None
    assert r_dev.when == {
        "all": [
            {"fact": "f.last_reset_method", "op": "eq", "value": "SMS_OTP"},
            {"fact": "f.new_device", "op": "eq", "value": "D-ATTACK"},
        ]
    }

    r_mule = parse_rule_deterministic(
        "R-MULE",
        10,
        True,
        "If the number of different source accounts among transfers to the same payee account in the 15 minutes before this event, counting this event as well if it qualifies, is at least 3, decline it as mule activity, and don't check any further rules.",
    )
    assert r_mule is not None
    assert r_mule.when == {"fact": "f.senders_15m", "op": "gte", "value": 3}

    r_misc = parse_rule_deterministic(
        "R-MISC",
        10,
        True,
        "If all of these hold: the hour on a clock in Dhaka when this event happened is equal to 0, the amount as a percentage of the customer's monthly average outgoing amount is equal to 66, the number of days on a calendar in Dhaka since this customer first paid this payee is equal to 1, and the number of earlier card payments of at most 100 Taka on the same card in the 10 minutes before this event is equal to 0, hold it for the analysts as card testing, and keep checking the rest.",
    )
    assert r_misc is not None
    assert r_misc.when == {
        "all": [
            {"fact": "txn.hour", "op": "eq", "value": 0},
            {"fact": "txn.amount_pct_of_monthly_avg", "op": "eq", "value": 66},
            {"fact": "counterparty.first_seen_days", "op": "eq", "value": 1},
            {"fact": "f.small_card_10m", "op": "eq", "value": 0},
        ]
    }


def test_strict_keyword_validation_rejects_hallucinated_llm_facts() -> None:
    assert validate_ast_condition(
        {"fact": "f.out_cnt_60m", "op": "gte", "value": 2}, strict_keywords=True
    )
    assert validate_ast_condition(
        {"fact": "f.__unknown__", "op": "gte", "value": 1}, strict_keywords=True
    )
    # Hallucinated/non-table names must be rejected in strict mode
    assert not validate_ast_condition(
        {"fact": "f.out_count_60m", "op": "gte", "value": 2}, strict_keywords=True
    )
    assert not validate_ast_condition(
        {"fact": "event.counterparty.is_new", "op": "eq", "value": True}, strict_keywords=True
    )
    assert not validate_ast_condition(
        {"fact": "event.amount", "op": "gte", "value": "50000"}, strict_keywords=True
    )
