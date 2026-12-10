import pytest

from app.compiler import compile_ruleset, parse_rule_deterministic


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
