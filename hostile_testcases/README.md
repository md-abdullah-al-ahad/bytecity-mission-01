# Night Watch Hostile Black-Box Test Suite

Adversarial test suite created strictly from `Night_Watch_Problem_Statement.pdf`, `Night_Watch_Rule_Language.pdf`, and `Night_Watch_Night_0.json` without reading any implementation code.

Every file under `nights/` uses the exact `Night_Watch_Night_0.json` schema (`night`, `path`, `waves`, `saved_reference`, `saved_if_answered`, `night_taka`, `deliveries`) so it can be fed either to your own Night-0 harness or executed live over HTTP via `run_hostile_tests.py`.

## Quick Start

Run the entire hostile suite (raw malformed payloads + `H-01`..`H-10` + parallel concurrent `H-11`/`H-12` isolation) against a running server:

```bash
python3 hostile_testcases/run_hostile_tests.py --url http://localhost:8000
```

Run a single hostile night:

```bash
python3 hostile_testcases/run_hostile_tests.py --url http://localhost:8000 --night H-03
```

Re-verify ground-truth generation against official `Night_Watch_Night_0.json`:

```bash
python3 hostile_testcases/generate_nights.py
```

## Attack Matrix (12 Hostile Nights + Raw HTTP Malformed Payloads)

| Night | Primary Dimensions | Specific Traps Targeted |
|---|---|---|
| Raw HTTP | Validation | Truncated JSON, empty body, JSON array `[]`, string `"..."`, number `42`, `null`, `true` (must return `400 MALFORMED_JSON`, never `500`) |
| `H-01` | Validation, Idempotency | All six `400` codes (`UNKNOWN_SESSION`, `UNKNOWN_TYPE`, `MISSING_FIELD`, `INVALID_FIELD`, `UNKNOWN_ACCOUNT`); `counterparty.first_seen` key absent (`400`) vs `null` (`200`); Python `isinstance(True, int)` trap (`amount: true`, `success: 1`); `amount: 0` and float; `received_at < ts`; fractional/UTC timestamps; non-leap `2026-02-29`; `INTERNAL` transfer to unregistered `counterparty.account_id`; 14 consecutive `400`s on `seq=2` followed by valid `seq=2` (verifying `400` never consumes `seq` or pollutes history); unknown extra JSON fields ignored |
| `H-02` | Rule Engine, Facts | `neq` and `not_in` returning `false` on missing/null `memo` vs `true` on empty string `""`; strict JSON type mismatch (`counterparty.is_new` `eq 1` and `neq 0` both `false`); undefined window (`20 minutes` card payments) treated as missing fact wrapped in `not(...)` rather than `422` or dynamic SQL window; Unicode NFD-to-NFC (`CAFE\u0301` and decomposed Bangla `\u09b2\u09c7\u09be\u09a3`); 5-level nested `all/any/not` with empty `all`/`any`; prompt injection inside `memo` and `counterparty.name` |
| `H-03` | Facts & Features (18m) | `60m 59s` divergence (`f.mins_since_fail == 60` while `f.failed_logins_60m == 0`); exact `60m 00s` `[t-W, t]` inclusion; inclusive-vs-exclusive twins (`f.payers_60m` vs `f.senders_to_cp_60m`, `f.out_sum_30m` vs `f.out_sum_30m_inc`, `f.card_max_30m` vs `f.card_max_120m`, `f.agents_90m`); `f.last_memo` overwritten by `memo: null` (must be `null`, not older transfer's memo) while `f.last_out_memo` reads subsequent `MFS_CASHOUT`; `null` vs `0`/`false` on `CARD_TXN` and `BILL_PAY` when feature keys (`card_id`, `device_id`, `geo`, `counterparty`) are absent; `floor(200*100/300) == 66`; `avg_monthly_out == 0`; Dhaka midnight (`00:05+06:00` vs UTC `18:05`) on `txn.hour` and `counterparty.first_seen_days` |
| `H-04` | Rule Engine, Caching | Negative priorities; exact codepoint tie-breaking (`"R-10" < "R-2" < "R-2A" < "R-2_"`); multi-rule `HOLD` -> `DECLINE` escalation and ordered `reason_codes`; non-`APPROVE` ruleset `default`; early `stop: true` whitelist rule still reporting all enabled rules' `facts` while excluding `enabled: false` rules' `facts`; `RULES_UPDATE` cache-poisoning reusing identical `version` and `rule.id` with different English rule text |
| `H-05` | Ledger, Verdicts | 64-bit Taka amounts (`> 2^31 - 1`); pipeline order (`REMITTANCE_IN` credited into frozen account without rules; Step 2 `ACCOUNT_FROZEN` beating Step 3 `INSUFFICIENT_FUNDS`; Step 3 `INSUFFICIENT_FUNDS` beating Step 4 `FREEZE` rule while still counting in feature history); cross-account Dhaka clock-hour `hold_capacity_per_hour` (`ts=22:59:55` with `received_at=23:00:04`, non-replenishment after `FRAUD` verdict, reset at `ts=23:00:10`); `INTERNAL` held transfer crediting receiver only after `LEGIT` verdict; `FRAUD` verdict on an `APPROVE`d transfer setting `counterparty.confirmed_fraud = true` with zero money refund; repeated conflicting `ANALYST_VERDICT` ignored |
| `H-06` | Out-of-Order (12m) | Two full reverse-order waves (`[5,4,3,2]` and `[9,8,7,6]`) where early-arriving transfers depend on late-arriving `SALARY_CREDIT`, `SIM_SWAP`, `PASSWORD_RESET`, `DEVICE_CHANGE`, `RULES_UPDATE`, and an earlier transfer's `FREEZE` within the same wave |
| `H-07` | Gap Timeout, Stale Seq | Dropped `SIM_SWAP` (`seq=3`) waiting `gap_timeout_ms` (`1500ms`) then late `409 STALE_SEQ` copies that must never enter history, plus a **6-consecutive-event blackout** (`seq 5..10` dropped, `seq=11` arrives) catching implementations that sleep `6 x 1500ms = 9.0s` and breach the `8.0s` request timeout |
| `H-08` | Idempotency (9m) | Duplicate `SESSION_START` without state reset; duplicate `TRANSFER` replayed after `RULES_UPDATE`, balance changes, and `FREEZE` returning exact historical response/facts/balance; concurrent duplicate + mutated payload inside an active OOO buffer; 1-space trailing `memo` `409 PAYLOAD_MISMATCH` |
| `H-09` | Concurrency (12m) | 30-request simultaneous shuffled burst (`seq 2..31`) on one account with 28 debits, 2 mid-burst `SALARY_CREDIT` credits, and hold-capacity overflow, followed by a post-burst audit checking all 28 outgoing events (including 15 `INSUFFICIENT_FUNDS` declines) in `f.out_cnt_60m` and `f.out_sum_60m` |
| `H-10` | Consequences / Taka (12m) | Multi-family fraud crew (`MULE_ACTIVITY` fan-in, `CARD_TESTING` `<= 100` boundary + online sweep, `SOCIAL_ENGINEERING_SCAM` elderly beneficiary add + Bangla memo, `DORMANT_REACTIVATION` away-from-home MFS drain) mixed with a 120,000-Taka legitimate RTGS wedding payment (`1.5x` false-positive penalty trap) |
| `H-11` & `H-12` | Isolation (6m) | Executed **simultaneously in parallel**: identical `A-SHARED`, `C-SHARED`, `D-SHARED`, `X-SHARED`, `version: "R-1"`, and `rule.id: "R-SHARED-01"` with opposite rules, balances, freeze state, `confirmed_fraud`, and hold capacity |
