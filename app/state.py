"""Per-session isolated state models."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AccountState:
    account_id: str
    customer_id: str
    balance: int
    frozen: bool = False


@dataclass
class OpenHold:
    seq: int
    account_id: str
    amount: int
    event_type: str
    rail: str | None = None
    counterparty_account_id: str | None = None
    resolved: bool = False


@dataclass
class HistoryEntry:
    seq: int
    ts_epoch: int
    event: dict[str, Any]
    decision: str


@dataclass(frozen=True)
class CompiledRule:
    id: str
    priority: int
    enabled: bool
    when: dict[str, Any]
    decision: str
    reason: str
    freeze: bool
    stop: bool
    referenced_facts: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CompiledRuleset:
    version: str
    default_decision: str
    default_reason: str
    rules: tuple[CompiledRule, ...]  # already sorted by (priority, id)

    @property
    def enabled_rules(self) -> tuple[CompiledRule, ...]:
        return tuple(r for r in self.rules if r.enabled)

    @property
    def active_fact_names(self) -> tuple[str, ...]:
        seen: set[str] = set()
        ordered: list[str] = []
        for rule in self.rules:
            if not rule.enabled:
                continue
            for name in sorted(rule.referenced_facts):
                if name not in seen:
                    seen.add(name)
                    ordered.append(name)
        return tuple(ordered)


@dataclass
class StoredResult:
    canonical_payload: str
    status_code: int
    body: dict[str, Any]


@dataclass
class SessionState:
    session_id: str
    night_start_ts: int
    night_end_ts: int
    hold_capacity_per_hour: int
    gap_timeout_ms: int
    accounts: dict[str, AccountState] = field(default_factory=dict)
    live_ruleset: CompiledRuleset = field(
        default_factory=lambda: CompiledRuleset(
            version="empty",
            default_decision="APPROVE",
            default_reason="NONE",
            rules=(),
        )
    )
    history: list[HistoryEntry] = field(default_factory=list)
    events_by_seq: dict[int, HistoryEntry] = field(default_factory=dict)
    open_holds: dict[int, OpenHold] = field(default_factory=dict)
    confirmed_fraud_payees: set[str] = field(default_factory=set)
    holds_per_dhaka_hour: dict[str, int] = field(default_factory=dict)
    processed: dict[int, StoredResult] = field(default_factory=dict)
    skipped_seqs: set[int] = field(default_factory=set)
    next_expected_seq: int = 1
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
