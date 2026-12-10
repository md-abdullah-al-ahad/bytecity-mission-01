"""Per-session sequence ordering, gap timeout, stale-seq, idempotency, and concurrency."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from app.engine import ACK_RESPONSE, process_ordered_event
from app.state import (
    AccountState,
    CompiledRuleset,
    HistoryEntry,
    SessionState,
    StoredResult,
)
from app.validation import (
    ValidationError,
    parse_dhaka_ts,
    validate_event,
    validate_session_and_account,
)

RulesetCompiler = Callable[[dict[str, Any]], Awaitable[CompiledRuleset | None]]


def canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass
class _PendingEntry:
    seq: int
    event: dict[str, Any]
    ts_epoch: int
    canonical: str
    deadline: float
    ready: bool = True
    compiled_ruleset: CompiledRuleset | None = None
    compile_failed: bool = False
    waiters: list[asyncio.Future[tuple[int, dict[str, Any]]]] = field(default_factory=list)


class _SessionRunner:
    def __init__(self, state: SessionState) -> None:
        self.state = state
        self.pending: dict[int, _PendingEntry] = {}
        self.gap_timer: asyncio.Task[None] | None = None
        self.gap_timer_deadline: float | None = None

    def _cancel_timer(self) -> None:
        if self.gap_timer is not None and not self.gap_timer.done():
            self.gap_timer.cancel()
        self.gap_timer = None
        self.gap_timer_deadline = None

    def _execute_entry(
        self,
        event: dict[str, Any],
        ts_epoch: int,
        canonical: str,
        compiled_ruleset: CompiledRuleset | None,
        compile_failed: bool,
    ) -> tuple[int, dict[str, Any]]:
        seq = event["seq"]
        if compile_failed:
            status, body = 422, {"error": "COMPILATION_FAILED"}
        else:
            status, body = process_ordered_event(
                self.state, event, ts_epoch, compiled_ruleset=compiled_ruleset
            )
        self.state.processed[seq] = StoredResult(
            canonical_payload=canonical,
            status_code=status,
            body=body,
        )
        self.state.next_expected_seq = seq + 1
        return status, body

    def _drain_ready(self) -> None:
        while self.state.next_expected_seq in self.pending:
            entry = self.pending[self.state.next_expected_seq]
            if not entry.ready:
                # Arrived RULES_UPDATE is still compiling; do NOT skip it or let higher seqs overtake it
                break
            self.pending.pop(self.state.next_expected_seq)
            result = self._execute_entry(
                entry.event,
                entry.ts_epoch,
                entry.canonical,
                entry.compiled_ruleset,
                entry.compile_failed,
            )
            for fut in entry.waiters:
                if not fut.done():
                    fut.set_result(result)

    def _refresh_timer(self) -> None:
        if not self.pending:
            self._cancel_timer()
            return
        # If next_expected_seq has already arrived and is just compiling, no gap timer is needed
        if self.state.next_expected_seq in self.pending:
            self._cancel_timer()
            return
        min_seq = min(self.pending.keys())
        earliest_deadline = self.pending[min_seq].deadline
        if (
            self.gap_timer is not None
            and not self.gap_timer.done()
            and self.gap_timer_deadline is not None
            and abs(self.gap_timer_deadline - earliest_deadline) < 1e-4
        ):
            return
        self._cancel_timer()
        self.gap_timer_deadline = earliest_deadline
        self.gap_timer = asyncio.create_task(self._on_gap_timeout(earliest_deadline))

    async def _on_gap_timeout(self, deadline: float) -> None:
        loop = asyncio.get_running_loop()
        delay = deadline - loop.time()
        try:
            if delay > 0:
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            return

        async with self.state.lock:
            now = loop.time()
            # Advance across any gaps whose lowest pending entry has reached its deadline
            while self.pending and self.state.next_expected_seq not in self.pending:
                min_pending = min(self.pending.keys())
                if self.pending[min_pending].deadline > now + 1e-4:
                    break
                for missing_seq in range(self.state.next_expected_seq, min_pending):
                    self.state.skipped_seqs.add(missing_seq)
                self.state.next_expected_seq = min_pending
                self._drain_ready()
                # If min_pending is still compiling, wait for it instead of advancing past it
                if self.state.next_expected_seq in self.pending:
                    break
            self._refresh_timer()


async def _default_empty_compiler(raw_rules: dict[str, Any]) -> CompiledRuleset | None:
    return CompiledRuleset(
        version=raw_rules["version"],
        default_decision=raw_rules["default"]["decision"],
        default_reason=raw_rules["default"]["reason"],
        rules=(),
    )


class NightWatchCoordinator:
    def __init__(self, ruleset_compiler: RulesetCompiler | None = None) -> None:
        self._compiler: RulesetCompiler = ruleset_compiler or _default_empty_compiler
        self._sessions: dict[str, _SessionRunner] = {}
        self._sessions_lock = asyncio.Lock()
        self._starting_sessions: dict[
            str, tuple[str, asyncio.Future[tuple[int, dict[str, Any]]]]
        ] = {}

    async def handle_event(self, event: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ts_epoch = validate_event(event)
        session_id: str = event["session_id"]
        seq: int = event["seq"]
        ev_type: str = event["type"]
        canonical = canonical_json(event)

        if ev_type == "SESSION_START":
            if seq != 1:
                raise ValidationError(400, "INVALID_FIELD")
            return await self._handle_session_start(event, ts_epoch, canonical)

        runner = self._sessions.get(session_id)
        validate_session_and_account(event, runner.state if runner is not None else None)
        assert runner is not None

        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[tuple[int, dict[str, Any]]] | None = None
        should_compile_rules_update = False

        async with runner.state.lock:
            existing = runner.state.processed.get(seq)
            if existing is not None:
                if existing.canonical_payload == canonical:
                    return existing.status_code, existing.body
                return 409, {"error": "PAYLOAD_MISMATCH"}
            if seq in runner.state.skipped_seqs or seq < runner.state.next_expected_seq:
                return 409, {"error": "STALE_SEQ"}

            # Fast synchronous path for in-order non-RULES_UPDATE events
            if seq == runner.state.next_expected_seq and ev_type != "RULES_UPDATE":
                result = runner._execute_entry(event, ts_epoch, canonical, None, False)
                runner._drain_ready()
                runner._refresh_timer()
                return result

            # Register in runner.pending BEFORE any async compilation so gap timers never skip it
            # and concurrent duplicate deliveries share the same in-flight entry!
            waiter = loop.create_future()
            if seq in runner.pending:
                pend = runner.pending[seq]
                if pend.canonical != canonical:
                    return 409, {"error": "PAYLOAD_MISMATCH"}
                pend.waiters.append(waiter)
            else:
                deadline = loop.time() + (runner.state.gap_timeout_ms / 1000.0)
                is_rules_update = ev_type == "RULES_UPDATE"
                runner.pending[seq] = _PendingEntry(
                    seq=seq,
                    event=event,
                    ts_epoch=ts_epoch,
                    canonical=canonical,
                    deadline=deadline,
                    ready=not is_rules_update,
                    waiters=[waiter],
                )
                should_compile_rules_update = is_rules_update
            runner._refresh_timer()

        if should_compile_rules_update:
            compiled = await self._compiler(event["rules"])
            async with runner.state.lock:
                pend = runner.pending.get(seq)
                if pend is not None:
                    pend.compiled_ruleset = compiled
                    pend.compile_failed = compiled is None
                    pend.ready = True
                runner._drain_ready()
                runner._refresh_timer()

        assert waiter is not None
        return await waiter

    async def _handle_session_start(
        self, event: dict[str, Any], ts_epoch: int, canonical: str
    ) -> tuple[int, dict[str, Any]]:
        session_id: str = event["session_id"]
        loop = asyncio.get_running_loop()

        async with self._sessions_lock:
            existing_runner = self._sessions.get(session_id)
            if existing_runner is not None:
                stored = existing_runner.state.processed.get(1)
                if stored is not None:
                    if stored.canonical_payload == canonical:
                        return stored.status_code, stored.body
                    return 409, {"error": "PAYLOAD_MISMATCH"}

            in_flight = self._starting_sessions.get(session_id)
            if in_flight is not None:
                in_flight_canonical, in_flight_fut = in_flight
                if in_flight_canonical != canonical:
                    return 409, {"error": "PAYLOAD_MISMATCH"}
                wait_fut = in_flight_fut
            else:
                wait_fut = loop.create_future()
                self._starting_sessions[session_id] = (canonical, wait_fut)
                wait_fut = None  # current caller owns compilation

        if wait_fut is not None:
            return await asyncio.shield(wait_fut)

        cfg = event["config"]
        raw_rules = cfg["rules"]
        try:
            compiled = await self._compiler(raw_rules)

            accounts = {
                a["account_id"]: AccountState(
                    account_id=a["account_id"],
                    customer_id=a["customer_id"],
                    balance=a["balance"],
                )
                for a in cfg["accounts"]
            }

            if compiled is None:
                live_ruleset = CompiledRuleset(
                    version=raw_rules["version"],
                    default_decision=raw_rules["default"]["decision"],
                    default_reason=raw_rules["default"]["reason"],
                    rules=(),
                )
                status, body = 422, {"error": "COMPILATION_FAILED"}
            else:
                live_ruleset = compiled
                status, body = 200, dict(ACK_RESPONSE)

            state = SessionState(
                session_id=session_id,
                night_start_ts=parse_dhaka_ts(cfg["night_start"]),
                night_end_ts=parse_dhaka_ts(cfg["night_end"]),
                hold_capacity_per_hour=cfg["hold_capacity_per_hour"],
                gap_timeout_ms=cfg["gap_timeout_ms"],
                accounts=accounts,
                live_ruleset=live_ruleset,
                next_expected_seq=2,
            )
            entry = HistoryEntry(seq=1, ts_epoch=ts_epoch, event=event, decision="ACK")
            state.history.append(entry)
            state.events_by_seq[1] = entry
            state.processed[1] = StoredResult(
                canonical_payload=canonical,
                status_code=status,
                body=body,
            )
            async with self._sessions_lock:
                self._sessions[session_id] = _SessionRunner(state)
                _, owner_fut = self._starting_sessions.pop(session_id)
                if not owner_fut.done():
                    owner_fut.set_result((status, body))
            return status, body
        except BaseException as exc:
            async with self._sessions_lock:
                popped = self._starting_sessions.pop(session_id, None)
                if popped is not None and not popped[1].done():
                    popped[1].set_exception(exc)
            raise
