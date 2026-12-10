#!/usr/bin/env python3
"""
Zero-dependency Black-Box HTTP Adversarial Grader & Stress Runner for Night Watch.
Replays all 12 hostile nights (H-01..H-12) + raw malformed JSON attacks against
any local or deployed Night Watch service exposing GET /health and POST /decide.

Usage:
  python3 run_hostile_tests.py --url http://localhost:8000
  python3 run_hostile_tests.py --url http://localhost:8000 --night H-03
  python3 run_hostile_tests.py --url http://localhost:8000 --skip-drop-sleeps
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from build_hostile_suite import ALL_KEYWORDS, MONEY_TYPES, strict_json_eq

BASE_DIR = Path(__file__).resolve().parent
NIGHTS_DIR = BASE_DIR / "nights"
MANIFEST_PATH = BASE_DIR / "manifest.json"

PER_REQUEST_TIMEOUT_SEC = 8.0


def http_request(
    url: str,
    method: str = "POST",
    raw_body: Optional[bytes] = None,
    timeout: float = PER_REQUEST_TIMEOUT_SEC,
) -> Tuple[int, Any, str, float]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    req = urllib.request.Request(url, data=raw_body, headers=headers, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            elapsed = time.monotonic() - t0
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = None
            return resp.status, parsed, raw, elapsed
    except urllib.error.HTTPError as e:
        elapsed = time.monotonic() - t0
        raw = e.read().decode("utf-8", errors="replace") if e.fp else ""
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
        return e.code, parsed, raw, elapsed
    except Exception as e:
        elapsed = time.monotonic() - t0
        return 0, None, f"TRANSPORT_ERROR: {type(e).__name__}: {e}", elapsed


def grade_delivery(
    label: str,
    event: Optional[Dict[str, Any]],
    exp_status: int,
    exp_body: Dict[str, Any],
    got_status: int,
    got_body: Any,
    raw_text: str,
    elapsed: float,
) -> List[str]:
    failures: List[str] = []

    if elapsed > PER_REQUEST_TIMEOUT_SEC:
        failures.append(f"{label}: exceeded 8.0s timeout ({elapsed:.3f}s)")

    if got_status != exp_status:
        failures.append(
            f"{label}: HTTP status mismatch (expected {exp_status}, got {got_status}; body={raw_text[:240]})"
        )
        return failures

    if not isinstance(got_body, dict):
        failures.append(f"{label}: response body is not a JSON object: {raw_text[:240]}")
        return failures

    if exp_status in (400, 409, 422):
        if got_body.get("error") != exp_body.get("error"):
            failures.append(
                f"{label}: error code mismatch (expected {exp_body.get('error')}, got {got_body.get('error')})"
            )
        return failures

    # HTTP 200 checks
    for key in ("decision", "reason_codes", "matched_rules", "actions"):
        if got_body.get(key) != exp_body.get(key):
            failures.append(
                f"{label}: '{key}' mismatch (expected {exp_body.get(key)}, got {got_body.get(key)})"
            )

    is_money = event is not None and event.get("type") in MONEY_TYPES
    if is_money:
        if not strict_json_eq(got_body.get("balance_after"), exp_body.get("balance_after")):
            failures.append(
                f"{label}: 'balance_after' mismatch (expected {exp_body.get('balance_after')}, got {got_body.get('balance_after')})"
            )
        expl = got_body.get("explanation")
        if not isinstance(expl, str) or not expl.strip():
            failures.append(f"{label}: money event missing non-empty string 'explanation'")
    else:
        if "balance_after" in got_body and got_body["balance_after"] is not None:
            failures.append(
                f"{label}: non-money event must omit 'balance_after' or send null, got {got_body['balance_after']}"
            )

    # Facts check (Problem Statement 8.2)
    if "facts" in exp_body:
        got_facts = got_body.get("facts")
        if not isinstance(got_facts, dict):
            failures.append(f"{label}: reached rule engine so 'facts' must be an object, got {got_facts}")
        else:
            exp_facts = exp_body["facts"]
            for fk, fv in exp_facts.items():
                if fk not in got_facts:
                    failures.append(f"{label}: missing required fact '{fk}' (expected {fv})")
                elif not strict_json_eq(got_facts[fk], fv):
                    failures.append(
                        f"{label}: fact '{fk}' value/type mismatch (expected {fv!r}, got {got_facts[fk]!r})"
                    )
            for gk, gv in got_facts.items():
                if gk not in exp_facts:
                    if gk.startswith("event.") or gk in ALL_KEYWORDS:
                        failures.append(
                            f"{label}: forbidden extra keyword fact '{gk}' echoed in facts (event.*, disabled, or unread feature)"
                        )
                    elif gv is not None:
                        failures.append(
                            f"{label}: unknown non-table fact '{gk}' echoed with non-null value {gv!r}"
                        )
    else:
        # Did not reach rule engine: may omit facts or send {} (or null)
        got_facts = got_body.get("facts")
        if got_facts not in (None, {}):
            failures.append(
                f"{label}: event did not reach rule engine; expected omitted/empty facts, got {got_facts}"
            )

    return failures


def run_night_file(
    base_url: str,
    night_doc: Dict[str, Any],
    skip_drop_sleeps: bool = False,
    run_nonce: str = "",
) -> Tuple[int, int, List[str]]:
    decide_url = base_url.rstrip("/") + "/decide"
    deliveries = night_doc["deliveries"]
    night_id = night_doc["night"]

    def prepare_event(raw_ev: Dict[str, Any]) -> Dict[str, Any]:
        if not run_nonce or "session_id" not in raw_ev or not isinstance(raw_ev["session_id"], str):
            return raw_ev
        ev_copy = dict(raw_ev)
        ev_copy["session_id"] = f"{raw_ev['session_id']}-{run_nonce}"
        return ev_copy

    total_checks = 0
    passed_checks = 0
    all_failures: List[str] = []

    i = 0
    n = len(deliveries)
    while i < n:
        d = deliveries[i]
        w = d.get("wave", "seq")
        if w in ("ooo", "burst") and "block" in d:
            blk = d["block"]
            j = i
            while j < n and deliveries[j].get("wave") == w and deliveries[j].get("block") == blk:
                j += 1
            batch = deliveries[i:j]
            stagger_sec = 0.025 if w == "ooo" else 0.002

            results: Dict[int, Tuple[int, Any, str, float]] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, len(batch))) as pool:
                futs = {}
                for offset, item in enumerate(batch):
                    if offset > 0 and stagger_sec > 0:
                        time.sleep(stagger_sec)
                    ev_to_send = prepare_event(item["event"])
                    payload = json.dumps(ev_to_send, ensure_ascii=False).encode("utf-8")
                    futs[pool.submit(http_request, decide_url, "POST", payload)] = offset
                for fut, offset in futs.items():
                    results[offset] = fut.result()

            for offset, item in enumerate(batch):
                total_checks += 1
                got_st, got_bd, raw_txt, el = results[offset]
                ev = prepare_event(item["event"])
                lbl = f"[{night_id} delivery#{i+offset+1} wave={w} seq={ev.get('seq')} type={ev.get('type')}]"
                errs = grade_delivery(lbl, ev, item["status"], item["body"], got_st, got_bd, raw_txt, el)
                if not errs:
                    passed_checks += 1
                else:
                    all_failures.extend(errs)
            i = j
        else:
            total_checks += 1
            ev = prepare_event(d["event"])
            payload = json.dumps(ev, ensure_ascii=False).encode("utf-8")
            got_st, got_bd, raw_txt, el = http_request(decide_url, "POST", payload)
            lbl = f"[{night_id} delivery#{i+1} wave={w} seq={ev.get('seq')} type={ev.get('type')}]"
            errs = grade_delivery(lbl, ev, d["status"], d["body"], got_st, got_bd, raw_txt, el)
            if not errs:
                passed_checks += 1
            else:
                all_failures.extend(errs)

            sleep_ms = d.get("sleep_after_ms", 0)
            if sleep_ms and not skip_drop_sleeps:
                time.sleep(sleep_ms / 1000.0)
            i += 1

    return passed_checks, total_checks, all_failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Run hostile Night Watch black-box tests against an HTTP server.")
    parser.add_argument("--url", required=True, help="Base URL of Night Watch service (e.g. http://localhost:8000)")
    parser.add_argument("--night", help="Run only nights matching prefix (e.g. H-03)")
    parser.add_argument(
        "--skip-drop-sleeps",
        action="store_true",
        help="Skip 4.2s post-drop waits in H-07 (faster local check once gap_timeout_ms already elapsed)",
    )
    parser.add_argument(
        "--static-session-id",
        action="store_true",
        help="Do not append a unique per-run suffix to session_id",
    )
    args = parser.parse_args()

    run_nonce = "" if args.static_session_id else f"r{int(time.time() * 1000) % 100000000}"
    base_url = args.url.rstrip("/")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    print(f"=== Night Watch Hostile Black-Box Suite -> {base_url} ===")

    # 1. Health check
    st, bd, raw, el = http_request(base_url + "/health", method="GET")
    if st != 200 or not isinstance(bd, dict) or bd.get("status") != "ok":
        print(f"[FAIL] GET /health expected 200 {{\"status\":\"ok\"}}, got {st} {raw}")
        return 1
    print(f"[PASS] GET /health ({el*1000:.1f} ms)")

    grand_passed = 0
    grand_total = 0
    grand_failures: List[str] = []

    # 2. Raw HTTP MALFORMED_JSON checks (unless filtering a specific night)
    if not args.night:
        decide_url = base_url + "/decide"
        mal_pass = 0
        mal_cases = manifest["raw_http_malformed_cases"]
        for mc in mal_cases:
            grand_total += 1
            st, bd, raw, el = http_request(decide_url, "POST", mc["raw_body"].encode("utf-8"))
            errs = grade_delivery(
                f"[RAW:{mc['name']}]",
                None,
                mc["expected_status"],
                {"error": mc["expected_error"]},
                st,
                bd,
                raw,
                el,
            )
            if not errs:
                mal_pass += 1
                grand_passed += 1
            else:
                grand_failures.extend(errs)
        status_tag = "PASS" if mal_pass == len(mal_cases) else "FAIL"
        print(f"[{status_tag}] Raw MALFORMED_JSON non-object/corrupt bodies: {mal_pass}/{len(mal_cases)}")

    # 3. Run H-01 .. H-10 sequentially, and H-11 + H-12 concurrently in parallel!
    iso_files = set(manifest["parallel_isolation_pair"])
    parallel_docs: List[Dict[str, Any]] = []

    for entry in manifest["nights"]:
        if args.night and not entry["night"].startswith(args.night):
            continue
        doc = json.loads((BASE_DIR / entry["file"]).read_text(encoding="utf-8"))
        if entry["file"] in iso_files and not args.night:
            parallel_docs.append(doc)
            continue
        t0 = time.monotonic()
        p, tot, errs = run_night_file(
            base_url, doc, skip_drop_sleeps=args.skip_drop_sleeps, run_nonce=run_nonce
        )
        dt_s = time.monotonic() - t0
        grand_passed += p
        grand_total += tot
        grand_failures.extend(errs)
        tag = "PASS" if p == tot else "FAIL"
        print(f"[{tag}] {entry['night']} ({entry['file']}): {p}/{tot} deliveries passed in {dt_s:.2f}s")

    if len(parallel_docs) == 2:
        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(run_night_file, base_url, parallel_docs[0], args.skip_drop_sleeps, run_nonce)
            f2 = pool.submit(run_night_file, base_url, parallel_docs[1], args.skip_drop_sleeps, run_nonce)
            r1 = f1.result()
            r2 = f2.result()
        dt_s = time.monotonic() - t0
        for doc, (p, tot, errs) in zip(parallel_docs, (r1, r2)):
            grand_passed += p
            grand_total += tot
            grand_failures.extend(errs)
            tag = "PASS" if p == tot else "FAIL"
            print(f"[{tag}] {doc['night']} (PARALLEL ISOLATION): {p}/{tot} deliveries passed in {dt_s:.2f}s")

    print("-" * 72)
    print(f"TOTAL DELIVERIES PASSED: {grand_passed}/{grand_total}")
    if grand_failures:
        print(f"FAILURES ({len(grand_failures)}):")
        for f in grand_failures:
            print(f"  - {f}")
        return 1

    print("ALL HOSTILE CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
