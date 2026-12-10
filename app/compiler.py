"""Spoken-English ruleset compiler (Rule Language §1.1-1.8 & §2 Keyword Table)."""

from __future__ import annotations

import itertools
import json
import re
import time
from typing import Any

import httpx

from app.config import load_settings
from app.features import ALL_ECHOABLE_FACTS
from app.state import CompiledRule, CompiledRuleset

VALID_EVENT_FIELDS = frozenset(
    {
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
)
VALID_LLM_FACTS = ALL_ECHOABLE_FACTS | VALID_EVENT_FIELDS

_SHARED_HTTP_CLIENT: httpx.AsyncClient | None = None


def _get_http_client() -> httpx.AsyncClient:
    global _SHARED_HTTP_CLIENT
    if _SHARED_HTTP_CLIENT is None or _SHARED_HTTP_CLIENT.is_closed:
        _SHARED_HTTP_CLIENT = httpx.AsyncClient(
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16)
        )
    return _SHARED_HTTP_CLIENT

VALID_OPS = frozenset(
    {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}
)
VALID_DECISIONS = frozenset({"APPROVE", "HOLD", "DECLINE"})
VALID_REASONS = frozenset(
    {
        "ACCOUNT_TAKEOVER",
        "MULE_ACTIVITY",
        "SOCIAL_ENGINEERING_SCAM",
        "CARD_TESTING",
        "DORMANT_REACTIVATION",
        "NONE",
    }
)

_RULE_CACHE: dict[str, dict[str, Any]] = {}
_GROQ_COUNTER = itertools.count()
_GEMINI_COUNTER = itertools.count()

_NON_BOOL_OR_NEXT = frozenset(
    {
        "more",
        "less",
        "null",
        "older",
        "fewer",
        "greater",
        "higher",
        "lower",
        "equal",
        "logins",
        "login",
        "mfs",
        "district",
        "bill",
        "card",
        "cash-outs",
        "cash-out",
        "cashouts",
        "cashout",
        "transfers",
        "transfer",
    }
)

_STOP_CLAUSE_RE = re.compile(
    r"(?:[.,]\s*(?:once|when|if)?\s*(?:that\s+matches|it\s+matches|this\s+matches)?[,\s]*|"
    r",?\s+and\s+)"
    r"(?:don't check any further rules|do not check any further rules|keep checking the rest|continue checking(?:\s+the\s+rest)?)\.?\s*$",
    flags=re.I,
)


def extract_referenced_facts(cond: dict[str, Any]) -> frozenset[str]:
    found: set[str] = set()

    def _walk(node: Any) -> None:
        if type(node) is not dict:
            return
        if "all" in node and type(node["all"]) is list:
            for c in node["all"]:
                _walk(c)
        elif "any" in node and type(node["any"]) is list:
            for c in node["any"]:
                _walk(c)
        elif "not" in node:
            _walk(node["not"])
        elif "fact" in node and type(node["fact"]) is str:
            if node["fact"] in ALL_ECHOABLE_FACTS:
                found.add(node["fact"])

    _walk(cond)
    return frozenset(found)


def validate_ast_condition(cond: Any, depth: int = 0, *, strict_keywords: bool = False) -> bool:
    if depth > 12 or type(cond) is not dict:
        return False
    if "all" in cond:
        return type(cond["all"]) is list and all(
            validate_ast_condition(c, depth + 1, strict_keywords=strict_keywords)
            for c in cond["all"]
        )
    if "any" in cond:
        return type(cond["any"]) is list and all(
            validate_ast_condition(c, depth + 1, strict_keywords=strict_keywords)
            for c in cond["any"]
        )
    if "not" in cond:
        return validate_ast_condition(cond["not"], depth + 1, strict_keywords=strict_keywords)
    if "fact" in cond and "op" in cond:
        fact = cond["fact"]
        op = cond["op"]
        if type(fact) is not str or op not in VALID_OPS:
            return False
        if strict_keywords and fact != "f.__unknown__" and fact not in VALID_LLM_FACTS:
            return False
        if op != "is_missing" and "value" not in cond:
            return False
        if op in ("in", "not_in", "contains_any") and type(cond.get("value")) is not list:
            return False
        if op in ("gt", "gte", "lt", "lte") and type(cond.get("value")) is not int:
            return False
        return True
    return False


# ---------------------------------------------------------------------------
# Quote & Parenthetical Masking
# ---------------------------------------------------------------------------

def _normalize_quotes(text: str) -> str:
    return (
        text.replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .strip()
    )


def _mask_quotes_and_parens(text: str) -> tuple[str, dict[str, str]]:
    tokens: dict[str, str] = {}
    out: list[str] = []
    i = 0
    n = len(text)
    idx = 0
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            key = f"__Q{idx}__"
            idx += 1
            tokens[key] = text[i:j]
            out.append(key)
            i = j
        elif ch == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            key = f"__P{idx}__"
            idx += 1
            tokens[key] = text[i:j]
            out.append(key)
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out), tokens


def _mask_quotes_only(text: str) -> tuple[str, dict[str, str]]:
    tokens: dict[str, str] = {}
    out: list[str] = []
    i = 0
    n = len(text)
    idx = 0
    while i < n:
        if text[i] == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            key = f"__Q{idx}__"
            idx += 1
            tokens[key] = text[i:j]
            out.append(key)
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out), tokens


def _unmask(s: str, tokens: dict[str, str]) -> str:
    prev = None
    cur = s
    while prev != cur:
        prev = cur
        for k, v in tokens.items():
            if k in cur:
                cur = cur.replace(k, v)
    return cur


# ---------------------------------------------------------------------------
# Split Rule Text into (Condition Clause, Outcome Clause) — Masked Safe
# ---------------------------------------------------------------------------

def _split_condition_and_outcome(text: str) -> tuple[str, str]:
    norm = _normalize_quotes(text)
    masked, tokens = _mask_quotes_and_parens(norm)

    # Pull out trailing stop clause if it stands at the end
    stop_tail = ""
    m_stop = _STOP_CLAUSE_RE.search(masked)
    if m_stop:
        stop_tail = m_stop.group(0)
        masked_no_stop = masked[: m_stop.start()].strip()
    else:
        masked_no_stop = masked

    # Outcome-first: "Approve/Hold/Decline (it|this ...|the ...) ... when/if <COND>"
    m_of = re.match(
        r"^((?:approve|hold|decline)\s+(?:it|this(?:\s+\w+)?|the\s+\w+)\b.*?)\s+\b(?:when|if)\b\s+(.*)$",
        masked_no_stop,
        flags=re.I,
    )
    if m_of:
        outcome_masked = (m_of.group(1).strip() + " " + stop_tail.strip()).strip()
        cond_masked = m_of.group(2).strip().rstrip(".")
        return _unmask(cond_masked, tokens), outcome_masked

    # Condition-first: "If/When <COND>, [then] approve/hold/decline (it|this ...|the ...) ..."
    m_cf = re.match(
        r"^(?:if|when)\s+(.*?)(?:,\s*then\s+|,\s+|\.\s+)((?:approve|hold|decline)\s+(?:it|this(?:\s+\w+)?|the\s+\w+)\b.*)$",
        masked,
        flags=re.I,
    )
    if m_cf:
        cond_masked = m_cf.group(1).strip().rstrip(".,")
        outcome_masked = m_cf.group(2).strip()
        return _unmask(cond_masked, tokens), outcome_masked

    # Fallback
    cond = re.sub(r"^(?:if|when)\s+", "", masked_no_stop, flags=re.I)
    m_fb = re.search(
        r"((?:then\s+)?(?:approve|hold|decline)\s+(?:it|this(?:\s+\w+)?|the\s+\w+)\b.*)$",
        cond,
        flags=re.I,
    )
    if m_fb:
        cond_part = cond[: m_fb.start()].strip().rstrip(".,")
        out_part = (m_fb.group(1) + " " + stop_tail).strip()
        return _unmask(cond_part, tokens), out_part
    return _unmask(cond.rstrip(".,"), tokens), masked


def _parse_outcome_from_clause(outcome_masked: str) -> tuple[str, str, bool, bool] | None:
    """Parse outcome ONLY from the masked outcome clause (never from quoted text or conditions)."""
    low = outcome_masked.lower()

    decision: str | None = None
    m_dec = re.search(
        r"\b(decline|hold|approve)\s+(?:it|this(?:\s+\w+)?|the\s+\w+)\b", low
    )
    if m_dec:
        decision = m_dec.group(1).upper()
    else:
        m_start = re.match(r"^\s*(?:then\s+)?(decline|hold|approve)\b", low)
        if m_start:
            decision = m_start.group(1).upper()
    if decision is None:
        return None

    reason: str | None = None
    for phrase, code in [
        ("account takeover", "ACCOUNT_TAKEOVER"),
        ("mule activity", "MULE_ACTIVITY"),
        ("social engineering scam", "SOCIAL_ENGINEERING_SCAM"),
        ("card testing", "CARD_TESTING"),
        ("dormant reactivation", "DORMANT_REACTIVATION"),
        ("no fraud reason", "NONE"),
    ]:
        if phrase in low:
            reason = code
            break
    if reason is None:
        return None

    freeze = decision == "DECLINE" and ("freeze the account" in low)

    stop: bool | None = None
    if re.search(r"don't check any further rules|do not check any further rules", low):
        stop = True
    elif re.search(r"keep checking the rest|continue checking", low):
        stop = False
    if stop is None:
        return None

    return decision, reason, freeze, stop


def _parse_outcome(text: str) -> tuple[str, str, bool, bool] | None:
    _, outcome_masked = _split_condition_and_outcome(text)
    return _parse_outcome_from_clause(outcome_masked)


# ---------------------------------------------------------------------------
# Recursive Boolean Condition Parser
# ---------------------------------------------------------------------------

def _is_non_boolean_or(words: list[str], idx: int) -> bool:
    if idx + 1 >= len(words):
        return False
    nxt = words[idx + 1].lower().strip(",;:.!?")
    return nxt in _NON_BOOL_OR_NEXT


def _looks_like_clause(s: str) -> bool:
    return bool(
        re.search(
            r"\b(?:is|are|was|were|has|have|had|made|sent|equals|exceeds|belongs?|matches|match|worked|succeeded|failed|counts?|more|less|least|most|never|missing|null|one of|none of|contains|aged)\b",
            s,
            flags=re.I,
        )
    )


_COMMA_CLAUSE_SPLIT_RE = re.compile(
    r",\s+(?=(?:the|a|an|this|their|it's|its|it\s+is|either|both|whether|all|any)\b)"
    r"(?!(?:not\s+)?(?:counting|including|excluding|ignoring)\b)",
    flags=re.I,
)


def _merge_verbless_fragments(raw_parts: list[str]) -> list[str]:
    cleaned = [p.strip() for p in raw_parts if p.strip()]
    if len(cleaned) <= 1:
        return cleaned
    merged: list[str] = []
    carry = ""
    for part in cleaned:
        candidate = f"{carry}, {part}" if carry else part
        if _looks_like_clause(candidate):
            merged.append(candidate)
            carry = ""
        else:
            carry = candidate
    if carry:
        if merged:
            merged[-1] = f"{merged[-1]}, {carry}"
        else:
            merged.append(carry)
    return merged


def _split_commas_outside_colon_lists(chunk: str) -> list[str]:
    """Split comma-separated clauses before any ': <list>' while preserving items after ':'."""
    colon_idx = chunk.find(":")
    if colon_idx == -1:
        parts = _COMMA_CLAUSE_SPLIT_RE.split(chunk)
        return _merge_verbless_fragments(parts)

    # Only split commas that occur BEFORE the colon (skip ", ignoring case:"!)
    prefix = chunk[:colon_idx]
    suffix = chunk[colon_idx:]
    sub = _merge_verbless_fragments(_COMMA_CLAUSE_SPLIT_RE.split(prefix))
    if not sub:
        return [chunk.strip()]
    sub[-1] = sub[-1] + suffix
    return sub


def _split_top_level_and(masked: str) -> list[str]:
    s = re.sub(
        r",?\s+and\s+on\s+top\s+of\s+(?:both\s+of\s+those|all\s+of\s+those|that)\s+",
        " __AND_SPLIT__ ",
        masked,
        flags=re.I,
    )
    parts: list[str] = []
    cur: list[str] = []
    words = s.split(" ")
    i = 0
    either_depth = 0
    both_depth = 0
    while i < len(words):
        w = words[i]
        wl = w.lower().strip(",;:")
        if w == "__AND_SPLIT__":
            parts.append(" ".join(cur).strip(" ,;"))
            cur = []
            i += 1
            continue
        if wl == "either":
            either_depth += 1
            cur.append(w)
            i += 1
            continue
        if wl == "both":
            both_depth += 1
            cur.append(w)
            i += 1
            continue
        if wl == "or" and either_depth > 0 and not _is_non_boolean_or(words, i):
            either_depth -= 1
            cur.append(w)
            i += 1
            continue
        if wl == "and" and both_depth > 0:
            both_depth -= 1
            cur.append(w)
            i += 1
            continue
        if either_depth == 0 and both_depth == 0:
            if wl == "and" and cur and (cur[-1].endswith(",") or _looks_like_clause(" ".join(cur))):
                parts.append(" ".join(cur).strip(" ,;"))
                cur = []
                i += 1
                continue
        cur.append(w)
        i += 1
    if cur:
        parts.append(" ".join(cur).strip(" ,;"))

    final_parts: list[str] = []
    for p in parts:
        final_parts.extend(_split_commas_outside_colon_lists(p))
    return [p for p in final_parts if p]


def _split_top_level_or(masked: str, *, allow_comma_list: bool = False) -> list[str]:
    s = re.sub(r"^either\s+", "", masked.strip(), flags=re.I)
    parts: list[str] = []
    cur: list[str] = []
    words = s.split(" ")
    both_depth = 0
    either_depth = 0
    for idx, w in enumerate(words):
        wl = w.lower().strip(",;:")
        if wl == "both":
            both_depth += 1
        elif wl == "either":
            either_depth += 1
        elif wl == "and" and both_depth > 0:
            both_depth -= 1
        elif wl == "or" and not _is_non_boolean_or(words, idx):
            if either_depth > 0:
                either_depth -= 1
            elif both_depth == 0 and cur and (cur[-1].endswith(",") or _looks_like_clause(" ".join(cur))):
                parts.append(" ".join(cur).strip(" ,;"))
                cur = []
                continue
        cur.append(w)
    if cur:
        parts.append(" ".join(cur).strip(" ,;"))

    if allow_comma_list:
        expanded: list[str] = []
        for p in parts:
            expanded.extend(_split_commas_outside_colon_lists(p))
        return [p for p in expanded if p]
    return [p for p in parts if p]


_GROUP_VERB_TAIL = (
    r"(?:\s+conditions?)?(?:\s+(?:come\s+together|holds?|are\s+true|is\s+true|are\s+met|is\s+met|apply|applies))?"
)
_ALL_GROUP_HDR = (
    r"(?:all\s+of\s+(?:these|the\s+following)|every\s+one\s+of\s+(?:these|the\s+following)|"
    r"both\s+of\s+(?:these|the\s+following)|"
    r"(?:two|three|four|five|six|seven|eight|nine|ten|\d+)\s+things)"
    + _GROUP_VERB_TAIL
)
_ANY_GROUP_HDR = (
    r"(?:any(?:\s+one)?\s+of\s+(?:these|the\s+following)|"
    r"at\s+least\s+one\s+of\s+(?:these|the\s+following)|"
    r"either\s+of\s+(?:these|the\s+following))"
    + _GROUP_VERB_TAIL
)


def _parse_condition_node(text: str) -> dict[str, Any] | None:
    s = text.strip().rstrip(".,;").strip()
    if not s:
        return None
    low = s.lower()

    masked, tokens = _mask_quotes_and_parens(s)

    # Negation over an explicit group header MUST bind to the whole group!
    m_not_group = re.match(
        rf"^it\s+is\s+not\s+the\s+case\s+that\s+((?:{_ALL_GROUP_HDR}|{_ANY_GROUP_HDR})\s*:.*)$",
        masked,
        flags=re.I,
    )
    if m_not_group:
        inner = _parse_condition_node(_unmask(m_not_group.group(1).strip(), tokens))
        if inner is None:
            return None
        return {"not": inner}

    # Explicit ALL list headers
    m_all_hdr = re.match(
        rf"^{_ALL_GROUP_HDR}\s*:\s*(.*)$",
        masked,
        flags=re.I,
    )
    if m_all_hdr:
        inner = m_all_hdr.group(1).strip()
        parts = _split_top_level_and(inner)
        children = [_parse_condition_node(_unmask(p, tokens)) for p in parts]
        if any(c is None for c in children):
            return None
        return {"all": children}  # type: ignore[dict-item]

    # Explicit ANY list headers (comma + or separated!)
    m_any_hdr = re.match(
        rf"^{_ANY_GROUP_HDR}\s*:\s*(.*)$",
        masked,
        flags=re.I,
    )
    if m_any_hdr:
        inner = m_any_hdr.group(1).strip()
        parts = _split_top_level_or(inner, allow_comma_list=True)
        children = [_parse_condition_node(_unmask(p, tokens)) for p in parts]
        if any(c is None for c in children):
            return None
        return {"any": children}  # type: ignore[dict-item]

    # Top-level AND split
    and_parts = _split_top_level_and(masked)
    if len(and_parts) > 1:
        children = [_parse_condition_node(_unmask(p, tokens)) for p in and_parts]
        if any(c is None for c in children):
            return None
        return {"all": children}  # type: ignore[dict-item]

    # "both A and B"
    m_both = re.match(r"^both\s+(.*)$", masked, flags=re.I)
    if m_both:
        sub = _split_top_level_and(m_both.group(1).strip())
        if len(sub) > 1:
            children = [_parse_condition_node(_unmask(p, tokens)) for p in sub]
            if any(c is None for c in children):
                return None
            return {"all": children}  # type: ignore[dict-item]

    # Top-level OR split ("either A or B" / "A or B")
    or_parts = _split_top_level_or(masked, allow_comma_list=False)
    if len(or_parts) > 1:
        children = [_parse_condition_node(_unmask(p, tokens)) for p in or_parts]
        if any(c is None for c in children):
            return None
        return {"any": children}  # type: ignore[dict-item]

    # Negation over single clause: "it is not the case that <X>"
    m_not = re.match(r"^it\s+is\s+not\s+the\s+case\s+that\s+(.*)$", masked, flags=re.I)
    if m_not:
        inner = _parse_condition_node(_unmask(m_not.group(1).strip(), tokens))
        if inner is None:
            return None
        return {"not": inner}

    # Atomic empty condition groups (only matched after compound AND/OR/NOT splitting!)
    if re.match(r"^(?:all|every\s+one)\s+of\s+an\s+empty\s+list\s+of\s+conditions\b", low):
        return {"all": []}
    if re.match(r"^(?:any(?:\s+one)?|at\s+least\s+one)\s+of\s+an\s+empty\s+list\s+of\s+conditions\b", low):
        return {"any": []}

    return _parse_leaf(s)


# ---------------------------------------------------------------------------
# Leaf Clause Parsing (All 8 Built-ins, 49 Features, 34 Event Fields)
# ---------------------------------------------------------------------------

def _extract_quoted_strings(s: str) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', s):
        try:
            out.append(json.loads(m.group(0)))
        except Exception:
            out.append(m.group(1))
    return out


def _extract_typed_value(s: str) -> Any:
    m_num = re.search(r"\bthe\s+number\s+(-?\d+)\b", s, flags=re.I)
    if m_num:
        return int(m_num.group(1))
    m_str = re.search(r'\bthe\s+string\s+"((?:[^"\\]|\\.)*)"', s, flags=re.I)
    if m_str:
        try:
            return json.loads('"' + m_str.group(1) + '"')
        except Exception:
            return m_str.group(1)
    if re.search(r"\btrue\b", s, flags=re.I):
        return True
    if re.search(r"\bfalse\b", s, flags=re.I):
        return False
    quoted = _extract_quoted_strings(s)
    if quoted:
        return quoted[-1]
    nums = re.findall(r"(?<![A-Za-z0-9_])-?\d+(?![A-Za-z0-9_])", s)
    if nums:
        return int(nums[-1])
    return None


def _detect_numeric_op_and_value(clause: str) -> tuple[str, int] | None:
    """Detect §1.7 numeric operator + threshold without deleting post-window thresholds or grabbing embedded filter numbers."""
    # Remove ONLY the window phrase itself (never [^,]*)
    cleaned = re.sub(
        r"\bin\s+the\s+\d+\s+minutes?\s+before\s+(?:this\s+(?:one|event)|the\s+current\s+event)\b",
        "",
        clause,
        flags=re.I,
    )
    cleaned = re.sub(r"\b(?:over|within)\s+the\s+(?:last|past)\s+\d+\s+minutes?\b", "", cleaned, flags=re.I)
    cleaned = re.sub(r"\b(?:last|past)\s+\d+\s+minutes?\b", "", cleaned, flags=re.I)
    # Remove embedded feature filter thresholds (f.dev_big_60m: >=10000; f.small_card_10m: <=100)
    cleaned = re.sub(
        r"\b(card\s+payments?|transfers?(?:\s+or\s+mfs\s+cash-?outs?)?|mfs\s+cash-?outs?)\s+"
        r"(?:whose\s+(?:event\.)?amount\s+is|of|with\s+amount)\s+"
        r"(?:at\s+least\s+10000(?:\s+taka)?|10000\s+(?:taka\s+)?or\s+more|"
        r"(?:at\s+most|no\s+more\s+than)\s+100(?:\s+taka)?|100\s+(?:taka\s+)?or\s+less)\b",
        r"\1",
        cleaned,
        flags=re.I,
    )
    cleaned = re.sub(
        r"\bwhose\s+(?:event\.)?amount\s+is\s+(?:at\s+least\s+10000(?:\s+taka)?|10000\s+(?:taka\s+)?or\s+more|(?:at\s+most|no\s+more\s+than)\s+100(?:\s+taka)?|100\s+(?:taka\s+)?or\s+less)\b",
        "",
        cleaned,
        flags=re.I,
    )
    # Remove parenthetical clarifications
    cleaned = re.sub(r"\([^)]*\)", "", cleaned)

    patterns = [
        (r"\bat\s+least\s+(-?\d+)\b", "gte"),
        (
            r"\b(-?\d+)\s+(?:taka|minutes?|days?|times?|percent|%|outgoing|transfers?|logins?|cash-?outs?|card|bill|senders?|payers?|agents?|devices?|people|customers?)?[^\d]*?\bor\s+more\b",
            "gte",
        ),
        (r"\bno\s+more\s+than\s+(-?\d+)\b", "lte"),
        (r"\bat\s+most\s+(-?\d+)\b", "lte"),
        (
            r"\b(-?\d+)\s+(?:taka|minutes?|days?|times?|percent|%|outgoing|transfers?|logins?|cash-?outs?|card|bill|senders?|payers?|agents?|devices?|people|customers?)?(?:\s+ago)?\s+or\s+less\b",
            "lte",
        ),
        (r"\bmore\s+than\s+(-?\d+)\b", "gt"),
        (r"\bgreater\s+than\s+(-?\d+)\b", "gt"),
        (r"\bless\s+than\s+(-?\d+)\b", "lt"),
        (r"\bfewer\s+than\s+(-?\d+)\b", "lt"),
        (
            r"\b(?:is\s+not\s+equal\s+to|not\s+equal\s+to|is\s+something\s+other\s+than)\s+(?:the\s+number\s+)?(-?\d+)\b",
            "neq",
        ),
        (r"\b(?:equals|is\s+equal\s+to|is)\s+(?:the\s+number\s+)?(-?\d+)\b", "eq"),
    ]
    for pat, op in patterns:
        m = re.search(pat, cleaned, flags=re.I)
        if m:
            return op, int(m.group(1))
    return None


def _identify_fact(clause: str) -> str | None:
    """Map a spoken clause to its exact Keyword Table keyword (masking quoted literals first!)."""
    masked_q, _ = _mask_quotes_only(_normalize_quotes(clause))
    low = masked_q.lower()
    has_quoted = "__q" in low

    m_win = re.search(r"\b(?:in\s+the|within\s+the|over\s+the|last|past)\s+(\d+)\s+minutes?\b", low)
    win = int(m_win.group(1)) if m_win else None
    explicitly_excludes_current = bool(
        re.search(
            r"\b(?:not|without)\s+(?:counting|including)\s+(?:this|the\s+current)\b|"
            r"\bexcluding\s+(?:this|the\s+current)\b|"
            r"(?:this|the\s+current)\s+(?:event|one)\s+does\s+not\s+count",
            low,
        )
    )
    inc_current = (not explicitly_excludes_current) and bool(
        re.search(
            r"\b(?:including|counting)\s+(?:this|the\s+current)\s+(?:event|one|payment|transfer|cash-?out)\b|"
            r"(?:this|the\s+current)\s+(?:event|one)\s+also\s+counts|"
            r"\bwith\s+(?:this|the\s+current)\s+(?:event|one)\s+included\b",
            low,
        )
    )

    # --- Built-in facts ---
    if re.search(
        r"payee\s+(?:they|this\s+customer|the\s+customer)\s+(?:have|has)\s+never\s+paid\s+before|"
        r"whether\s+the\s+payee\s+is\s+new|payee\s+is\s+new|new\s+payee|first\s+time\s+paying",
        low,
    ):
        if "sum" not in low and "total" not in low:
            return "counterparty.is_new"
    if re.search(r"confirmed\s+(?:this\s+payee\s+as\s+a\s+)?fraud|known\s+fraudster|confirmed\s+fraudster", low):
        return "counterparty.confirmed_fraud"
    if re.search(r"\bdays?\b.*\bfirst\s+paid\b|\bfirst\s+paid\b.*\bdays?\b", low):
        return "counterparty.first_seen_days"
    if re.search(
        r"added\s+(?:this|the|that)\s+payee\s+as\s+a\s+beneficiary|since.*beneficiary\s+add|"
        r"beneficiary\s+was\s+added|(?:minutes?|ago|since).*(?:added|saved).*(?:beneficiary|payee)",
        low,
    ):
        return "counterparty.mins_since_beneficiary_add"
    if re.search(r"available\s+balance|could\s+still\s+spend|account(?:'s)?\s+balance\s+just\s+before", low):
        return "account.balance"
    if re.search(r"\bhour\b.*(?:\bdhaka\b|\bclock\b|of\s+the\s+(?:day|night)|when\s+(?:this|the)\s+event)", low):
        return "txn.hour"
    if re.search(
        r"whether.*home\s+(?:city|district|geo)|made\s+(?:from|in)\s+(?:the\s+customer's\s+)?(?:home|usual)\s+(?:city|district)|"
        r"outside\s+(?:the\s+customer's\s+)?(?:home|usual)|matches\s+(?:the\s+)?customer's\s+(?:home|usual)",
        low,
    ) and not has_quoted:
        return "txn.geo_is_home"
    if re.search(
        r"percent(?:age)?\s+of\s+(?:the\s+customer's\s+|their\s+)?(?:(?:average\s+monthly|monthly\s+average)(?:\s+outgoing)?|monthly\s+outgoing)|"
        r"of\s+their\s+monthly\s+average",
        low,
    ):
        return "txn.amount_pct_of_monthly_avg"

    # --- Mins-since features ---
    if re.search(r"sim\s+(?:was\s+)?swap|sim\s+card\s+was\s+replaced", low):
        return "f.mins_since_sim_swap"
    if re.search(r"device\s+(?:was\s+)?change|changed\s+(?:their\s+)?device", low) and "new device" not in low:
        return "f.mins_since_device_change"
    if re.search(r"password\s+(?:was\s+)?reset|reset\s+(?:their\s+)?password", low) and "method" not in low and "how" not in low:
        return "f.mins_since_reset"
    if (
        re.search(
            r"(?:minutes?\s+(?:ago|since)|from\s+the\s+(?:latest|last)).*(?:failed\s+login|failed\s+to\s+log\s+in)|"
            r"(?:failed\s+login|failed\s+to\s+log\s+in).*\d+\s+minutes?\s+ago",
            low,
        )
        and win is None
    ):
        return "f.mins_since_fail"
    if (
        re.search(
            r"(?:minutes?\s+(?:ago|since)|from\s+the\s+(?:latest|last)).*(?:successful\s+login|logged\s+in\s+successfully)|"
            r"(?:successful\s+login|logged\s+in\s+successfully).*\d+\s+minutes?\s+ago",
            low,
        )
        and win is None
    ):
        return "f.mins_since_login"
    if (
        re.search(
            r"(?:minutes?\s+(?:ago|since)|from\s+the\s+(?:latest|last)).*outgoing\s+payment|"
            r"outgoing\s+payment.*\d+\s+minutes?\s+ago",
            low,
        )
        and win is None
    ):
        return "f.mins_since_out"

    # --- Latest-field features ---
    if re.search(r"(?:latest|last)\s+(?:earlier\s+)?transfer(?:'s)?\s+memo|memo\s+of\s+the\s+(?:latest|last)\s+(?:earlier\s+)?transfer\b", low) and "cash-out" not in low and "cashout" not in low:
        return "f.last_memo"
    if re.search(r"(?:latest|last)\s+(?:earlier\s+)?(?:transfer\s+or\s+mfs|outgoing).*memo|memo\s+of\s+the\s+(?:latest|last).*(?:transfer|mfs)", low):
        return "f.last_out_memo"
    if re.search(r"(?:method\s+of\s+the\s+)?(?:latest|last)\s+(?:earlier\s+)?password\s+reset|how\s+the\s+(?:latest|last).*password\s+(?:was\s+)?reset", low):
        return "f.last_reset_method"
    if re.search(
        r"new\s+device.*(?:latest|last|earlier|previous|most\s+recent).*device\s+change|"
        r"(?:latest|last|earlier|previous|most\s+recent).*device\s+change.*new\s+device",
        low,
    ):
        return "f.new_device"

    # --- Windowed features (strict window check; undefined -> f.__unknown__) ---
    if re.search(r"failed\s+to\s+log\s+in|failed\s+logins?", low):
        if "same device" in low or "this device" in low or "the device" in low:
            return "f.dev_fail_30m" if win == 30 else f"f.__unknown__dev_fail_{win}m"
        if win == 25:
            return "f.failed_25m"
        if win in (20, 30, 45, 60):
            return f"f.failed_logins_{win}m"
        return f"f.__unknown__failed_logins_{win}m"

    if re.search(r"(?:different|distinct)\s+(?:[a-z_-]+\s+){0,2}agents?", low):
        return "f.agents_90m" if win == 90 else f"f.__unknown__agents_{win}m"

    if re.search(r"(?:different|distinct)\s+(?:[a-z_-]+\s+){0,2}devices?", low):
        return "f.devices_60m" if win == 60 else f"f.__unknown__devices_{win}m"

    if re.search(r"(?:different|distinct)\s+(?:[a-z_-]+\s+){0,2}(?:customers?|people)", low):
        return "f.dev_people_60m" if win == 60 else f"f.__unknown__dev_people_{win}m"

    if re.search(
        r"(?:different|distinct)\s+(?:[a-z_-]+\s+){0,3}(?:accounts?|senders?|payers?)", low
    ) and re.search(r"same\s+payee|this\s+payee|to\s+the\s+payee", low):
        if win == 15:
            return "f.senders_15m"
        if win == 30:
            return "f.cp_senders_30m"
        if win == 60:
            return "f.senders_to_cp_60m" if inc_current else "f.payers_60m"
        return f"f.__unknown__senders_{win}m"

    if re.search(r"outgoing\s+payments?", low):
        if re.search(r"\b(?:sum|total|combined)\b", low):
            if win == 30 and inc_current:
                return "f.out_sum_30m_inc"
            if win in (15, 30, 60, 90):
                return f"f.out_sum_{win}m"
            return f"f.__unknown__out_sum_{win}m"
        if win == 60:
            return "f.out_cnt_60m"
        if win in (10, 15, 20, 25, 30):
            return f"f.out_count_{win}m"
        return f"f.__unknown__out_count_{win}m"

    if re.search(r"card\s+payments?", low) and win is not None:
        if re.search(r"largest|maximum|highest|max\b", low):
            if win == 120:
                return "f.card_max_120m"
            if win == 30:
                return "f.card_max_30m"
            return f"f.__unknown__card_max_{win}m"
        if re.search(r"at\s+most\s+100|100\s+(?:taka\s+)?or\s+less|small\s+card", low):
            return "f.small_card_10m" if win == 10 else f"f.__unknown__small_card_{win}m"
        card_map = {5: "f.card_cnt_5m", 10: "f.card_count_10m", 15: "f.card_txn_15m", 30: "f.card_30m"}
        return card_map.get(win, f"f.__unknown__card_{win}m")

    if re.search(r"transfers?\s+or\s+mfs\s+cash-?outs?", low) and win is not None:
        if "same device" in low or "this device" in low:
            return "f.dev_big_60m" if win == 60 else f"f.__unknown__dev_big_{win}m"

    if re.search(r"mfs\s+cash-?outs?", low) and win is not None:
        if re.search(r"largest|maximum|highest|max\b", low):
            return "f.cash_max_45m" if win == 45 else f"f.__unknown__cash_max_{win}m"
        if "same device" in low or "this device" in low:
            return "f.dev_big_60m" if win == 60 else f"f.__unknown__dev_big_{win}m"
        if "same customer" in low or "this customer" in low:
            return "f.cash_count_60m" if win == 60 else f"f.__unknown__cash_cust_{win}m"
        return "f.cashouts_10m" if win == 10 else f"f.__unknown__cashouts_{win}m"

    if re.search(r"bill\s+payments?", low) and win is not None:
        return "f.bills_20m" if win == 20 else f"f.__unknown__bills_{win}m"

    if re.search(r"transfers?", low) and win is not None:
        if re.search(r"largest|maximum|highest|max\b", low):
            return "f.tr_max_60m" if win == 60 else f"f.__unknown__tr_max_{win}m"
        if re.search(r"sum|total", low) and re.search(r"never\s+paid|new\s+payee|first_seen", low):
            return "f.out_new_sum_90m" if win == 90 else f"f.__unknown__out_new_sum_{win}m"
        if re.search(r"sum|total", low) and ("login" in low or "same customer" in low):
            return "f.cust_amt_60m" if win == 60 else f"f.__unknown__cust_amt_{win}m"
        if "same device" in low or "this device" in low:
            return "f.dev_big_60m" if win == 60 else f"f.__unknown__dev_big_{win}m"
        return f"f.__unknown__transfers_{win}m"

    # --- All 34 Event fields ---
    if re.search(r"\bmemo\b", low):
        return "event.memo"
    if re.search(r"merchant(?:'s)?\s+country", low):
        return "event.merchant.country"
    if re.search(r"merchant(?:'s)?\s+category|what\s+the\s+merchant\s+sells", low):
        return "event.merchant.category"
    if re.search(r"\bmerchant(?:'s)?\s+id\b|the\s+merchant\s+is", low):
        return "event.merchant.id"
    if re.search(r"\bentry\s+mode\b|online\s+card|point\s+of\s+sale|\bpos\b|used\s+online", low):
        return "event.entry_mode"
    if re.search(r"biller\s+category|kind\s+of\s+bill", low):
        return "event.biller_category"
    if re.search(r"\brail\b|sent\s+by\s+(?:npsb|beftn|rtgs|internal)|\b(?:npsb|beftn|rtgs)\b|internal\s+transfer", low):
        return "event.rail"
    if re.search(r"age\s+band|aged\s+(?:18|26|36|46|60)", low):
        return "event.customer.age_band"
    if re.search(r"segment|elderly|student\s+customer|salaried\s+customer|business\s+customer|expat", low):
        return "event.customer.segment"
    if re.search(r"account\s+(?:was\s+opened|age)", low):
        return "event.customer.account_age_days"
    if re.search(r"last\s+active|inactive\s+for|silence", low):
        return "event.customer.last_active_days"
    if re.search(r"average\s+monthly\s+outgoing", low):
        return "event.customer.avg_monthly_out"
    if re.search(r"usual\s+city|home\s+(?:city|district|geo)", low):
        return "event.customer.home_geo"
    if re.search(r"date.*first\s+paid|first\s+paid\s+date", low):
        return "event.counterparty.first_seen"
    if re.search(r"saved\s+payee(?:'s)?\s+bank|beneficiary(?:'s)?\s+bank", low):
        return "event.beneficiary.bank"
    if re.search(r"saved\s+payee(?:'s)?\s+name|beneficiary(?:'s)?\s+name", low):
        return "event.beneficiary.name"
    if re.search(r"saved\s+(?:as\s+a\s+)?payee|beneficiary(?:'s)?\s+account", low):
        return "event.beneficiary.account_id"
    if re.search(r"payee(?:'s)?\s+bank", low):
        return "event.counterparty.bank"
    if re.search(r"payee(?:'s)?\s+name", low):
        return "event.counterparty.name"
    if re.search(r"payee(?:'s)?\s+account", low):
        return "event.counterparty.account_id"
    if re.search(r"\bmfs\s+agent\b|\bagent\b", low):
        return "event.agent_id"
    if re.search(r"card\s+used|card\s+id", low):
        return "event.card_id"
    if re.search(r"source\s+country|where\s+the\s+remittance\s+came\s+from", low):
        return "event.source_country"
    if re.search(r"who\s+paid\s+the\s+salary|salary\s+source", low):
        return "event.source"
    if re.search(r"whether\s+the\s+login\s+worked|login\s+succeeded", low):
        return "event.success"
    if re.search(r"device\s+before\s+the\s+change|old\s+device", low):
        return "event.old_device_id"
    if re.search(r"device\s+after\s+the\s+change|new\s+device", low):
        return "event.new_device_id"
    if re.search(r"how\s+the\s+password\s+was\s+reset|reset\s+method", low):
        return "event.method"
    if re.search(r"analyst(?:'s)?\s+verdict|\bverdict\b", low):
        return "event.verdict"
    if re.search(r"\bref_seq\b|seq\s+of\s+the\s+earlier\s+event", low):
        return "event.ref_seq"
    if re.search(r"customer(?:'s)?\s+own\s+account|account\s+id", low):
        return "event.account_id"
    if re.search(r"customer(?:'s)?\s+id|the\s+customer\s+is\s+__q", low):
        return "event.customer.id"
    if re.search(r"\bamount\b|\btaka\b", low):
        return "event.amount"
    if re.search(r"event\s+type|it(?:'s|\s+is)\s+an?\s+(?:transfer|mfs\s+cash-?out|card\s+payment|bill\s+payment|login|sim\s+swap|device\s+change|password\s+reset|beneficiary\s+add|salary\s+credit|incoming\s+remittance|analyst\s+verdict)", low):
        return "event.type"
    if re.search(r"\bdevice\b", low):
        return "event.device_id"
    if re.search(r"\b(?:city|district|location|place|where\s+this\s+event\s+was\s+made)\b", low):
        return "event.geo"

    return None


def _parse_leaf(clause: str) -> dict[str, Any] | None:
    norm = _normalize_quotes(clause)
    low = norm.lower().strip()
    fact = _identify_fact(norm)
    # Per §1.1 & §1.6(5): an unrecognized concept in an otherwise valid comparison maps to missing fact!
    unknown_fallback = fact is None
    if unknown_fallback:
        fact = "f.__unknown__concept"

    # 1. is_missing
    if re.search(r"\bis\s+missing(?:\s+or\s+null)?\b|\bis\s+null\b", low):
        return {"fact": fact, "op": "is_missing", "value": None}

    # 2. contains_any
    if re.search(r"contains\s+any\s+of", low):
        if "empty list" in low:
            return {"fact": fact, "op": "contains_any", "value": []}
        return {"fact": fact, "op": "contains_any", "value": _extract_quoted_strings(norm)}

    # 3. in / not_in
    if re.search(r"\bis\s+none\s+of\b|\bnot\s+one\s+of\b", low):
        if "empty list" in low:
            return {"fact": fact, "op": "not_in", "value": []}
        return {"fact": fact, "op": "not_in", "value": _extract_list_values(norm, fact)}

    if re.search(r"\bis\s+one\s+of\b", low):
        if "empty list" in low:
            return {"fact": fact, "op": "in", "value": []}
        return {"fact": fact, "op": "in", "value": _extract_list_values(norm, fact)}

    # 4. Explicit typed literal ("is/equals the number 1", "is/equals the string \"7000\"", "equals true/false")
    m_type_eq = re.search(
        r"\b(is\s+not\s+equal\s+to|is\s+something\s+other\s+than|equals|is\s+equal\s+to|is)\s+"
        r"(the\s+number\s+-?\d+|the\s+string\s+\"(?:[^\"\\]|\\.)*\"|true\b|false\b)",
        norm,
        flags=re.I,
    )
    if m_type_eq:
        op_phrase = m_type_eq.group(1).lower()
        op = "neq" if ("not" in op_phrase or "other" in op_phrase) else "eq"
        return {"fact": fact, "op": op, "value": _extract_typed_value(m_type_eq.group(2))}

    # 5. Boolean built-in shorthand facts (only when not an unknown fallback)
    if not unknown_fallback:
        if fact == "counterparty.is_new":
            if re.search(r"never\s+paid\s+before|is\s+new\b|new\s+payee", low):
                val = False if re.search(r"not\s+new|is\s+false", low) else True
                return {"fact": fact, "op": "eq", "value": val}
        if fact == "counterparty.confirmed_fraud":
            val = False if re.search(r"not\s+(?:a\s+)?confirmed|is\s+false", low) else True
            return {"fact": fact, "op": "eq", "value": val}
        if fact == "txn.geo_is_home":
            val = (
                False
                if re.search(
                    r"outside|different\s+from|not\s+(?:in|from)\s+(?:their|the\s+customer's)\s+(?:home|usual)|is\s+false",
                    low,
                )
                else True
            )
            return {"fact": fact, "op": "eq", "value": val}

        # 6. Published enum shorthands
        enum_val = _extract_enum_value(norm, fact)
        if enum_val is not None:
            op = "neq" if re.search(r"is\s+not\s+equal\s+to|is\s+something\s+other\s+than|is\s+not\b", low) else "eq"
            return {"fact": fact, "op": op, "value": enum_val}

    # 7. Numeric comparison
    num_res = _detect_numeric_op_and_value(norm)
    if num_res is not None:
        op, num = num_res
        return {"fact": fact, "op": op, "value": num}

    # 8. Quoted string equality / inequality
    quoted = _extract_quoted_strings(norm)
    if quoted:
        op = "neq" if re.search(r"is\s+not\s+equal\s+to|is\s+something\s+other\s+than|is\s+not\b", low) else "eq"
        return {"fact": fact, "op": op, "value": quoted[-1]}

    return None


def _extract_enum_value(clause: str, fact: str) -> str | None:
    low = clause.lower()
    if fact == "event.rail":
        for rail in ("NPSB", "BEFTN", "RTGS", "INTERNAL"):
            if re.search(rf"\b{rail.lower()}\b", low):
                return rail
    if fact == "event.customer.segment":
        for word, code in [
            ("elderly", "ELDERLY"),
            ("student", "STUDENT"),
            ("salaried", "SALARIED"),
            ("business", "BUSINESS"),
            ("expat", "EXPAT_FAMILY"),
            ("general", "GENERAL"),
        ]:
            if re.search(rf"\b{word}\b", low):
                return code
    if fact == "event.customer.age_band":
        for band in ("18-25", "26-35", "36-45", "46-59", "60+"):
            if band in low:
                return band
        if re.search(r"aged\s+60\s+or\s+more|60\s+or\s+older", low):
            return "60+"
    if fact == "event.entry_mode":
        if re.search(r"\bonline\b", low):
            return "ONLINE"
        if re.search(r"\bpos\b|point\s+of\s+sale", low):
            return "POS"
    if fact == "event.verdict":
        if re.search(r"\bfraud\b", low):
            return "FRAUD"
        if re.search(r"\blegit\b", low):
            return "LEGIT"
    if fact == "event.type":
        for word, code in [
            ("mfs cash-out", "MFS_CASHOUT"),
            ("mfs cashout", "MFS_CASHOUT"),
            ("card payment", "CARD_TXN"),
            ("bill payment", "BILL_PAY"),
            ("salary credit", "SALARY_CREDIT"),
            ("incoming remittance", "REMITTANCE_IN"),
            ("beneficiary add", "BENEFICIARY_ADD"),
            ("password reset", "PASSWORD_RESET"),
            ("device change", "DEVICE_CHANGE"),
            ("sim swap", "SIM_SWAP"),
            ("analyst verdict", "ANALYST_VERDICT"),
            ("login", "LOGIN"),
            ("transfer", "TRANSFER"),
        ]:
            if word in low:
                return code
    return None


def _extract_list_values(clause: str, fact: str) -> list[Any]:
    # Support explicit typed elements inside lists ("the number 1", "the string \"x\"")
    explicit_typed: list[Any] = []
    for m in re.finditer(r'\bthe\s+number\s+(-?\d+)\b|\bthe\s+string\s+"((?:[^"\\]|\\.)*)"', clause, flags=re.I):
        if m.group(1) is not None:
            explicit_typed.append(int(m.group(1)))
        elif m.group(2) is not None:
            explicit_typed.append(m.group(2))
    if explicit_typed:
        return explicit_typed

    quoted = _extract_quoted_strings(clause)
    if quoted:
        return quoted

    low = clause.lower()
    found: list[Any] = []
    if fact == "event.rail":
        for r in ("NPSB", "BEFTN", "RTGS", "INTERNAL"):
            if re.search(rf"\b{r.lower()}\b", low):
                found.append(r)
    elif fact == "event.entry_mode":
        if re.search(r"\bonline\b", low):
            found.append("ONLINE")
        if re.search(r"\bpos\b|point\s+of\s+sale", low):
            found.append("POS")
    elif fact == "event.customer.segment":
        for word, code in [
            ("student", "STUDENT"),
            ("salaried", "SALARIED"),
            ("business", "BUSINESS"),
            ("elderly", "ELDERLY"),
            ("expat", "EXPAT_FAMILY"),
            ("general", "GENERAL"),
        ]:
            if re.search(rf"\b{word}\b", low):
                found.append(code)
    elif fact == "event.customer.age_band":
        for band in ("18-25", "26-35", "36-45", "46-59", "60+"):
            if band in low:
                found.append(band)
    elif fact == "event.type":
        for word, code in [
            ("mfs cash-out", "MFS_CASHOUT"),
            ("mfs cashout", "MFS_CASHOUT"),
            ("card payment", "CARD_TXN"),
            ("bill payment", "BILL_PAY"),
            ("salary credit", "SALARY_CREDIT"),
            ("incoming remittance", "REMITTANCE_IN"),
            ("beneficiary add", "BENEFICIARY_ADD"),
            ("password reset", "PASSWORD_RESET"),
            ("device change", "DEVICE_CHANGE"),
            ("sim swap", "SIM_SWAP"),
            ("analyst verdict", "ANALYST_VERDICT"),
            ("login", "LOGIN"),
            ("transfer", "TRANSFER"),
        ]:
            if word in low:
                found.append(code)
    if found:
        return found

    after_colon = clause.split(":", 1)[-1] if ":" in clause else clause
    return [int(x) for x in re.findall(r"(?<![A-Za-z0-9_])-?\d+(?![A-Za-z0-9_])", after_colon)]


def parse_rule_deterministic(
    rule_id: str, priority: int, enabled: bool, text: str
) -> CompiledRule | None:
    if not enabled:
        return CompiledRule(
            id=rule_id,
            priority=priority,
            enabled=False,
            when={"any": []},
            decision="APPROVE",
            reason="NONE",
            freeze=False,
            stop=False,
            referenced_facts=frozenset(),
        )
    cond_text, outcome_masked = _split_condition_and_outcome(text)
    outcome = _parse_outcome_from_clause(outcome_masked)
    if outcome is None:
        return None
    decision, reason, freeze, stop = outcome
    when = _parse_condition_node(cond_text)
    if when is None or not validate_ast_condition(when):
        return None
    return CompiledRule(
        id=rule_id,
        priority=priority,
        enabled=True,
        when=when,
        decision=decision,
        reason=reason,
        freeze=freeze,
        stop=stop,
        referenced_facts=extract_referenced_facts(when),
    )


# ---------------------------------------------------------------------------
# Optional Batched LLM Compiler (Groq primary -> Gemini Flash failover, bounded total budget)
# ---------------------------------------------------------------------------

LLM_SYSTEM_PROMPT = """You compile spoken-English bank fraud rules into exact JSON ASTs for Byte City Night Watch.
Return ONLY a JSON object: {"rules": [{"id": str, "when": cond, "then": {"decision": "APPROVE"|"HOLD"|"DECLINE", "reason": "ACCOUNT_TAKEOVER"|"MULE_ACTIVITY"|"SOCIAL_ENGINEERING_SCAM"|"CARD_TESTING"|"DORMANT_REACTIVATION"|"NONE", "freeze": bool}, "stop": bool}]}.

Condition grammar:
- {"fact": keyword, "op": op, "value": value}
- {"all": [cond, ...]} | {"any": [cond, ...]} | {"not": cond}
Operators: eq, neq, gt, gte, lt, lte, in, not_in, contains_any, is_missing (value null).

EXACT Keyword Table (NEVER invent keywords or windows; if a rule mentions a concept/window NOT listed below, use "f.__unknown__"):
Built-in facts:
- account.balance: available balance just before this money-out event
- txn.hour: Dhaka clock hour (0-23)
- txn.geo_is_home: true if event.geo == customer.home_geo
- txn.amount_pct_of_monthly_avg: floor(amount*100 / max(1, avg_monthly_out))
- counterparty.is_new: first_seen is null (TRANSFER only)
- counterparty.first_seen_days: days on Dhaka calendar since first_seen (TRANSFER only)
- counterparty.confirmed_fraud: payee confirmed fraudster by analysts (TRANSFER only)
- counterparty.mins_since_beneficiary_add: full mins since customer added this payee as beneficiary (TRANSFER only)

Event fields:
event.type (LOGIN|DEVICE_CHANGE|SIM_SWAP|PASSWORD_RESET|BENEFICIARY_ADD|TRANSFER|MFS_CASHOUT|CARD_TXN|BILL_PAY|SALARY_CREDIT|REMITTANCE_IN|ANALYST_VERDICT), event.amount, event.account_id, event.customer.id, event.customer.segment (STUDENT|SALARIED|BUSINESS|ELDERLY|EXPAT_FAMILY|GENERAL), event.customer.age_band (18-25|26-35|36-45|46-59|60+), event.customer.account_age_days, event.customer.last_active_days, event.customer.avg_monthly_out, event.customer.home_geo, event.geo, event.device_id, event.rail (NPSB|BEFTN|RTGS|INTERNAL), event.memo, event.counterparty.account_id, event.counterparty.bank, event.counterparty.name, event.counterparty.first_seen, event.agent_id, event.card_id, event.merchant.id, event.merchant.category, event.merchant.country, event.entry_mode (ONLINE|POS), event.biller_category, event.source, event.source_country, event.success, event.old_device_id, event.new_device_id, event.method, event.beneficiary.account_id, event.beneficiary.bank, event.beneficiary.name, event.ref_seq, event.verdict.

Features (strict windows; outgoing = TRANSFER+MFS_CASHOUT+CARD_TXN+BILL_PAY; EXCLUDES current unless marked [INC]):
- f.agents_90m [INC]: distinct agent_id in MFS_CASHOUT of same account in 90m
- f.bills_20m: earlier BILL_PAY count of same account in 20m
- f.card_cnt_5m, f.card_count_10m, f.card_txn_15m, f.card_30m: earlier CARD_TXN count of same card_id in 5/10/15/30m
- f.card_max_120m [INC], f.card_max_30m: max CARD_TXN amount of same card_id in 120m [INC] / 30m [EXCL]
- f.small_card_10m: earlier CARD_TXN of same card_id with amount<=100 in 10m
- f.cash_count_60m: earlier MFS_CASHOUT count of same customer.id in 60m
- f.cashouts_10m: earlier MFS_CASHOUT count of same account_id in 10m
- f.cash_max_45m: max earlier MFS_CASHOUT amount of same account_id in 45m
- f.payers_60m: [EXCLUDES current] distinct account_id in earlier TRANSFERs to same counterparty.account_id in 60m (when text says "earlier transfers... not counting this event")
- f.senders_to_cp_60m: [INCLUDES current] distinct account_id in TRANSFERs to same counterparty.account_id in 60m (when text says "counting this event as well" / "including this event")
- f.senders_15m: [INCLUDES current] distinct account_id in TRANSFERs to same counterparty.account_id in 15m
- f.cp_senders_30m: [INCLUDES current] distinct account_id in TRANSFERs to same counterparty.account_id in 30m
- f.cust_amt_60m: sum of amount over earlier TRANSFER/LOGIN of same customer.id in 60m
- f.dev_big_60m: earlier TRANSFER/MFS_CASHOUT of same device_id with amount>=10000 in 60m
- f.dev_fail_30m: earlier failed LOGIN count of same device_id in 30m
- f.dev_people_60m: distinct customer.id in earlier LOGIN/TRANSFER of same device_id in 60m
- f.devices_60m: distinct device_id in earlier LOGIN of same customer.id in 60m
- f.failed_25m, f.failed_logins_20m, f.failed_logins_30m, f.failed_logins_45m, f.failed_logins_60m: earlier failed LOGIN count of same customer.id in 25/20/30/45/60m
- f.last_memo: memo of latest earlier TRANSFER of same account_id
- f.last_out_memo: memo of latest earlier TRANSFER/MFS_CASHOUT of same account_id
- f.last_reset_method: method of latest earlier PASSWORD_RESET of same customer.id
- f.new_device: new_device_id of latest earlier DEVICE_CHANGE of same customer.id
- f.mins_since_device_change, f.mins_since_fail, f.mins_since_login, f.mins_since_out, f.mins_since_reset, f.mins_since_sim_swap: whole mins since latest matching event
- f.out_count_10m, f.out_count_15m, f.out_count_20m, f.out_count_25m, f.out_count_30m, f.out_cnt_60m: earlier outgoing count of same account_id in 10/15/20/25/30/60m (NOTE: 60m is f.out_cnt_60m!)
- f.out_sum_15m, f.out_sum_30m, f.out_sum_30m_inc [INC], f.out_sum_60m, f.out_sum_90m: sum of outgoing amount of same account_id in 15/30/30[INC]/60/90m
- f.out_new_sum_90m: sum of earlier TRANSFER amount to new payee (first_seen null) of same account_id in 90m
- f.tr_max_60m: max earlier TRANSFER amount of same account_id in 60m

CRITICAL RULES:
- Preserve exact types: "the number 1" MUST be integer 1 even on a boolean fact; "the string \"7000\"" MUST be string "7000".
- NEVER rewrite `{"not": {"fact": X, "op": "eq", "value": V}}` as `neq`, because missing facts make `neq` false while `not(eq)` is true!
- Boundaries: "X or more"/"at least X" -> gte; "X or less"/"no more than X" -> lte; "more than X" -> gt; "less than X" -> lt.
- Empty list -> [], empty all -> {"all": []}, empty any -> {"any": []}.
- freeze is true ONLY if "freeze the account" is said on a DECLINE rule.
"""


async def _call_groq(
    api_key: str, model: str, user_prompt: str, timeout: float
) -> dict[str, Any] | None:
    url = "https://api.groq.com/openai/v1/chat/completions"
    payload = {
        "model": model,
        "temperature": 0,
        "reasoning_effort": "low",
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": LLM_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        client = _get_http_client()
        resp = await client.post(url, json=payload, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            return None
        content = resp.json()["choices"][0]["message"]["content"]
        return json.loads(content)
    except Exception:
        return None


async def _call_gemini(
    api_key: str, model: str, user_prompt: str, timeout: float
) -> dict[str, Any] | None:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    gen_cfg: dict[str, Any] = {
        "temperature": 0,
        "responseMimeType": "application/json",
    }
    if "lite" in model:
        gen_cfg["thinkingConfig"] = {"thinkingLevel": "MINIMAL"}
    else:
        gen_cfg["thinkingConfig"] = {"thinkingBudget": 0}
    payload = {
        "system_instruction": {"parts": [{"text": LLM_SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": gen_cfg,
    }
    headers = {"x-goog-api-key": api_key, "Content-Type": "application/json"}
    try:
        client = _get_http_client()
        resp = await client.post(url, json=payload, headers=headers, timeout=timeout)
        if resp.status_code != 200:
            return None
        text = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)
    except Exception:
        return None


async def _compile_batch_llm(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    settings = load_settings()
    if not settings.groq_api_keys and not settings.gemini_api_keys:
        return {}

    user_prompt = json.dumps(
        [{"id": r["id"], "text": r["text"]} for r in items], ensure_ascii=False
    )

    # Hard total failover budget (default 5.0s total across providers -> always well under 8s HTTP cap)
    total_budget = min(settings.llm_timeout_seconds, 5.5)
    deadline = time.monotonic() + total_budget
    has_both = bool(settings.groq_api_keys and settings.gemini_api_keys)

    data: dict[str, Any] | None = None
    if settings.groq_api_keys:
        groq_deadline = min(deadline, time.monotonic() + (total_budget * 0.55 if has_both else total_budget))
        n_groq = len(settings.groq_api_keys)
        start_idx = next(_GROQ_COUNTER) % n_groq
        for model in ("openai/gpt-oss-120b", "openai/gpt-oss-20b"):
            for k_off in range(n_groq):
                rem = groq_deadline - time.monotonic()
                if rem <= 0.35:
                    break
                key = settings.groq_api_keys[(start_idx + k_off) % n_groq]
                data = await _call_groq(key, model, user_prompt, rem)
                if type(data) is dict and type(data.get("rules")) is list:
                    break
                data = None
            if data is not None:
                break

    if data is None and settings.gemini_api_keys:
        n_gem = len(settings.gemini_api_keys)
        start_idx = next(_GEMINI_COUNTER) % n_gem
        for model in ("gemini-3.5-flash-lite", "gemini-3.5-flash"):
            for k_off in range(n_gem):
                rem = deadline - time.monotonic()
                if rem <= 0.4:
                    break
                key = settings.gemini_api_keys[(start_idx + k_off) % n_gem]
                data = await _call_gemini(key, model, user_prompt, rem)
                if type(data) is dict and type(data.get("rules")) is list:
                    break
                data = None
            if data is not None:
                break

    if type(data) is not dict or type(data.get("rules")) is not list:
        return {}

    parsed: dict[str, dict[str, Any]] = {}
    for entry in data["rules"]:
        if type(entry) is not dict or type(entry.get("id")) is not str:
            continue
        when = entry.get("when")
        then = entry.get("then")
        stop = entry.get("stop")
        if (
            not validate_ast_condition(when, strict_keywords=True)
            or type(then) is not dict
            or type(stop) is not bool
        ):
            continue
        dec = then.get("decision")
        reason = then.get("reason")
        freeze = (then.get("freeze") is True) and dec == "DECLINE"
        if dec not in VALID_DECISIONS or reason not in VALID_REASONS:
            continue
        parsed[entry["id"]] = {
            "when": when,
            "decision": dec,
            "reason": reason,
            "freeze": freeze,
            "stop": stop,
        }
    return parsed


def _has_unknown_concept(cond: dict[str, Any]) -> bool:
    if "all" in cond:
        return any(_has_unknown_concept(c) for c in cond["all"])
    if "any" in cond:
        return any(_has_unknown_concept(c) for c in cond["any"])
    if "not" in cond:
        return _has_unknown_concept(cond["not"])
    return cond.get("fact") == "f.__unknown__concept"


async def compile_ruleset(raw_rules: dict[str, Any]) -> CompiledRuleset | None:
    """Compile a ruleset: exact deterministic match first, LLM batch for novel phrasing."""
    raw_list: list[dict[str, Any]] = raw_rules["rules"]
    det_candidates: dict[str, CompiledRule] = {}
    llm_needed: list[dict[str, Any]] = []

    for r in raw_list:
        if not r["enabled"] or r["text"] in _RULE_CACHE:
            continue
        det = parse_rule_deterministic(r["id"], r["priority"], True, r["text"])
        if det is not None and not _has_unknown_concept(det.when):
            det_candidates[r["id"]] = det
        else:
            if det is not None:
                det_candidates[r["id"]] = det
            llm_needed.append(r)

    llm_results: dict[str, dict[str, Any]] = {}
    if llm_needed:
        llm_results = await _compile_batch_llm(llm_needed)

    compiled_list: list[CompiledRule] = []
    for r in raw_list:
        rid: str = r["id"]
        prio: int = r["priority"]
        enabled: bool = r["enabled"]
        text: str = r["text"]

        if not enabled:
            compiled_list.append(
                CompiledRule(
                    id=rid,
                    priority=prio,
                    enabled=False,
                    when={"any": []},
                    decision="APPROVE",
                    reason="NONE",
                    freeze=False,
                    stop=False,
                    referenced_facts=frozenset(),
                )
            )
            continue

        cached = _RULE_CACHE.get(text)
        if cached is not None:
            compiled_list.append(
                CompiledRule(
                    id=rid,
                    priority=prio,
                    enabled=True,
                    when=cached["when"],
                    decision=cached["decision"],
                    reason=cached["reason"],
                    freeze=cached["freeze"],
                    stop=cached["stop"],
                    referenced_facts=extract_referenced_facts(cached["when"]),
                )
            )
            continue

        llm_entry = llm_results.get(rid)
        if llm_entry is not None:
            det_outcome = _parse_outcome(text)
            if det_outcome is not None:
                dec, reason, freeze, stop = det_outcome
                llm_entry = {**llm_entry, "decision": dec, "reason": reason, "freeze": freeze, "stop": stop}
            _RULE_CACHE[text] = llm_entry
            compiled_list.append(
                CompiledRule(
                    id=rid,
                    priority=prio,
                    enabled=True,
                    when=llm_entry["when"],
                    decision=llm_entry["decision"],
                    reason=llm_entry["reason"],
                    freeze=llm_entry["freeze"],
                    stop=llm_entry["stop"],
                    referenced_facts=extract_referenced_facts(llm_entry["when"]),
                )
            )
            continue

        det_rule = det_candidates.get(rid) or parse_rule_deterministic(rid, prio, True, text)
        if det_rule is None:
            return None
        _RULE_CACHE[text] = {
            "when": det_rule.when,
            "decision": det_rule.decision,
            "reason": det_rule.reason,
            "freeze": det_rule.freeze,
            "stop": det_rule.stop,
        }
        compiled_list.append(det_rule)

    compiled_list.sort(key=lambda item: (item.priority, item.id))
    return CompiledRuleset(
        version=raw_rules["version"],
        default_decision=raw_rules["default"]["decision"],
        default_reason=raw_rules["default"]["reason"],
        rules=tuple(compiled_list),
    )
