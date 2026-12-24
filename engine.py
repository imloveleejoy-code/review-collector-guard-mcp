#!/usr/bin/env python3
"""
engine.py — Review Collector deterministic compliance engine (Step 1).

Core tool implemented here:

  check_incentive_compliance(payload) -> receipt dict

It is the "compliance firewall" from projects/review-collector/BLUEPRINT.md
(§2 legal incentive matrix, §4 compliant growth tactics, §5.2.2 schema and the
RC-001..RC-016 rule catalog stored in data/rules_rc.json).

Guarantees
  * Python standard library only, zero network calls, zero LLM calls.
  * Deterministic: the same input produces a byte-identical JSON receipt
    (canonical sha256 in `receipt_hash`).
  * Money/percentage math uses decimal.Decimal (no binary float drift).
  * The message text is never echoed back — only its length and a sha256 prefix.
  * Every receipt carries `legal_disclaimer` and `honest_limits`.

Verdicts (BLUEPRINT §5.2.2)
  block                  any high-severity rule (RC-* with severity "block")
  needs_fix              only medium-severity rules (severity "warn")
  unverified             a material fact is missing and cannot be assumed
  allow_with_disclosure  clean, but an incentive is offered -> badge required & present
  allow                  clean, no incentive
`verdict_group` collapses these to pass / needs_fix / blocked / unverified.

Run from the CLI:
    echo '<payload json>' | python3 engine.py
    python3 engine.py payload.json
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------- #
# Constants & data loading
# --------------------------------------------------------------------------- #

HERE = Path(__file__).resolve().parent
RULES_PATH = HERE / "data" / "rules_rc.json"

SERVICE_NAME = "review-collector"
VERSION = "1.0.0"
TOOL_NAME = "check_incentive_compliance"

AUDIENCE_SEGMENTS = (
    "all_customers",
    "positive_only",
    "satisfied_only",
    "happy_only",
    "negative_excluded",
    "survey_pass_only",
    "unknown",
)
SELECTIVE_SEGMENTS = ("positive_only", "satisfied_only", "happy_only", "negative_excluded")

INSIDER_RELATIONSHIPS = (
    "customer",
    "employee",
    "executive",
    "manager",
    "staff",
    "owner",
    "family",
    "relative",
    "friend",
    "contractor",
    "unknown",
)

MESSAGE_CHANNELS = ("email", "sms", "widget", "display")
LOCALES = ("en", "ko")
RATING_CONDITIONS = ("positive", "negative", "five_star")

SEVERITY_RANK = {"block": 0, "warn": 1, "info": 2}

# Order used to pick the primary fix when several rules fail at once.
SAFE_REWRITE_PRIORITY = (
    "RC-004", "RC-001", "RC-002", "RC-003", "RC-006", "RC-007", "RC-008",
    "RC-005", "RC-009", "RC-010", "RC-011", "RC-012", "RC-013", "RC-016",
    "RC-014", "RC-015",
)

CHECK_MAP = (
    ("SENTIMENT_NEUTRAL", ("RC-001", "RC-002")),
    ("DISCLOSURE_PRESENT", ("RC-003",)),
    ("PLATFORM_ALLOWS_INCENTIVE", ("RC-004",)),
    ("RATING_INDEPENDENT", ("RC-001",)),
    ("UNCONDITIONAL_COUPON_SEPARATE", ("RC-009",)),
    ("NO_SELECTIVE_SOLICITATION", ("RC-005",)),
    ("NO_SURVEY_GATE", ("RC-011",)),
    ("NO_EDIT_OR_REMOVAL_REWARD", ("RC-006",)),
    ("NO_FAKE_OR_GUARANTEED_REVIEW", ("RC-007",)),
    ("NO_NEGATIVE_DISCOURAGING", ("RC-008",)),
    ("NO_IN_STORE_PRESSURE_OR_SPECIFIC_CONTENT", ("RC-010",)),
    ("NO_UNDISCLOSED_INSIDER", ("RC-012",)),
    ("KOREAN_ECONOMIC_DISCLOSURE", ("RC-013",)),
    ("QUIET_HOURS_OK", ("RC-014",)),
    ("FREQUENCY_CAP_OK", ("RC-015",)),
    ("OPT_OUT_PRESENT", ("RC-016",)),
)

_TIME_RE = re.compile(r"^(?:[01]?\d|2[0-3]):([0-5]\d)$")


class RCInputError(ValueError):
    """Structured caller error -> receipt status='error'."""

    def __init__(self, code: str, message: str, field: str | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field

    def to_dict(self) -> dict:
        return {"code": self.code, "message": self.message, "field": self.field}


def load_rules(path: Path | str = RULES_PATH) -> dict:
    with Path(path).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _index_aliases(section: dict) -> dict:
    out: dict[str, str] = {}
    for canonical, spec in section.items():
        out[canonical.lower()] = canonical
        for alias in spec.get("aliases", []):
            out[str(alias).lower()] = canonical
    return out


RULES = load_rules()
_SOURCES = RULES["source_catalog"]
_RULES_BY_ID = {r["id"]: r for r in RULES["rules"]}
_LIMITS = RULES["limits"]
_CELLS = RULES["incentive_matrix"]["cells"]
_MATRIX_CHANNELS = list(RULES["incentive_matrix"]["channels"])
_MATRIX_MODES = list(RULES["incentive_matrix"]["modes"])
_PLATFORM_ALIAS = _index_aliases(RULES["platforms"])
_TARGET_ALIAS = _index_aliases(RULES["targets"])
_MODE_ALIAS = _index_aliases(RULES["incentive_modes"])
_HELPERS = RULES["text_helpers"]


def _compile_all(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


def _compile_rule_patterns(rules_list: list[dict]) -> dict:
    out: dict[str, list[tuple[str, str, list[re.Pattern]]]] = {}
    for rule in rules_list:
        groups = []
        for group in rule.get("patterns", []):
            regs = _compile_all(list(group.get("en", [])) + list(group.get("ko", [])))
            groups.append((group["detail"], group.get("context", "always"), regs))
        out[rule["id"]] = groups
    return out


_PATTERNS = _compile_rule_patterns(RULES["rules"])
_INCENTIVE_RE = _compile_all(_HELPERS["incentive_tokens"]["en"] + _HELPERS["incentive_tokens"]["ko"])
_REVIEW_RE = _compile_all(_HELPERS["review_words"]["en"] + _HELPERS["review_words"]["ko"])
_RATING_RE = _compile_all(_HELPERS["rating_words"]["en"] + _HELPERS["rating_words"]["ko"])
_THANK_YOU_NEGATION_RE = _compile_all(
    _HELPERS["thank_you_negation_patterns"]["en"] + _HELPERS["thank_you_negation_patterns"]["ko"]
)
_OPT_OUT_RE = {ch: _compile_all(pats) for ch, pats in _HELPERS["opt_out_patterns"].items()}
_ECONOMIC_MARKERS_KO = list(_HELPERS["economic_disclosure_markers_ko"])


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _receipt_hash(obj: dict) -> str:
    body = {k: v for k, v in obj.items() if k != "receipt_hash"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _fmt_pct(pct: Decimal | None) -> str:
    if pct is None:
        return "10"
    if pct == pct.to_integral_value():
        return str(int(pct))
    return format(pct.normalize(), "f")


def _opt_bool(value: Any, field: str) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise RCInputError("INVALID_FIELD_TYPE", f"{field} must be a boolean or null", field)


def _to_decimal(value: Any, field: str, code: str) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise RCInputError(code, f"{field} must be a number", field)
    try:
        if isinstance(value, Decimal):
            dec = value
        elif isinstance(value, int):
            dec = Decimal(value)
        elif isinstance(value, float):
            dec = Decimal(str(value))
        elif isinstance(value, str):
            dec = Decimal(value.strip())
        else:
            raise InvalidOperation
    except (InvalidOperation, ValueError):
        raise RCInputError(code, f"{field} must be a number", field) from None
    if not dec.is_finite():
        raise RCInputError(code, f"{field} must be finite", field)
    return dec


def _parse_time_minutes(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise RCInputError("INVALID_DELIVERY", f"{field} must be an hour (0-23) or 'HH:MM'", field)
    if isinstance(value, int):
        if 0 <= value <= 23:
            return value * 60
        raise RCInputError("INVALID_DELIVERY", f"{field} hour must be between 0 and 23", field)
    if isinstance(value, float) and value.is_integer() and 0 <= int(value) <= 23:
        return int(value) * 60
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit() and 0 <= int(s) <= 23:
            return int(s) * 60
        m = _TIME_RE.match(s)
        if m:
            hour = int(s.split(":")[0])
            return hour * 60 + int(m.group(1))
    raise RCInputError("INVALID_DELIVERY", f"{field} must be an hour (0-23) or 'HH:MM'", field)


def _norm_alias(value: Any, alias_map: dict, field: str, code: str) -> str:
    if not isinstance(value, str):
        raise RCInputError(code, f"{field} must be a string", field)
    key = value.strip().lower()
    if key not in alias_map:
        raise RCInputError(code, f"Unsupported value for {field}: {value!r}", field)
    return alias_map[key]


def _require(payload: dict, key: str) -> Any:
    if key not in payload or payload[key] is None:
        raise RCInputError("MISSING_FIELD", f"{key} is required", key)
    return payload[key]


# --------------------------------------------------------------------------- #
# Validation & normalization
# --------------------------------------------------------------------------- #

def _validate_payload(payload: Any) -> dict:
    if not isinstance(payload, dict):
        raise RCInputError("INVALID_PAYLOAD", "payload must be a JSON object")

    # platform / target ------------------------------------------------
    channel = _norm_alias(_require(payload, "platform"), _PLATFORM_ALIAS, "platform", "INVALID_PLATFORM")
    target = _norm_alias(_require(payload, "target"), _TARGET_ALIAS, "target", "INVALID_TARGET")
    target_channel = RULES["targets"][target]["channel"]
    if target_channel != channel:
        raise RCInputError(
            "TARGET_PLATFORM_MISMATCH",
            f"target {target!r} belongs to channel {target_channel!r}, not platform {channel!r}",
            "target",
        )

    # jurisdiction -----------------------------------------------------
    jur_raw = payload.get("jurisdiction", "US")
    if jur_raw is None:
        jur_raw = "US"
    if not isinstance(jur_raw, str) or jur_raw.strip().upper() not in RULES["jurisdictions"]:
        raise RCInputError("INVALID_JURISDICTION", "jurisdiction must be 'US' or 'KR'", "jurisdiction")
    jurisdiction = jur_raw.strip().upper()

    # incentive --------------------------------------------------------
    inc = _require(payload, "incentive")
    if not isinstance(inc, dict):
        raise RCInputError("INVALID_FIELD_TYPE", "incentive must be an object", "incentive")
    if "mode" not in inc or inc["mode"] is None:
        raise RCInputError("MISSING_FIELD", "incentive.mode is required", "incentive.mode")
    mode = _norm_alias(inc["mode"], _MODE_ALIAS, "incentive.mode", "INVALID_INCENTIVE_MODE")

    pct: Decimal | None
    if mode == "none":
        pct = None
    else:
        pct_raw = inc.get("percent")
        if pct_raw is None:
            pct = Decimal(str(RULES["incentive_modes"][mode]["percent_default"]))
        else:
            pct = _to_decimal(pct_raw, "incentive.percent", "INVALID_PERCENT")
        if pct < 0 or pct > Decimal(str(_LIMITS["max_incentive_percent"])):
            raise RCInputError(
                "INVALID_PERCENT",
                f"incentive.percent must be between 0 and {_LIMITS['max_incentive_percent']}",
                "incentive.percent",
            )

    condition = inc.get("condition")
    if condition is not None:
        if not isinstance(condition, str) or condition.strip().lower() not in ("none", "review", "photo"):
            raise RCInputError("INVALID_CONDITION", "incentive.condition must be 'none', 'review' or 'photo'",
                               "incentive.condition")
        condition = condition.strip().lower()
    all_buyers = _opt_bool(inc.get("all_buyers"), "incentive.all_buyers")
    unconditional = _opt_bool(inc.get("unconditional"), "incentive.unconditional")
    rating_dependent = _opt_bool(inc.get("rating_dependent"), "incentive.rating_dependent")

    # message ----------------------------------------------------------
    msg = _require(payload, "message")
    if not isinstance(msg, dict):
        raise RCInputError("INVALID_FIELD_TYPE", "message must be an object", "message")
    if "text" not in msg or msg["text"] is None:
        raise RCInputError("MISSING_FIELD", "message.text is required", "message.text")
    text = msg["text"]
    if not isinstance(text, str):
        raise RCInputError("INVALID_FIELD_TYPE", "message.text must be a string", "message.text")
    if len(text) > _LIMITS["max_text_chars"]:
        raise RCInputError("TEXT_TOO_LONG", f"message.text exceeds {_LIMITS['max_text_chars']} characters",
                           "message.text")

    m_channel = msg.get("channel", "email")
    if m_channel is None:
        m_channel = "email"
    if not isinstance(m_channel, str) or m_channel.strip().lower() not in MESSAGE_CHANNELS:
        raise RCInputError("INVALID_MESSAGE_CHANNEL", "message.channel must be email, sms, widget or display",
                           "message.channel")
    m_channel = m_channel.strip().lower()

    locale = msg.get("locale", "en")
    if locale is None:
        locale = "en"
    if not isinstance(locale, str) or locale.strip().lower() not in LOCALES:
        raise RCInputError("INVALID_LOCALE", "message.locale must be 'en' or 'ko'", "message.locale")
    locale = locale.strip().lower()
    opt_out_included = _opt_bool(msg.get("opt_out_included"), "message.opt_out_included")

    # rating_condition -------------------------------------------------
    rating_condition = payload.get("rating_condition")
    if rating_condition is not None:
        if not isinstance(rating_condition, str) or rating_condition.strip().lower() not in RATING_CONDITIONS:
            raise RCInputError(
                "INVALID_RATING_CONDITION",
                "rating_condition must be null, 'positive', 'negative' or 'five_star'",
                "rating_condition",
            )
        rating_condition = rating_condition.strip().lower()

    # disclosure -------------------------------------------------------
    disc = payload.get("disclosure")
    if disc is not None and not isinstance(disc, dict):
        raise RCInputError("INVALID_FIELD_TYPE", "disclosure must be an object", "disclosure")
    disc = disc or {}
    badge_required_declared = _opt_bool(disc.get("badge_required"), "disclosure.badge_required")
    badge_included = _opt_bool(disc.get("badge_included"), "disclosure.badge_included")
    badge_text = disc.get("badge_text")
    if badge_text is not None and not isinstance(badge_text, str):
        raise RCInputError("INVALID_FIELD_TYPE", "disclosure.badge_text must be a string", "disclosure.badge_text")

    # audience ---------------------------------------------------------
    aud = payload.get("audience")
    if aud is not None and not isinstance(aud, dict):
        raise RCInputError("INVALID_FIELD_TYPE", "audience must be an object", "audience")
    aud_segment = None
    if aud:
        aud_segment = aud.get("segment")
        if aud_segment is not None:
            if not isinstance(aud_segment, str) or aud_segment.strip().lower() not in AUDIENCE_SEGMENTS:
                raise RCInputError("INVALID_AUDIENCE_SEGMENT",
                                   f"audience.segment must be one of {', '.join(AUDIENCE_SEGMENTS)}",
                                   "audience.segment")
            aud_segment = aud_segment.strip().lower()

    # insider ----------------------------------------------------------
    ins = payload.get("insider")
    if ins is not None and not isinstance(ins, dict):
        raise RCInputError("INVALID_FIELD_TYPE", "insider must be an object", "insider")
    ins_rel = None
    ins_disclosed = None
    if ins:
        ins_rel = ins.get("relationship")
        if ins_rel is not None:
            if not isinstance(ins_rel, str) or ins_rel.strip().lower() not in INSIDER_RELATIONSHIPS:
                raise RCInputError("INVALID_INSIDER_RELATIONSHIP",
                                   f"insider.relationship must be one of {', '.join(INSIDER_RELATIONSHIPS)}",
                                   "insider.relationship")
            ins_rel = ins_rel.strip().lower()
        ins_disclosed = _opt_bool(ins.get("disclosed"), "insider.disclosed")

    # delivery ---------------------------------------------------------
    dlv = payload.get("delivery")
    if dlv is not None and not isinstance(dlv, dict):
        raise RCInputError("INVALID_FIELD_TYPE", "delivery must be an object", "delivery")
    send_minutes = None
    quiet_start = _parse_time_minutes(_LIMITS["default_quiet_hours"]["start"], "delivery.quiet_hours.start")
    quiet_end = _parse_time_minutes(_LIMITS["default_quiet_hours"]["end"], "delivery.quiet_hours.end")
    requests_30d = None
    if dlv:
        qh = dlv.get("quiet_hours")
        if qh is not None:
            if not isinstance(qh, dict):
                raise RCInputError("INVALID_DELIVERY", "delivery.quiet_hours must be an object",
                                   "delivery.quiet_hours")
            qs = qh.get("start", _LIMITS["default_quiet_hours"]["start"])
            qe = qh.get("end", _LIMITS["default_quiet_hours"]["end"])
            quiet_start = _parse_time_minutes(qs, "delivery.quiet_hours.start")
            quiet_end = _parse_time_minutes(qe, "delivery.quiet_hours.end")
        sh = dlv.get("send_hour_local")
        if sh is not None:
            send_minutes = _parse_time_minutes(sh, "delivery.send_hour_local")
        r30 = dlv.get("requests_30d")
        if r30 is not None:
            if isinstance(r30, bool) or not isinstance(r30, int) or r30 < 0:
                raise RCInputError("INVALID_DELIVERY", "delivery.requests_30d must be a non-negative integer",
                                   "delivery.requests_30d")
            requests_30d = r30

    return {
        "channel": channel,
        "target": target,
        "jurisdiction": jurisdiction,
        "mode": mode,
        "pct": pct,
        "condition": condition,
        "all_buyers": all_buyers,
        "unconditional": unconditional,
        "rating_dependent": rating_dependent,
        "text": text,
        "m_channel": m_channel,
        "locale": locale,
        "opt_out_included": opt_out_included,
        "rating_condition": rating_condition,
        "badge_required_declared": badge_required_declared,
        "badge_included": badge_included,
        "badge_text": badge_text,
        "aud_segment": aud_segment,
        "ins_rel": ins_rel,
        "ins_disclosed": ins_disclosed,
        "send_minutes": send_minutes,
        "quiet_start": quiet_start,
        "quiet_end": quiet_end,
        "requests_30d": requests_30d,
    }


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #

def _finding(rule_id: str, detail: str) -> dict:
    rule = _RULES_BY_ID[rule_id]
    out = {
        "id": rule["id"],
        "code": rule["code"],
        "severity": rule["severity"],
        "level": rule["level"],
        "detail": detail,
        "basis": rule["basis"],
        "source_ids": list(rule["source_ids"]),
        "source_urls": list(rule["source_urls"]),
    }
    detail_info = rule.get("details", {}).get(detail)
    if detail_info:
        out["summary_en"] = detail_info["en"]
        out["summary_ko"] = detail_info["ko"]
    return out


def _match_groups(rule_id: str, text: str, incentive_context: bool) -> list[str]:
    matched: list[str] = []
    for detail, context, regs in _PATTERNS[rule_id]:
        if context == "incentive" and not incentive_context:
            continue
        for rx in regs:
            if rx.search(text):
                matched.append(detail)
                break
    return matched


def _error_receipt(exc: RCInputError) -> dict:
    receipt = {
        "status": "error",
        "service_version": VERSION,
        "rules_version": RULES["rules_version"],
        "tool": TOOL_NAME,
        "error": exc.to_dict(),
        "legal_disclaimer": dict(RULES["disclaimer"]),
    }
    receipt["receipt_hash"] = _receipt_hash(receipt)
    return receipt


def _evaluate(norm: dict) -> dict:
    channel = norm["channel"]
    target = norm["target"]
    jurisdiction = norm["jurisdiction"]
    mode = norm["mode"]
    pct = norm["pct"]
    condition = norm["condition"]
    all_buyers = norm["all_buyers"]
    unconditional = norm["unconditional"]
    rating_dependent = norm["rating_dependent"]
    text = norm["text"]
    m_channel = norm["m_channel"]
    locale = norm["locale"]
    opt_out_included = norm["opt_out_included"]
    rating_condition = norm["rating_condition"]
    badge_required_declared = norm["badge_required_declared"]
    badge_included = norm["badge_included"]
    badge_text = norm["badge_text"]
    aud_segment = norm["aud_segment"]
    ins_rel = norm["ins_rel"]
    ins_disclosed = norm["ins_disclosed"]
    send_minutes = norm["send_minutes"]
    quiet_start = norm["quiet_start"]
    quiet_end = norm["quiet_end"]
    requests_30d = norm["requests_30d"]

    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(rule_id: str, detail: str) -> None:
        key = (rule_id, detail)
        if key in seen:
            return
        seen.add(key)
        findings.append(_finding(rule_id, detail))

    # --- text flags ----------------------------------------------------
    incentive_token = any(rx.search(text) for rx in _INCENTIVE_RE)
    review_word = any(rx.search(text) for rx in _REVIEW_RE)
    rating_word = any(rx.search(text) for rx in _RATING_RE)
    incentive_context = (mode != "none") or incentive_token
    effective_text_incentive = (mode == "none") and incentive_token and (review_word or rating_word)
    effective_incentive = (mode != "none") or effective_text_incentive

    # --- platform x mode matrix (RC-004) -------------------------------
    cell = _CELLS[mode][channel]
    decision = cell["decision"]
    if decision in ("locked", "prohibited"):
        add("RC-004", cell["reasons"][0] if cell["reasons"] else "PLATFORM_PROHIBITS_INCENTIVE")
    elif not cell.get("tool_campaign", True):
        add("RC-004", (cell["reasons"] or ["AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED"])[0])

    # --- RC-001 sentiment / rating conditioned incentive ---------------
    if rating_condition is not None:
        add("RC-001", "RATING_CONDITION_FIELD")
    if rating_dependent is True:
        add("RC-001", "RATING_DEPENDENT_AMOUNT")
    for detail in _match_groups("RC-001", text, incentive_context):
        add("RC-001", detail)

    # --- RC-002 implied positive wording -------------------------------
    for detail in _match_groups("RC-002", text, incentive_context):
        add("RC-002", detail)

    # --- RC-005 selective solicitation / gating ------------------------
    if aud_segment in SELECTIVE_SEGMENTS:
        add("RC-005", "SELECTIVE_AUDIENCE_FIELD")
    if mode == "thank_you_unconditional" and all_buyers is False:
        add("RC-005", "NOT_ALL_BUYERS")
    for detail in _match_groups("RC-005", text, incentive_context):
        add("RC-005", detail)

    # --- RC-006 reward for edit or removal -----------------------------
    for detail in _match_groups("RC-006", text, incentive_context):
        add("RC-006", detail)

    # --- RC-007 guaranteed / fake review -------------------------------
    for detail in _match_groups("RC-007", text, incentive_context):
        add("RC-007", detail)

    # --- RC-008 negative discouraging ----------------------------------
    for detail in _match_groups("RC-008", text, incentive_context):
        add("RC-008", detail)

    # --- RC-009 unconditional coupon bundled with review ---------------
    if mode == "thank_you_unconditional":
        if condition in ("review", "photo"):
            add("RC-009", "CONDITION_NOT_NONE")
        stripped = text
        for rx in _THANK_YOU_NEGATION_RE:
            stripped = rx.sub(" ", stripped)
        if any(rx.search(stripped) for rx in _REVIEW_RE):
            add("RC-009", "REVIEW_MENTION_IN_THANK_YOU")

    # --- RC-010 in-store pressure / specific content -------------------
    for detail in _match_groups("RC-010", text, incentive_context):
        add("RC-010", detail)

    # --- RC-011 survey gate before review ------------------------------
    if aud_segment == "survey_pass_only":
        add("RC-011", "SURVEY_GATE_FIELD")
    for detail in _match_groups("RC-011", text, incentive_context):
        add("RC-011", detail)

    # --- RC-012 insider / family solicitation --------------------------
    if (ins_rel is not None and ins_rel not in ("customer", "unknown")
            and ins_disclosed is not True):
        add("RC-012", "INSIDER_UNDISCLOSED")
    for detail in _match_groups("RC-012", text, incentive_context):
        add("RC-012", detail)

    # --- disclosure badge (RC-003) & Korean disclosure (RC-013) --------
    if badge_included is True:
        badge_present = not (badge_text is not None and badge_text.strip() == "")
    elif badge_included is False:
        badge_present = False
    else:
        badge_present = bool(badge_text and badge_text.strip())

    badge_required = (mode != "none") or effective_text_incentive
    if mode != "none" and badge_required_declared is False:
        add("RC-003", "BADGE_REQUIRED_CANNOT_BE_DISABLED")
    if badge_required and not badge_present:
        add("RC-003", "BADGE_NOT_INCLUDED")
    badge_satisfied = (not badge_required) or badge_present

    kr_marker = any(marker in text for marker in _ECONOMIC_MARKERS_KO)
    if jurisdiction == "KR" and effective_incentive and not (badge_present or kr_marker):
        add("RC-013", "KR_ECONOMIC_DISCLOSURE_MISSING")

    # --- delivery rules (RC-014 quiet hours, RC-015 frequency cap) -----
    if send_minutes is not None:
        if quiet_start == quiet_end:
            in_quiet = False
        elif quiet_start > quiet_end:  # overnight window e.g. 20:00 -> 09:00
            in_quiet = send_minutes >= quiet_start or send_minutes < quiet_end
        else:
            in_quiet = quiet_start <= send_minutes < quiet_end
        if in_quiet:
            add("RC-014", "SEND_TIME_IN_QUIET_HOURS")

    if requests_30d is not None and requests_30d > _LIMITS["frequency_cap_per_30d"]:
        add("RC-015", "REQUESTS_30D_EXCEEDS_CAP")

    # --- RC-016 opt-out ------------------------------------------------
    if m_channel in ("email", "sms"):
        if opt_out_included is True:
            opt_out_ok = True
        elif opt_out_included is False:
            opt_out_ok = False
        else:
            opt_out_ok = any(rx.search(text) for rx in _OPT_OUT_RE[m_channel])
        if not opt_out_ok:
            add("RC-016", "OPT_OUT_MISSING")

    # --- unverified (honest unknowns) ----------------------------------
    unverified: list[dict] = []

    def add_uv(code: str, en: str, ko: str) -> None:
        unverified.append({"code": code, "en": en, "ko": ko})

    if mode == "thank_you_unconditional" and (all_buyers is None or unconditional is None):
        add_uv(
            "UNCONDITIONAL_TERMS_UNVERIFIED",
            "Confirm this thank-you coupon goes to all buyers with no review condition (all_buyers=true, unconditional=true).",
            "이 감사 쿠폰이 리뷰 조건 없이 모든 구매자에게 가는지 확인하세요(all_buyers=true, unconditional=true).",
        )
    if aud_segment == "unknown":
        add_uv(
            "AUDIENCE_UNKNOWN",
            "The audience segment is unknown — confirm the same request goes to all customers.",
            "대상 고객 구분이 unknown입니다. 모든 고객에게 같은 요청이 가는지 확인하세요.",
        )
    if ins_rel == "unknown":
        add_uv(
            "INSIDER_RELATIONSHIP_UNKNOWN",
            "The reviewer's relationship is unknown — confirm whether it is an owner, employee or relative and disclose it if so.",
            "후기 작성자의 관계가 unknown입니다. 사장·직원·친인척인지 확인하고 해당되면 고지하세요.",
        )
    if mode == "neutral_photo_reward" and condition not in (None, "photo"):
        add_uv(
            "PHOTO_CONDITION_MISMATCH",
            "neutral_photo_reward is configured without a photo condition — confirm one photo is required.",
            "neutral_photo_reward인데 condition이 photo가 아닙니다. 사진 1장이 조건인지 확인하세요.",
        )
    if mode == "neutral_store_discount" and condition not in (None, "review"):
        add_uv(
            "REVIEW_CONDITION_MISMATCH",
            "neutral_store_discount is configured without a review condition — confirm the reward is for a review submission.",
            "neutral_store_discount인데 condition이 review가 아닙니다. 후기 제출에 대한 보상인지 확인하세요.",
        )

    # --- ordering & verdict --------------------------------------------
    findings.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], f["id"], f["detail"]))

    has_block = any(f["severity"] == "block" for f in findings)
    has_warn = any(f["severity"] == "warn" for f in findings)

    if has_block:
        verdict = "block"
    elif has_warn:
        verdict = "needs_fix"
    elif unverified:
        verdict = "unverified"
    elif badge_required and badge_satisfied:
        verdict = "allow_with_disclosure"
    else:
        verdict = "allow"

    verdict_group = RULES["verdict_policy"]["verdict_group_map"][verdict]

    # --- badge texts ----------------------------------------------------
    pct_str = _fmt_pct(pct)
    required_badge_text = None
    request_footer_text = None
    if mode != "none":
        template = RULES["badge_templates"][mode]
        required_badge_text = {
            "en": template["en"].replace("{pct}", pct_str),
            "ko": template["ko"].replace("{pct}", pct_str),
        }
        request_footer_text = {
            "en": template.get("request_footer_en", template["en"]).replace("{pct}", pct_str),
            "ko": template.get("request_footer_ko", template["ko"]).replace("{pct}", pct_str),
        }

    # --- locked options -------------------------------------------------
    locked_options = [{"option": "incentive_given_sentiment", "reason": "16 CFR 465.4"}]
    if channel != "own_site":
        locked_options.append({
            "option": f"incentive_on_{channel}",
            "reason": RULES["platforms"][channel]["locked_reason"],
        })
    if channel == "yelp":
        locked_options.append({
            "option": "review_request_on_yelp",
            "reason": "Yelp Terms of Service — no review requests (S14, S15)",
        })
    if channel == "amazon":
        locked_options.append({
            "option": "amazon_auto_campaign",
            "reason": "Amazon review policy — the tool does not send Amazon campaigns (S16, S17, S18)",
        })

    # --- checks ---------------------------------------------------------
    failed_ids = {f["id"] for f in findings}
    checks = [
        {"code": name, "passed": not any(rid in failed_ids for rid in rule_ids)}
        for name, rule_ids in CHECK_MAP
    ]

    # --- safe rewrite ---------------------------------------------------
    safe_rewrite = None
    if findings:
        by_id: dict[str, dict] = {}
        for f in findings:
            by_id.setdefault(f["id"], f)
        primary = next((by_id[rid] for rid in SAFE_REWRITE_PRIORITY if rid in by_id), findings[0])
        primary_rule = _RULES_BY_ID[primary["id"]]
        safe_rewrite = {
            "based_on": primary["id"],
            "en": primary_rule["safe_replacement_en"].replace("{pct}", pct_str),
            "ko": primary_rule["safe_replacement_ko"].replace("{pct}", pct_str),
        }

    # --- warnings (info-level findings) ---------------------------------
    warnings = [
        {"id": f["id"], "code": f["code"], "detail": f["detail"]}
        for f in findings
        if f["severity"] == "info"
    ]

    text_bytes = text.encode("utf-8")
    input_summary = {
        "platform": channel,
        "target": target,
        "jurisdiction": jurisdiction,
        "locale": locale,
        "message_channel": m_channel,
        "incentive_mode": mode,
        "incentive_percent": pct_str if mode != "none" else None,
        "incentive_condition": condition,
        "matrix_decision": decision,
        "message_text_length": len(text),
        "message_text_sha256_prefix": hashlib.sha256(text_bytes).hexdigest()[:12],
    }

    receipt = {
        "status": "ok",
        "service_version": VERSION,
        "rules_version": RULES["rules_version"],
        "tool": TOOL_NAME,
        "verdict": verdict,
        "verdict_group": verdict_group,
        "compliant": verdict in ("allow", "allow_with_disclosure"),
        "input_summary": input_summary,
        "violations": findings,
        "warnings": warnings,
        "unverified": unverified,
        "required_badge_text": required_badge_text,
        "request_footer_text": request_footer_text,
        "badge_required": badge_required,
        "badge_included": badge_present,
        "badge_satisfied": badge_satisfied,
        "locked_options": locked_options,
        "checks": checks,
        "safe_rewrite": safe_rewrite,
        "legal_disclaimer": dict(RULES["disclaimer"]),
        "honest_limits": RULES["disclaimer"]["en"],
        "receipt_hash": "",
    }
    receipt["receipt_hash"] = _receipt_hash(receipt)
    return receipt


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def check_incentive_compliance(payload: dict) -> dict:
    """Compliance gate for review reward mode, wording and channel.

    Always returns a receipt dict (never raises for bad input; bad input yields
    {"status": "error", "error": {"code", "message", "field"}}).
    The input payload is never mutated.
    """
    try:
        norm = _validate_payload(payload)
    except RCInputError as exc:
        return _error_receipt(exc)
    return _evaluate(norm)


def check_incentive_compliance_json(payload_json: str, indent: int | None = 2) -> str:
    """JSON-in / JSON-out convenience wrapper (deterministic formatting)."""
    try:
        payload = json.loads(payload_json)
    except (TypeError, ValueError):
        receipt = _error_receipt(RCInputError("INVALID_JSON", "payload is not valid JSON", None))
        return json.dumps(receipt, ensure_ascii=False, indent=indent)
    return json.dumps(check_incentive_compliance(payload), ensure_ascii=False, indent=indent)


def get_rule(rule_id: str) -> dict | None:
    rule = _RULES_BY_ID.get(rule_id)
    return json.loads(json.dumps(rule)) if rule else None


def list_rule_ids() -> list[str]:
    return [r["id"] for r in RULES["rules"]]


def get_matrix() -> dict:
    return json.loads(json.dumps(RULES["incentive_matrix"]))


def get_template(mode: str) -> dict | None:
    template = RULES["badge_templates"].get(mode)
    return json.loads(json.dumps(template)) if template else None


def _main(argv: list[str]) -> int:
    if len(argv) > 1:
        with open(argv[1], "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    else:
        payload = json.load(sys.stdin)
    result = check_incentive_compliance(payload)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
