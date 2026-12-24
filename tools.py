#!/usr/bin/env python3
"""
tools.py — Review Collector MCP deterministic tools (Review Collector Guard, MCPlix edition).

Four deterministic tools, Python standard library only, zero network calls, zero LLM calls,
zero state:

  check_incentive_compliance   Wraps the Step-1 compliance engine (engine.py + RC-001..RC-016,
                               4-mode x 5-channel matrix, safe rewrite, required badge text).
  plan_review_sequence         Order/visit event -> legal multi-touch review request sequence:
                               delivery/service peak -> first request -> reminders -> stop rules,
                               with channel reward locks applied automatically (EN/KO).
  get_legal_templates          Industry (cafe / local_service / ecommerce / salon / digital)
                               x channel (own_site / google / yelp / amazon / shop_app)
                               x EN/KO copy-paste legal templates + required disclosure badge.
  score_send_timing            "Happy moment" send-time score: deterministic base delay table,
                               local 10:00-19:30 send window, quiet hours (default 20:00-09:00,
                               TCPA/UX) and the 30-day 4-message frequency cap.

Every receipt carries:
  status, tool, service, service_version, rules_version,
  legal_disclaimer {en, ko}, honest_limits {en, ko}, receipt_hash (sha256, deterministic).

Guarantees
  * Deterministic: the same arguments produce a byte-identical receipt (canonical sha256 in
    receipt_hash). No clock or random value enters a receipt.
  * Message text and intake URLs are never echoed back — only length + sha256 prefix.
  * Rule-based reference output only — not legal advice.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import engine as E

HERE = Path(__file__).resolve().parent
TEMPLATES_PATH = HERE / "data" / "legal_templates.json"

SERVICE_NAME = "review-collector"
SERVICE_VERSION = "1.0.0"
ENGINE_VERSION = E.VERSION
RULES_VERSION = E.RULES["rules_version"]

TOOL_CHECK = "check_incentive_compliance"
TOOL_PLAN = "plan_review_sequence"
TOOL_TEMPLATES = "get_legal_templates"
TOOL_TIMING = "score_send_timing"
TOOL_NAMES = [TOOL_CHECK, TOOL_PLAN, TOOL_TEMPLATES, TOOL_TIMING]

TEMPLATES_DATA = json.loads(TEMPLATES_PATH.read_text(encoding="utf-8"))
TEMPLATE_VERSION = TEMPLATES_DATA["template_version"]

LOCALES = ("en", "ko")
MAX_TEXT_FIELD_CHARS = 2000

# Deterministic timing constants (BLUEPRINT §3.1 / §3.2).
WINDOW_START_MIN = 10 * 60          # 10:00 local
WINDOW_END_MIN = 19 * 60 + 30       # 19:30 local (inclusive)
EVENING_START_MIN = 17 * 60         # 17:00 local
FREQUENCY_CAP_30D = int(E.RULES["limits"]["frequency_cap_per_30d"])  # 4
DEFAULT_PERCENT = int(E.RULES["limits"]["default_percent"])          # 10
MAX_INCENTIVE_PERCENT = int(E.RULES["limits"]["max_incentive_percent"])  # 50
MAX_PLAUSIBLE_PCT = 100             # percentage formatting ceiling for templates
DEFAULT_QUIET_START = E.RULES["limits"]["default_quiet_hours"]["start"]  # "20:00"
DEFAULT_QUIET_END = E.RULES["limits"]["default_quiet_hours"]["end"]      # "09:00"

REMINDER_OFFSETS_HOURS = (24, 72, 168)  # T+24h, T+72h, T+7d (BLUEPRINT §3.2)

EVENTS = (
    "order_paid",
    "order_fulfilled",
    "order_delivered",
    "visit_completed",
    "service_completed",
    "ticket_resolved",
)
TIMING_EVENTS = (
    "visit_completed",
    "order_delivered",
    "order_fulfilled",
    "service_completed",
    "ticket_resolved",
    "order_paid",
)
CATEGORIES = ("restaurant", "retail", "apparel", "beauty", "service", "home_services", "digital")
ORDER_STATES = ("delivered", "in_transit", "returned", "refund_pending", "dispute_open", "canceled")
INELIGIBLE_ORDER_STATES = ("returned", "refund_pending", "dispute_open", "canceled")
TIMING_CHANNELS = ("email", "sms", "qr")
MEDIUM_CHANNELS = ("email", "sms")
STOP_RULES = (
    "opt_out",
    "already_reviewed",
    "returned_refunded",
    "dispute_open",
    "order_canceled",
    "hard_bounce",
    "consent_revoked",
)

# Base first-request delay in minutes (BLUEPRINT §3.1: deterministic table).
EVENT_BASE_DELAY = {
    "order_paid": None,          # not a review moment -> hold
    "order_fulfilled": 60,       # +1h
    "order_delivered": 720,      # +12h
    "visit_completed": 120,      # +2h fallback (restaurant 45m below)
    "service_completed": 120,    # +2h
    "ticket_resolved": 1440,     # +24h
}
CATEGORY_DELAY_OVERRIDES = {
    ("visit_completed", "restaurant"): 45,    # +45 min
    ("order_delivered", "apparel"): 4320,     # +72h
    ("order_delivered", "beauty"): 2880,      # +48h
}

CATEGORY_ALIASES = {
    "restaurant": "restaurant", "cafe": "restaurant", "coffee": "restaurant",
    "food": "restaurant", "bistro": "restaurant", "dining": "restaurant",
    "retail": "retail", "ecommerce": "retail", "e-commerce": "retail",
    "shop": "retail", "store": "retail",
    "apparel": "apparel", "clothing": "apparel", "fashion": "apparel",
    "beauty": "beauty", "salon": "beauty", "hair": "beauty", "nails": "beauty", "spa": "beauty",
    "service": "service", "local_service": "service", "services": "service",
    "professional": "service",
    "home_services": "home_services", "home-service": "home_services", "home": "home_services",
    "contractor": "home_services", "handyman": "home_services",
    "digital": "digital", "software": "digital", "download": "digital",
    "ebook": "digital", "course": "digital",
}

INDUSTRY_ALIASES = {
    "cafe": "cafe", "restaurant": "cafe", "coffee": "cafe", "food": "cafe",
    "local_service": "local_service", "local-service": "local_service", "service": "local_service",
    "home_services": "local_service", "home-services": "local_service",
    "contractor": "local_service", "trade": "local_service",
    "ecommerce": "ecommerce", "e-commerce": "ecommerce", "retail": "ecommerce",
    "shop": "ecommerce", "online_store": "ecommerce",
    "salon": "salon", "beauty": "salon", "hair": "salon", "nails": "salon", "spa": "salon",
    "digital": "digital", "software": "digital", "download": "digital",
    "course": "digital", "ebook": "digital",
}


def _build_alias_map(section: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for canonical, spec in section.items():
        out[canonical.lower()] = canonical
        for alias in spec.get("aliases", []):
            out[str(alias).lower()] = canonical
    return out


CHANNEL_ALIASES = _build_alias_map(E.RULES["platforms"])
MODE_ALIASES = _build_alias_map(E.RULES["incentive_modes"])
CHANNELS = tuple(E.RULES["platforms"].keys())
MODES = tuple(E.RULES["incentive_modes"].keys())
BADGE_TEMPLATES = E.RULES["badge_templates"]

EVENT_LABELS = {
    "visit_completed": ("visit", "방문"),
    "order_delivered": ("delivery", "배송 완료"),
    "order_fulfilled": ("fulfillment", "처리 완료"),
    "service_completed": ("service visit", "서비스 완료"),
    "ticket_resolved": ("resolved ticket", "문의 해결"),
    "order_paid": ("paid order", "주문 결제"),
}
EVENT_LABELS_FULL = {
    "visit_completed": ("Visit completed", "방문 완료"),
    "order_delivered": ("Order delivered", "배송 완료"),
    "order_fulfilled": ("Order fulfilled", "처리 완료"),
    "service_completed": ("Service completed", "서비스 완료"),
    "ticket_resolved": ("Ticket resolved", "문의 해결"),
    "order_paid": ("Order paid", "주문 결제"),
}
CATEGORY_LABELS = {
    "restaurant": ("Restaurant/cafe", "식당·카페"),
    "retail": ("Retail", "리테일"),
    "apparel": ("Apparel", "의류"),
    "beauty": ("Beauty/salon", "뷰티·살롱"),
    "service": ("Service", "서비스"),
    "home_services": ("Home services", "홈서비스"),
    "digital": ("Digital", "디지털"),
}

HONEST_LIMITS = {
    TOOL_CHECK: {
        "en": (
            "Rule-based flags on the platform, incentive, wording and channel you supply — not legal advice "
            "and not a platform ruling. Missing facts (audience, all_buyers, insider relationship) stay "
            "'unverified' instead of being assumed. Check current FTC/state law and platform policies before sending."
        ),
        "ko": (
            "입력한 플랫폼·보상·문구·채널에 대한 규칙 기반 판정일 뿐 법률 자문이나 플랫폼의 공식 판정이 아닙니다. "
            "확인되지 않은 사실(대상 고객, 전 구매자 여부, 관계)은 추정하지 않고 unverified로 남깁니다. "
            "발송 전 최신 FTC·주 법령과 플랫폼 정책을 확인하세요."
        ),
    },
    TOOL_PLAN: {
        "en": (
            "Deterministic schedule computed from the event time, timezone, category and channel rules you supply — "
            "not legal advice. The plan assumes consent flags are accurate and that no stop condition has occurred "
            "(opt-out, refund, dispute, already reviewed). Re-check state before every send; actual email/SMS "
            "delivery, opt-out handling and platform compliance stay with your system."
        ),
        "ko": (
            "입력한 이벤트 시각·타임존·업종·채널 규칙으로 계산한 결정적 일정일 뿐 법률 자문이 아닙니다. "
            "동의 플래그가 정확하고 중단 사유(수신거부·환불·분쟁·이미 작성)가 없다고 가정합니다. "
            "실제 발송 전 상태를 다시 확인하세요. 이메일·문자 발송, 수신거부 처리, 플랫폼 준수는 이용하는 시스템의 몫입니다."
        ),
    },
    TOOL_TEMPLATES: {
        "en": (
            "Reference copy templates generated by deterministic rules — not legal advice. Placeholders such as "
            "{first_name} and {store} must be filled by your system; the message text you actually send should be run "
            "through check_incentive_compliance before sending. Platform policies and FTC/state guidance change — "
            "verify the current terms."
        ),
        "ko": (
            "규칙으로 생성한 참고 문구 템플릿일 뿐 법률 자문이 아닙니다. {first_name}, {store} 같은 자리표시자는 "
            "이용하는 시스템이 채워야 하며, 실제로 보낼 문구는 발송 전 check_incentive_compliance로 검사하세요. "
            "플랫폼 정책과 FTC·주 지침은 바뀔 수 있으니 최신 내용을 확인하세요."
        ),
    },
    TOOL_TIMING: {
        "en": (
            "Rule-based timing score from the event time, timezone, quiet hours and frequency cap you supply — "
            "not legal advice and not a delivery guarantee. TCPA/SMS consent must be obtained separately; quiet hours "
            "reduce friction and legal risk but do not replace local law."
        ),
        "ko": (
            "입력한 이벤트 시각·타임존·조용한 시간·빈도 상한으로 계산한 규칙 기반 점수일 뿐 법률 자문도, "
            "발송 보장도 아닙니다. TCPA·문자 수신 동의는 별도로 받아야 하며, 조용한 시간 준수는 마찰과 "
            "법적 위험을 줄이는 장치일 뿐 현지 법령을 대신하지 않습니다."
        ),
    },
    "_generic": {
        "en": "Rule-based reference output only — not legal advice. Verify current law and platform policy.",
        "ko": "규칙 기반 참고 출력일 뿐 법률 자문이 아닙니다. 최신 법령과 플랫폼 정책을 확인하세요.",
    },
}

REASON_MESSAGES = {
    "YELP_REQUEST_PROHIBITED": {
        "en": "Yelp prohibits asking customers for reviews (including review links by email or text). Read and reply to reviews only.",
        "ko": "Yelp는 고객에게 리뷰를 요청하는 것 자체(이메일·문자 링크 포함)를 금지합니다. 자발적 리뷰를 읽고 답글만 다세요.",
    },
    "AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED": {
        "en": "This tool does not send Amazon review campaigns. Use Amazon Seller Central's own Request a Review button with no incentives.",
        "ko": "이 도구는 Amazon 리뷰 캠페인을 보내지 않습니다. Amazon Seller Central의 자체 리뷰 요청 버튼을 보상 없이 사용하세요.",
    },
    "ORDER_STATE_RETURNED": {
        "en": "The order was returned — stop the review sequence.",
        "ko": "반품된 주문입니다 — 리뷰 시퀀스를 중단하세요.",
    },
    "ORDER_STATE_REFUND_PENDING": {
        "en": "A refund is pending — stop the review sequence.",
        "ko": "환불이 진행 중입니다 — 리뷰 시퀀스를 중단하세요.",
    },
    "ORDER_STATE_DISPUTE_OPEN": {
        "en": "A dispute is open — stop the review sequence and route to customer service.",
        "ko": "분쟁이 열려 있습니다 — 리뷰 시퀀스를 멈추고 고객 응대로 보내세요.",
    },
    "ORDER_STATE_CANCELED": {
        "en": "The order was canceled — stop the review sequence.",
        "ko": "취소된 주문입니다 — 리뷰 시퀀스를 중단하세요.",
    },
    "ORDER_NOT_DELIVERED_YET": {
        "en": "The order is still in transit — wait until it is delivered before the review request.",
        "ko": "주문이 아직 배송 중입니다 — 배송 완료 후에 리뷰를 요청하세요.",
    },
    "ALREADY_REVIEWED": {
        "en": "The customer already left a review — no request or reminder needed.",
        "ko": "고객이 이미 후기를 작성했습니다 — 요청이나 리마인더가 필요 없습니다.",
    },
    "CUSTOMER_OPTED_OUT": {
        "en": "The customer opted out — do not send any review-related message.",
        "ko": "고객이 수신거부했습니다 — 리뷰 관련 메시지를 보내지 마세요.",
    },
    "NO_CONTACT_CONSENT": {
        "en": "No usable contact channel: email requires transactional consent, SMS requires explicit SMS consent plus phone.",
        "ko": "연락 가능한 채널이 없습니다: 이메일은 거래성 동의가, 문자는 명시적 문자 수신 동의와 전화번호가 필요합니다.",
    },
    "ORDER_PAID_NOT_A_REVIEW_MOMENT": {
        "en": "order_paid is not a happy moment — wait for order_fulfilled or order_delivered and plan the request then.",
        "ko": "order_paid는 만족 피크가 아닙니다 — order_fulfilled 또는 order_delivered 이후에 다시 계획하세요.",
    },
    "FREQUENCY_CAP_REACHED": {
        "en": "4 review-related messages already went to this customer in the last 30 days (cap 4) — wait before the next request.",
        "ko": "최근 30일 동안 리뷰 관련 메시지가 이미 4건(상한 4건) 나갔습니다 — 다음 요청은 잠시 후에 하세요.",
    },
    "NO_REVIEW_REQUEST_FOR_CHANNEL": {
        "en": "This channel does not allow tool-sent review requests — use the channel's own tools or listen-only mode.",
        "ko": "이 채널은 도구가 보내는 리뷰 요청을 허용하지 않습니다 — 채널 자체 기능이나 듣기 전용으로 활용하세요.",
    },
}

WARNING_MESSAGES = {
    "CUSTOMER_DEFAULTS_ASSUMED": {
        "en": "customer was not supplied — assumed email is available with transactional consent (pass customer flags to override).",
        "ko": "customer가 없어 이메일 주소와 거래성 동의가 있다고 가정했습니다(플래그를 넘기면 바뀝니다).",
    },
    "INCENTIVE_LOCKED": {
        "en": "The requested incentive is locked on this channel — the sequence uses neutral, no-incentive wording instead.",
        "ko": "이 채널에서는 요청한 보상이 자동 잠금됩니다 — 보상 없는 중립 문구로 시퀀스를 구성했습니다.",
    },
    "SEPARATE_THANK_YOU": {
        "en": "thank_you_unconditional is allowed only as a separate thank-you message with no review mention — never in the review request.",
        "ko": "무조건부 감사 쿠폰은 리뷰 언급 없는 별도 감사 메시지로만 보낼 수 있습니다 — 리뷰 요청과 합치지 마세요.",
    },
    "FREQUENCY_CAP_TRIMMED": {
        "en": "Reminders were trimmed so the total stays within the 30-day cap of 4 review-related messages.",
        "ko": "30일 상한 4건을 넘지 않도록 리마인더 수를 줄였습니다.",
    },
    "SMS_OPT_OUT_REQUIRED": {
        "en": "SMS requires explicit consent and an opt-out line ('Reply STOP') in every message (TCPA).",
        "ko": "문자는 명시적 동의와 모든 메시지에 수신거부('STOP 회신') 문구가 필요합니다(TCPA).",
    },
    "EMAIL_OPT_OUT_REQUIRED": {
        "en": "Include an unsubscribe link in every email (CAN-SPAM).",
        "ko": "모든 이메일에 수신거부 링크를 넣으세요(CAN-SPAM).",
    },
    "PRIOR_OPENS_HIGH": {
        "en": "The customer opened previous requests 3+ times without reviewing — the score is reduced; consider stopping.",
        "ko": "고객이 이전 요청을 3회 이상 열어봤지만 후기를 쓰지 않았습니다 — 점수를 낮췄으니 중단을 고려하세요.",
    },
    "PRIOR_OPENS_NOTED": {
        "en": "The customer opened a previous request without reviewing — the score is slightly reduced.",
        "ko": "고객이 이전 요청을 열어봤지만 후기를 쓰지 않았습니다 — 점수를 약간 낮췄습니다.",
    },
    "QR_NO_SEND_TIME_CONSTRAINT": {
        "en": "QR is an offline card — quiet hours and send window do not apply; print it for the counter or receipt.",
        "ko": "QR은 오프라인 카드라 조용한 시간·발송 창이 적용되지 않습니다 — 카운터나 영수증에 인쇄하세요.",
    },
    "SMS_REQUIRES_CONSENT": {
        "en": "SMS requires prior express consent and opt-out wording (TCPA).",
        "ko": "문자는 사전 명시적 동의와 수신거부 문구가 필요합니다(TCPA).",
    },
}


class RCError(ValueError):
    """Structured caller error -> receipt status='error'."""

    def __init__(self, code: str, message: str, field: str | None = None, details: dict | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field
        self.details = details


# --------------------------------------------------------------------------- #
# Receipt envelope & hashing
# --------------------------------------------------------------------------- #

def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_receipt_hash(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _base_receipt(tool: str) -> dict:
    return {
        "status": "ok",
        "tool": tool,
        "service": SERVICE_NAME,
        "service_version": SERVICE_VERSION,
        "rules_version": RULES_VERSION,
        "legal_disclaimer": {
            "en": E.RULES["disclaimer"]["en"],
            "ko": E.RULES["disclaimer"]["ko"],
        },
        "honest_limits": dict(HONEST_LIMITS.get(tool, HONEST_LIMITS["_generic"])),
    }


def finalize_receipt(receipt: dict) -> dict:
    receipt["receipt_hash"] = compute_receipt_hash(receipt)
    return receipt


def error_receipt(tool: str, err: RCError) -> dict:
    r = _base_receipt(tool if tool in TOOL_NAMES else TOOL_CHECK if tool is None else tool)
    r["status"] = "error"
    e: dict[str, Any] = {"code": err.code, "message": err.message}
    if err.field is not None:
        e["field"] = err.field
    if err.details is not None:
        e["details"] = err.details
    r["error"] = e
    return finalize_receipt(r)


# --------------------------------------------------------------------------- #
# Small validators
# --------------------------------------------------------------------------- #

def _require(args: dict, key: str) -> Any:
    if key not in args or args[key] is None:
        raise RCError("missing_field", f"{key} is required.", key)
    return args[key]


def _opt_bool(value: Any, field: str, default: bool | None = None) -> bool | None:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise RCError("invalid_type", f"{field} must be a boolean.", field)


def _opt_int(value: Any, field: str, *, default: int | None = None,
             lo: int | None = None, hi: int | None = None) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise RCError("invalid_type", f"{field} must be an integer.", field)
    if (lo is not None and value < lo) or (hi is not None and value > hi):
        raise RCError("value_out_of_range", f"{field} must be between {lo} and {hi}.", field)
    return value


def _opt_decimal(value: Any, field: str, *, default: Decimal | None = None,
                 lo: Decimal | None = None, hi: Decimal | None = None) -> Decimal | None:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise RCError("invalid_type", f"{field} must be a number.", field)
    try:
        dec = Decimal(str(value).strip()) if isinstance(value, str) else Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise RCError("invalid_type", f"{field} must be a number.", field) from None
    if not dec.is_finite():
        raise RCError("invalid_type", f"{field} must be a finite number.", field)
    if (lo is not None and dec < lo) or (hi is not None and dec > hi):
        raise RCError("value_out_of_range", f"{field} must be between {lo} and {hi}.", field)
    return dec


def _fmt_pct(pct: Decimal | None) -> str:
    if pct is None:
        return str(DEFAULT_PERCENT)
    if pct == pct.to_integral_value():
        return str(int(pct))
    return format(pct.normalize(), "f")


def _locale(args: dict) -> str:
    raw = args.get("locale", args.get("lang", "en"))
    if raw is None:
        raw = "en"
    if not isinstance(raw, str) or raw.strip().lower() not in LOCALES:
        raise RCError("invalid_locale", "locale must be 'en' or 'ko'.", "locale")
    return raw.strip().lower()


def _norm_alias(value: Any, aliases: dict[str, str], field: str, code: str, allowed: tuple[str, ...]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RCError("invalid_type", f"{field} must be a string.", field)
    key = value.strip().lower()
    if key not in aliases:
        raise RCError(code, f"Unsupported value for {field}: {value!r}. Allowed: {', '.join(allowed)}.", field)
    return aliases[key]


def _parse_iso_aware(value: Any, field: str = "occurred_at") -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise RCError("missing_field", f"{field} is required (ISO-8601 with a UTC offset).", field)
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        raise RCError(
            "invalid_datetime",
            f"{field} must be ISO-8601 with a UTC offset, e.g. 2026-12-23T16:45:00-10:00.",
            field,
        ) from None
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise RCError(
            "invalid_datetime",
            f"{field} must include a UTC offset (e.g. -10:00 or Z); naive datetimes are rejected.",
            field,
        )
    return dt.replace(second=0, microsecond=0)


def _parse_tz(value: Any, field: str = "timezone") -> tuple[ZoneInfo, str]:
    if not isinstance(value, str) or not value.strip():
        raise RCError("missing_field", "timezone is required (IANA name, e.g. Pacific/Honolulu).", field)
    name = value.strip()
    try:
        return ZoneInfo(name), name
    except (ZoneInfoNotFoundError, ValueError):
        raise RCError("invalid_timezone", f"Unknown IANA timezone: {name!r}.", field) from None


TIME_RE = re.compile(r"^(?:[01]?\d|2[0-3]):([0-5]\d)$")


def _parse_hhmm(value: Any, field: str) -> int:
    if not isinstance(value, str) or not TIME_RE.match(value.strip()):
        raise RCError("invalid_time", f"{field} must be 'HH:MM' (24-hour), e.g. '20:00'.", field)
    s = value.strip()
    h, m = s.split(":")
    return int(h) * 60 + int(m)


def _fmt_hhmm(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def _parse_quiet_hours(args: dict) -> tuple[int, int]:
    qs = _parse_hhmm(DEFAULT_QUIET_START, "quiet_hours.start")
    qe = _parse_hhmm(DEFAULT_QUIET_END, "quiet_hours.end")
    qh = args.get("quiet_hours")
    if qh is None:
        return qs, qe
    if not isinstance(qh, dict):
        raise RCError("invalid_type", "quiet_hours must be an object {start, end}.", "quiet_hours")
    if qh.get("start") is not None:
        qs = _parse_hhmm(qh.get("start"), "quiet_hours.start")
    if qh.get("end") is not None:
        qe = _parse_hhmm(qh.get("end"), "quiet_hours.end")
    return qs, qe


def _hash_prefix(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


# --------------------------------------------------------------------------- #
# Time window / quiet hours helpers
# --------------------------------------------------------------------------- #

def _minute_of_day(dt: datetime) -> int:
    return dt.hour * 60 + dt.minute


def _in_quiet(dt: datetime, qs: int, qe: int) -> bool:
    m = _minute_of_day(dt)
    if qs == qe:
        return False
    if qs > qe:  # overnight quiet window, e.g. 20:00 -> 09:00
        return m >= qs or m < qe
    return qs <= m < qe


def _in_window(dt: datetime) -> bool:
    m = _minute_of_day(dt)
    return WINDOW_START_MIN <= m <= WINDOW_END_MIN


def _next_window_start(dt: datetime, qs: int, qe: int, tz: ZoneInfo) -> datetime:
    same_day = datetime(dt.year, dt.month, dt.day, WINDOW_START_MIN // 60, WINDOW_START_MIN % 60,
                        tzinfo=tz)
    if same_day > dt:
        cand = same_day
    else:
        nxt = dt + timedelta(days=1)
        cand = datetime(nxt.year, nxt.month, nxt.day, WINDOW_START_MIN // 60, WINDOW_START_MIN % 60,
                        tzinfo=tz)
    if _in_quiet(cand, qs, qe):
        if qs < qe and WINDOW_START_MIN < qe <= WINDOW_END_MIN:
            cand = datetime(cand.year, cand.month, cand.day, qe // 60, qe % 60, tzinfo=tz)
        else:
            # A custom quiet window still covers the window start -> try one more day.
            nxt2 = cand + timedelta(days=1)
            cand = datetime(nxt2.year, nxt2.month, nxt2.day, WINDOW_START_MIN // 60,
                            WINDOW_START_MIN % 60, tzinfo=tz)
    return cand


def adjust_send_time(local_dt: datetime, qs: int, qe: int, tz: ZoneInfo) -> tuple[datetime, bool, str | None]:
    """Return (adjusted_dt, shifted, shift_reason).

    If local_dt is inside 10:00-19:30 and outside quiet hours it is returned unchanged.
    Otherwise it moves to the next day's local 10:00 window start (pushed past quiet hours).
    """
    if _in_window(local_dt) and not _in_quiet(local_dt, qs, qe):
        return local_dt, False, None
    was_quiet = _in_quiet(local_dt, qs, qe)
    adjusted = _next_window_start(local_dt, qs, qe, tz)
    return adjusted, True, ("QUIET_HOURS" if was_quiet else "OUTSIDE_WINDOW")


def base_delay_minutes(event: str, category: str) -> int | None:
    key = (event, category)
    if key in CATEGORY_DELAY_OVERRIDES:
        return CATEGORY_DELAY_OVERRIDES[key]
    return EVENT_BASE_DELAY.get(event)


def _delay_code(minutes: int) -> str:
    if minutes % 60 == 0:
        return f"BASE_DELAY_{minutes // 60}H"
    return f"BASE_DELAY_{minutes}M"


def _delay_text(minutes: int, locale: str) -> str:
    if minutes % 60 == 0:
        h = minutes // 60
        return f"{h} h" if locale == "en" else f"{h}시간"
    return f"{minutes} min" if locale == "en" else f"{minutes}분"


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# Shared timing score (used by score_send_timing and plan_review_sequence)
# --------------------------------------------------------------------------- #

def _score_timing(event: str, occurred_local: datetime, tz: ZoneInfo, tz_name: str, category: str,
                  channel: str, qs: int, qe: int, prior_opens: int,
                  request_count_30d: int, locale: str) -> dict:
    reasons: list[str] = []
    warnings: list[dict] = []
    delay = base_delay_minutes(event, category)
    hold: dict | None = None

    frequency = {
        "request_count_30d": request_count_30d,
        "cap": FREQUENCY_CAP_30D,
        "remaining": max(0, FREQUENCY_CAP_30D - request_count_30d),
        "exceeded": request_count_30d >= FREQUENCY_CAP_30D,
    }

    raw_local: datetime | None = None
    best_local: datetime | None = None
    shifted = False
    shift_reason: str | None = None
    evening = False

    if delay is None:
        hold = {"code": "ORDER_PAID_NOT_A_REVIEW_MOMENT",
                "en": REASON_MESSAGES["ORDER_PAID_NOT_A_REVIEW_MOMENT"]["en"],
                "ko": REASON_MESSAGES["ORDER_PAID_NOT_A_REVIEW_MOMENT"]["ko"]}
        reasons.append("ORDER_PAID_NOT_A_REVIEW_MOMENT")
    elif request_count_30d >= FREQUENCY_CAP_30D:
        hold = {"code": "FREQUENCY_CAP_REACHED",
                "en": REASON_MESSAGES["FREQUENCY_CAP_REACHED"]["en"],
                "ko": REASON_MESSAGES["FREQUENCY_CAP_REACHED"]["ko"]}
        reasons.append("FREQUENCY_CAP_REACHED")

    if delay is not None:
        raw_local = occurred_local + timedelta(minutes=delay)
        if channel == "qr":
            best_local = raw_local
            shifted = False
            shift_reason = None
        else:
            best_local, shifted, shift_reason = adjust_send_time(raw_local, qs, qe, tz)

    if hold is not None:
        score = 20
        band = "hold"
        if delay is not None:
            reasons.append(_delay_code(delay))
    else:
        score = 55
        reasons.append(_delay_code(delay))
        if channel == "qr":
            score += 30
            reasons.append("QR_NO_SEND_TIME_CONSTRAINT")
            warnings.append({"code": "QR_NO_SEND_TIME_CONSTRAINT",
                             "en": WARNING_MESSAGES["QR_NO_SEND_TIME_CONSTRAINT"]["en"],
                             "ko": WARNING_MESSAGES["QR_NO_SEND_TIME_CONSTRAINT"]["ko"]})
        else:
            if not shifted:
                score += 25
                reasons.append("WITHIN_SEND_WINDOW")
                if EVENING_START_MIN <= _minute_of_day(best_local) <= WINDOW_END_MIN:
                    evening = True
                    score += 8
                    reasons.append("WITHIN_EVENING_WINDOW")
            else:
                score += 10
                if shift_reason == "QUIET_HOURS":
                    reasons.append("SHIFTED_OUT_OF_QUIET_HOURS")
                else:
                    reasons.append("SHIFTED_TO_NEXT_WINDOW")
        if request_count_30d >= FREQUENCY_CAP_30D - 1:
            reasons.append("FREQUENCY_CAP_NEAR")
        else:
            score += 6
            reasons.append("NO_FREQUENCY_CAP")
        if prior_opens >= 3:
            score -= 10
            reasons.append("PRIOR_OPENS_HIGH")
            warnings.append({"code": "PRIOR_OPENS_HIGH",
                             "en": WARNING_MESSAGES["PRIOR_OPENS_HIGH"]["en"],
                             "ko": WARNING_MESSAGES["PRIOR_OPENS_HIGH"]["ko"]})
        elif prior_opens >= 1:
            score -= 3
            reasons.append("PRIOR_OPENS_NOTED")
            warnings.append({"code": "PRIOR_OPENS_NOTED",
                             "en": WARNING_MESSAGES["PRIOR_OPENS_NOTED"]["en"],
                             "ko": WARNING_MESSAGES["PRIOR_OPENS_NOTED"]["ko"]})
        if channel == "sms":
            warnings.append({"code": "SMS_REQUIRES_CONSENT",
                             "en": WARNING_MESSAGES["SMS_REQUIRES_CONSENT"]["en"],
                             "ko": WARNING_MESSAGES["SMS_REQUIRES_CONSENT"]["ko"]})
        score = max(0, min(100, score))
        if score >= 85:
            band = "hot"
        elif score >= 60:
            band = "good"
        elif score >= 35:
            band = "wait"
        else:
            band = "hold"

    best_iso = _iso(best_local) if best_local is not None else None
    candidates: list[str] = []
    if best_local is not None:
        fb = datetime(best_local.year, best_local.month, best_local.day,
                      WINDOW_START_MIN // 60, WINDOW_START_MIN % 60, tzinfo=tz) + timedelta(days=1)
        candidates = [best_iso, _iso(fb)]

    raw_in_quiet = bool(raw_local is not None and channel != "qr" and _in_quiet(raw_local, qs, qe))
    best_in_quiet = bool(best_local is not None and channel != "qr" and _in_quiet(best_local, qs, qe))

    checks = [
        {"code": "QUIET_HOURS_OK", "passed": (not best_in_quiet)},
        {"code": "SEND_WINDOW_OK", "passed": bool(best_local is None or channel == "qr" or _in_window(best_local))},
        {"code": "FREQUENCY_CAP_OK", "passed": request_count_30d < FREQUENCY_CAP_30D},
        {"code": "PRIOR_OPENS_OK", "passed": prior_opens < 3},
    ]

    quiet = {
        "start": _fmt_hhmm(qs),
        "end": _fmt_hhmm(qe),
        "applies": channel != "qr",
        "raw_in_quiet_hours": raw_in_quiet,
        "best_in_quiet_hours": best_in_quiet,
    }

    best_display = (f"{best_local.strftime('%Y-%m-%d %H:%M')} ({tz_name})"
                    if best_local is not None else None)
    cat_en, cat_ko = CATEGORY_LABELS[category]
    ev_en, ev_ko = EVENT_LABELS[event]

    if hold is not None:
        if hold["code"] == "ORDER_PAID_NOT_A_REVIEW_MOMENT":
            explain = (
                "Hold: order_paid is not a happy moment — plan the request after order_fulfilled or order_delivered."
                if locale == "en" else
                "보류: order_paid는 만족 피크가 아닙니다 — order_fulfilled 또는 order_delivered 이후에 요청을 계획하세요."
            )
        else:
            explain = (
                f"Hold: {request_count_30d} review-related messages already went out in the last 30 days (cap {FREQUENCY_CAP_30D}). "
                "Wait before the next request."
                if locale == "en" else
                f"보류: 최근 30일 동안 리뷰 관련 메시지가 이미 {request_count_30d}건 나갔습니다(상한 {FREQUENCY_CAP_30D}건). 다음 요청은 잠시 후에 하세요."
            )
    elif channel == "qr":
        explain = (
            f"{cat_en}: {_delay_text(delay, 'en')} after {ev_en} → QR card ready {best_display}; no send-time restriction."
            if locale == "en" else
            f"{cat_ko}: {ev_ko} 후 {_delay_text(delay, 'ko')} → QR 카드 {best_display} 준비 완료. 발송 시간 제약 없음."
        )
    elif not shifted:
        explain = (
            f"{cat_en}: {_delay_text(delay, 'en')} after {ev_en} → {best_display} is inside the local 10:00–19:30 window"
            + (" (evening peak)" if evening else "") + "."
            if locale == "en" else
            f"{cat_ko}: {ev_ko} 후 {_delay_text(delay, 'ko')} → {best_display}은 로컬 10:00~19:30 창 안"
            + ("(저녁 피크)" if evening else "") + "입니다."
        )
    else:
        why_en = "fell in quiet hours" if shift_reason == "QUIET_HOURS" else "fell outside the send window"
        why_ko = "조용한 시간에 걸려" if shift_reason == "QUIET_HOURS" else "발송 창 밖이라"
        explain = (
            f"{cat_en}: {_delay_text(delay, 'en')} after {ev_en} {why_en} → moved to the next local 10:00 window ({best_display})."
            if locale == "en" else
            f"{cat_ko}: {ev_ko} 후 {_delay_text(delay, 'ko')}이 {why_ko} 다음 로컬 10:00 창({best_display})으로 옮겼습니다."
        )

    return {
        "event": event,
        "category": category,
        "channel": channel,
        "timezone": tz_name,
        "locale": locale,
        "occurred_at_local": _iso(occurred_local),
        "base_delay_minutes": delay,
        "raw_send_at": _iso(raw_local) if raw_local is not None else None,
        "best_send_at": best_iso,
        "candidates": candidates,
        "score": score,
        "band": band,
        "reason_codes": reasons,
        "hold": hold,
        "explain": explain,
        "checks": checks,
        "quiet_hours": quiet,
        "frequency": frequency,
        "warnings": warnings,
    }


def _timing_inputs(args: dict, *, require_category: bool) -> dict:
    event_raw = _require(args, "event")
    if not isinstance(event_raw, str) or event_raw.strip().lower() not in EVENTS:
        raise RCError("invalid_event", f"Unsupported event: {event_raw!r}. Allowed: {', '.join(EVENTS)}.", "event")
    event = event_raw.strip().lower()
    occurred = _parse_iso_aware(_require(args, "occurred_at"), "occurred_at")
    tz, tz_name = _parse_tz(_require(args, "timezone"), "timezone")
    occurred_local = occurred.astimezone(tz)
    if args.get("category") is None:
        if require_category:
            raise RCError("missing_field", "category is required.", "category")
        default_cat = {"visit_completed": "restaurant", "service_completed": "service",
                       "ticket_resolved": "service"}.get(event, "retail")
        category = default_cat
    else:
        category = _norm_alias(args.get("category"), CATEGORY_ALIASES, "category",
                               "invalid_category", CATEGORIES)
    channel_raw = args.get("channel", "email")
    if channel_raw is None:
        channel_raw = "email"
    if not isinstance(channel_raw, str) or channel_raw.strip().lower() not in TIMING_CHANNELS:
        raise RCError("invalid_channel", "channel must be email, sms or qr.", "channel")
    channel = channel_raw.strip().lower()
    qs, qe = _parse_quiet_hours(args)
    prior_opens = _opt_int(args.get("prior_opens"), "prior_opens", default=0, lo=0, hi=1000)
    request_count = _opt_int(args.get("request_count_30d"), "request_count_30d", default=0, lo=0, hi=1000)
    locale = _locale(args)
    return {
        "event": event, "occurred_local": occurred_local, "tz": tz, "tz_name": tz_name,
        "category": category, "channel": channel, "qs": qs, "qe": qe,
        "prior_opens": prior_opens, "request_count_30d": request_count, "locale": locale,
    }


def tool_score_send_timing(args: dict) -> dict:
    p = _timing_inputs(args, require_category=True)
    timing = _score_timing(
        p["event"], p["occurred_local"], p["tz"], p["tz_name"], p["category"], p["channel"],
        p["qs"], p["qe"], p["prior_opens"], p["request_count_30d"], p["locale"],
    )
    r = _base_receipt(TOOL_TIMING)
    r.update(timing)
    return finalize_receipt(r)


# --------------------------------------------------------------------------- #
# Tool 1: check_incentive_compliance (wraps engine.py)
# --------------------------------------------------------------------------- #

def tool_check_incentive_compliance(args: dict) -> dict:
    if not isinstance(args, dict) or not args:
        raise RCError("missing_field", "platform, target, incentive and message are required.")
    engine_receipt = E.check_incentive_compliance(args)
    if engine_receipt.get("status") == "error":
        err = engine_receipt.get("error") or {}
        engine_code = err.get("code")
        code = str(engine_code or "invalid_payload").lower()
        details = {"engine_code": engine_code} if engine_code else None
        raise RCError(code, str(err.get("message") or "invalid input"), err.get("field"), details=details)

    r = _base_receipt(TOOL_CHECK)
    skip = {"status", "tool", "service_version", "rules_version", "legal_disclaimer",
            "honest_limits", "receipt_hash"}
    for k, v in engine_receipt.items():
        if k not in skip:
            r[k] = v
    # Localized one-line summary (added on top of the engine receipt).
    locale = (engine_receipt.get("input_summary") or {}).get("locale", "en")
    verdict = engine_receipt.get("verdict")
    active = [v for v in engine_receipt.get("violations", []) if v.get("severity") in ("block", "warn")]
    ids = ", ".join(sorted({v["id"] for v in active}))
    if locale == "ko":
        if verdict in ("allow", "allow_with_disclosure"):
            r["summary"] = f"{verdict} — 위반 없음" + (" · 대가 고지 배지 포함" if verdict == "allow_with_disclosure" else "")
        else:
            r["summary"] = f"{verdict} — {len(active)}건 적발" + (f" ({ids})" if ids else "")
    else:
        if verdict in ("allow", "allow_with_disclosure"):
            r["summary"] = f"{verdict} — no violations" + (" · disclosure badge included" if verdict == "allow_with_disclosure" else "")
        else:
            r["summary"] = f"{verdict} — {len(active)} finding(s)" + (f" ({ids})" if ids else "")
    return finalize_receipt(r)


# --------------------------------------------------------------------------- #
# Tool 2: plan_review_sequence
# --------------------------------------------------------------------------- #

def _channel_policy(channel: str, requested_mode: str) -> dict:
    """Channel reward lock + track naming (BLUEPRINT §4.2 / §5.2.1)."""
    if channel == "own_site":
        if requested_mode in ("neutral_store_discount", "neutral_photo_reward"):
            return {"track": "own_store_incentivized", "effective": requested_mode,
                    "locked": [], "review_request_allowed": True,
                    "separate_thank_you": False}
        return {"track": "own_store_neutral", "effective": "none", "locked": [],
                "review_request_allowed": True,
                "separate_thank_you": requested_mode == "thank_you_unconditional"}
    if channel == "google":
        locked = ["PLATFORM_PROHIBITS_INCENTIVE"] if requested_mode != "none" else []
        return {"track": "google_neutral", "effective": "none", "locked": locked,
                "review_request_allowed": True,
                "separate_thank_you": requested_mode == "thank_you_unconditional"}
    if channel == "shop_app":
        locked = ["SHOP_APP_INCENTIVE_PROHIBITED"] if requested_mode != "none" else []
        return {"track": "shop_app_neutral", "effective": "none", "locked": locked,
                "review_request_allowed": True,
                "separate_thank_you": requested_mode == "thank_you_unconditional"}
    if channel == "yelp":
        return {"track": "yelp_listen_only", "effective": "none",
                "locked": ["YELP_REQUEST_PROHIBITED"], "review_request_allowed": False,
                "separate_thank_you": False}
    if channel == "amazon":
        locked = ["AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED"]
        if requested_mode != "none":
            locked.append("AMAZON_INCENTIVE_PROHIBITED")
        return {"track": "amazon_listen_only", "effective": "none", "locked": locked,
                "review_request_allowed": False, "separate_thank_you": False}
    raise RCError("invalid_channel", f"Unsupported channel: {channel!r}.", "channel")


def _template_prefix(channel: str, effective_mode: str) -> str:
    if channel == "own_site":
        if effective_mode == "neutral_photo_reward":
            return "own_photo"
        if effective_mode == "neutral_store_discount":
            return "own_discount"
        return "own_neutral"
    if channel == "google":
        return "google_neutral"
    if channel == "shop_app":
        return "shop_neutral"
    return "own_neutral"


def _badge_texts(mode: str, pct_str: str) -> tuple[dict | None, dict | None]:
    tmpl = BADGE_TEMPLATES.get(mode)
    if not tmpl:
        return None, None
    badge = {"en": tmpl["en"].replace("{pct}", pct_str), "ko": tmpl["ko"].replace("{pct}", pct_str)}
    footer = {
        "en": tmpl.get("request_footer_en", tmpl["en"]).replace("{pct}", pct_str),
        "ko": tmpl.get("request_footer_ko", tmpl["ko"]).replace("{pct}", pct_str),
    }
    return badge, footer


def tool_plan_review_sequence(args: dict) -> dict:
    channel = _norm_alias(_require(args, "channel"), CHANNEL_ALIASES, "channel", "invalid_channel", CHANNELS)
    event_raw = _require(args, "event")
    if not isinstance(event_raw, str) or event_raw.strip().lower() not in EVENTS:
        raise RCError("invalid_event", f"Unsupported event: {event_raw!r}. Allowed: {', '.join(EVENTS)}.", "event")
    event = event_raw.strip().lower()
    occurred = _parse_iso_aware(_require(args, "occurred_at"), "occurred_at")
    tz, tz_name = _parse_tz(_require(args, "timezone"), "timezone")
    occurred_local = occurred.astimezone(tz)
    locale = _locale(args)

    if args.get("category") is None:
        category = {"visit_completed": "restaurant", "service_completed": "service",
                    "ticket_resolved": "service"}.get(event, "retail")
    else:
        category = _norm_alias(args.get("category"), CATEGORY_ALIASES, "category",
                               "invalid_category", CATEGORIES)

    order_amount = _opt_decimal(args.get("order_amount_usd"), "order_amount_usd",
                                default=Decimal("0"), lo=Decimal("0"), hi=Decimal("100000000"))
    order_amount = order_amount.quantize(Decimal("0.01"))

    mode_raw = args.get("incentive_mode", "none")
    if mode_raw is None:
        mode_raw = "none"
    requested_mode = _norm_alias(mode_raw, MODE_ALIASES, "incentive_mode", "invalid_incentive_mode", MODES)
    pct_dec = _opt_decimal(args.get("incentive_pct"), "incentive_pct", default=None,
                           lo=Decimal("0"), hi=Decimal(MAX_INCENTIVE_PERCENT))
    if requested_mode == "none":
        pct_dec = None
        pct_str = None
    else:
        if pct_dec is None:
            pct_dec = Decimal(DEFAULT_PERCENT)
        pct_str = _fmt_pct(pct_dec)

    customer = args.get("customer")
    customer_assumed = customer is None
    if customer_assumed:
        customer = {}
    if not isinstance(customer, dict):
        raise RCError("invalid_type", "customer must be an object {consent_transactional, consent_sms, opted_out, has_email, has_phone}.", "customer")
    c_transactional = _opt_bool(customer.get("consent_transactional"), "customer.consent_transactional",
                                default=True if customer_assumed else None)
    c_sms = _opt_bool(customer.get("consent_sms"), "customer.consent_sms",
                      default=False if customer_assumed else None)
    c_opted_out = _opt_bool(customer.get("opted_out"), "customer.opted_out",
                            default=False if customer_assumed else None)
    c_email = _opt_bool(customer.get("has_email"), "customer.has_email",
                        default=True if customer_assumed else None)
    c_phone = _opt_bool(customer.get("has_phone"), "customer.has_phone",
                        default=False if customer_assumed else None)

    order_state_raw = args.get("order_state", "delivered")
    if order_state_raw is None:
        order_state_raw = "delivered"
    if not isinstance(order_state_raw, str) or order_state_raw.strip().lower() not in ORDER_STATES:
        raise RCError("invalid_order_state",
                      f"order_state must be one of {', '.join(ORDER_STATES)}.", "order_state")
    order_state = order_state_raw.strip().lower()

    has_reviewed = _opt_bool(args.get("has_reviewed"), "has_reviewed", default=False)
    max_reminders = _opt_int(args.get("max_reminders"), "max_reminders", default=3, lo=0, hi=3)
    prior_requests = _opt_int(args.get("prior_requests_30d"), "prior_requests_30d", default=0, lo=0, hi=999)
    qs, qe = _parse_quiet_hours(args)

    intake_url = args.get("intake_url")
    if intake_url is not None:
        if not isinstance(intake_url, str):
            raise RCError("invalid_type", "intake_url must be a string.", "intake_url")
        if len(intake_url) > MAX_TEXT_FIELD_CHARS:
            raise RCError("value_out_of_range", f"intake_url exceeds {MAX_TEXT_FIELD_CHARS} characters.", "intake_url")

    policy = _channel_policy(channel, requested_mode)
    effective_mode = policy["effective"]
    badge_required = effective_mode in ("neutral_store_discount", "neutral_photo_reward")
    badge_text, request_footer = _badge_texts(effective_mode, pct_str) if badge_required else (None, None)

    # --- delivery channel selection ---------------------------------------
    delivery_channel = None
    ineligible: list[str] = []
    warnings: list[dict] = []

    if not policy["review_request_allowed"]:
        ineligible.append("YELP_REQUEST_PROHIBITED" if channel == "yelp" else "AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED")
    if event == "order_paid":
        ineligible.append("ORDER_PAID_NOT_A_REVIEW_MOMENT")
    if order_state in INELIGIBLE_ORDER_STATES:
        ineligible.append(f"ORDER_STATE_{order_state.upper()}")
    if order_state == "in_transit" and event in ("order_delivered", "order_fulfilled"):
        ineligible.append("ORDER_NOT_DELIVERED_YET")
    if has_reviewed:
        ineligible.append("ALREADY_REVIEWED")
    if c_opted_out:
        ineligible.append("CUSTOMER_OPTED_OUT")
    if prior_requests >= FREQUENCY_CAP_30D:
        ineligible.append("FREQUENCY_CAP_REACHED")

    # Email first (transactional consent), SMS only with explicit SMS consent.
    if not c_opted_out:
        if c_email and c_transactional is not False:
            delivery_channel = "email"
        elif c_phone and c_sms is True:
            delivery_channel = "sms"
    if delivery_channel is None and "CUSTOMER_OPTED_OUT" not in ineligible:
        ineligible.append("NO_CONTACT_CONSENT")

    if customer_assumed:
        warnings.append({"code": "CUSTOMER_DEFAULTS_ASSUMED",
                         "en": WARNING_MESSAGES["CUSTOMER_DEFAULTS_ASSUMED"]["en"],
                         "ko": WARNING_MESSAGES["CUSTOMER_DEFAULTS_ASSUMED"]["ko"]})
    if policy["locked"]:
        warnings.append({"code": "INCENTIVE_LOCKED",
                         "en": WARNING_MESSAGES["INCENTIVE_LOCKED"]["en"],
                         "ko": WARNING_MESSAGES["INCENTIVE_LOCKED"]["ko"]})
    if policy["separate_thank_you"]:
        warnings.append({"code": "SEPARATE_THANK_YOU",
                         "en": WARNING_MESSAGES["SEPARATE_THANK_YOU"]["en"],
                         "ko": WARNING_MESSAGES["SEPARATE_THANK_YOU"]["ko"]})
    if delivery_channel == "sms":
        warnings.append({"code": "SMS_OPT_OUT_REQUIRED",
                         "en": WARNING_MESSAGES["SMS_OPT_OUT_REQUIRED"]["en"],
                         "ko": WARNING_MESSAGES["SMS_OPT_OUT_REQUIRED"]["ko"]})
    elif delivery_channel == "email":
        warnings.append({"code": "EMAIL_OPT_OUT_REQUIRED",
                         "en": WARNING_MESSAGES["EMAIL_OPT_OUT_REQUIRED"]["en"],
                         "ko": WARNING_MESSAGES["EMAIL_OPT_OUT_REQUIRED"]["ko"]})
    # de-duplicate ineligible codes preserving order
    ineligible = list(dict.fromkeys(ineligible))
    eligible = len(ineligible) == 0

    # --- timing -----------------------------------------------------------
    timing_channel = delivery_channel if delivery_channel in MEDIUM_CHANNELS else "email"
    timing = _score_timing(event, occurred_local, tz, tz_name, category, timing_channel,
                           qs, qe, 0, prior_requests, locale)

    # --- steps --------------------------------------------------------------
    steps: list[dict] = []
    if eligible and timing["best_send_at"] is not None:
        prefix = _template_prefix(channel, effective_mode)
        best_local = datetime.fromisoformat(timing["best_send_at"])
        steps.append({
            "step": 1,
            "kind": "request",
            "channel": delivery_channel,
            "send_at": timing["best_send_at"],
            "template_id": f"{prefix}_request_{locale}_v1",
            "badge_required": badge_required,
        })
        cap_slots = max(0, FREQUENCY_CAP_30D - prior_requests - 1)
        n_reminders = min(max_reminders, cap_slots)
        if n_reminders < max_reminders:
            warnings.append({"code": "FREQUENCY_CAP_TRIMMED",
                             "en": WARNING_MESSAGES["FREQUENCY_CAP_TRIMMED"]["en"],
                             "ko": WARNING_MESSAGES["FREQUENCY_CAP_TRIMMED"]["ko"]})
        for i in range(n_reminders):
            offset = REMINDER_OFFSETS_HOURS[i]
            cand = best_local + timedelta(hours=offset)
            adj, _, _ = adjust_send_time(cand, qs, qe, tz)
            steps.append({
                "step": i + 2,
                "kind": "reminder",
                "channel": delivery_channel,
                "send_at": _iso(adj),
                "offset_hours": offset,
                "template_id": f"{prefix}_reminder{i + 1}_{locale}_v1",
                "badge_required": badge_required,
            })
        if n_reminders < max_reminders and not any(w["code"] == "FREQUENCY_CAP_TRIMMED" for w in warnings):
            warnings.append({"code": "FREQUENCY_CAP_TRIMMED",
                             "en": WARNING_MESSAGES["FREQUENCY_CAP_TRIMMED"]["en"],
                             "ko": WARNING_MESSAGES["FREQUENCY_CAP_TRIMMED"]["ko"]})

    separate_message = None
    if policy["separate_thank_you"]:
        tpl = BADGE_TEMPLATES["thank_you_unconditional"]
        separate_message = {
            "mode": "thank_you_unconditional",
            "send_separately": True,
            "no_review_mention": True,
            "badge_required": True,
            "badge_text": {"en": tpl["en"], "ko": tpl["ko"]},
            "note": {
                "en": "Send the thank-you coupon as its own message with no review mention; never combine it with the review request.",
                "ko": "감사 쿠폰은 리뷰 언급 없이 별도 메시지로 보내세요. 리뷰 요청과 절대 합치지 마세요.",
            },
        }

    ineligible_items = [
        {"code": code, "en": REASON_MESSAGES.get(code, {}).get("en", code),
         "ko": REASON_MESSAGES.get(code, {}).get("ko", code)}
        for code in ineligible
    ]

    plan = {
        "eligible": eligible,
        "track": policy["track"],
        "locked_reasons": list(policy["locked"]),
        "ineligible_reasons": ineligible_items,
        "incentive_mode_effective": effective_mode,
        "incentive_pct": pct_str if effective_mode != "none" else None,
        "steps": steps,
        "stop_rules": list(STOP_RULES),
    }

    compliance = {
        "badge_required": badge_required,
        "rating_independent": True,
        "badge_text": badge_text,
        "request_footer": request_footer,
        "opt_out_required": delivery_channel in MEDIUM_CHANNELS,
        "opt_out_hint": (
            {"en": "Include 'Reply STOP' and an unsubscribe option in every SMS (TCPA).",
             "ko": "모든 문자에 'STOP 회신'과 수신거부 방법을 넣으세요(TCPA)."}
            if delivery_channel == "sms" else
            {"en": "Include an unsubscribe link ('Unsubscribe') in every email (CAN-SPAM).",
             "ko": "모든 이메일에 수신거부 링크('수신거부')를 넣으세요(CAN-SPAM)."}
        ),
    }

    # --- localized summary ---------------------------------------------------
    if eligible:
        n = len(steps)
        first = steps[0]["send_at"]
        if locale == "ko":
            summary = (f"{policy['track']} · {effective_mode}"
                       + (f" {pct_str}%" if effective_mode != "none" else "")
                       + f" · {n}단계(요청 1 + 리마인드 {n - 1}) · 첫 발송 {first}")
        else:
            summary = (f"{policy['track']} · {effective_mode}"
                       + (f" {pct_str}%" if effective_mode != "none" else "")
                       + f" · {n} step(s) (request 1 + reminder {n - 1}) · first send {first}")
    else:
        codes = ", ".join(ineligible)
        if locale == "ko":
            summary = f"발송 불가 — {codes}"
        else:
            summary = f"Not eligible — {codes}"

    r = _base_receipt(TOOL_PLAN)
    r.update({
        "locale": locale,
        "plan": plan,
        "compliance": compliance,
        "separate_message": separate_message,
        "timing": {
            "score": timing["score"],
            "band": timing["band"],
            "best_send_at": timing["best_send_at"],
            "reason_codes": timing["reason_codes"],
            "hold": timing["hold"],
            "explain": timing["explain"],
        },
        "warnings": warnings,
        "summary": summary,
        "input_summary": {
            "channel": channel,
            "event": event,
            "occurred_at_local": timing["occurred_at_local"],
            "timezone": tz_name,
            "category": category,
            "order_state": order_state,
            "order_amount_usd": float(order_amount),
            "has_reviewed": bool(has_reviewed),
            "max_reminders": max_reminders,
            "prior_requests_30d": prior_requests,
            "incentive_mode_requested": requested_mode,
            "incentive_mode_effective": effective_mode,
            "incentive_pct": pct_str if requested_mode != "none" else None,
            "delivery_channel": delivery_channel,
            "customer_flags_supplied": not customer_assumed,
            "intake_url_chars": len(intake_url) if intake_url else 0,
            "intake_url_sha256_prefix": _hash_prefix(intake_url) if intake_url else None,
        },
    })
    return finalize_receipt(r)


# --------------------------------------------------------------------------- #
# Tool 3: get_legal_templates
# --------------------------------------------------------------------------- #

def _compose_industry_templates(industry: str, channel: str, effective_mode: str,
                                pct_str: str) -> tuple[list[dict], dict | None, dict | None]:
    ind = TEMPLATES_DATA["industries"][industry]
    opt_en = TEMPLATES_DATA["opt_out"]["email_en"]
    opt_ko = TEMPLATES_DATA["opt_out"]["email_ko"]
    thanks_en, thanks_ko = ind["thanks_en"], ind["thanks_ko"]
    exp_en, exp_ko = ind["experience_phrase_en"], ind["experience_phrase_ko"]

    badge_text = None
    footer_en = footer_ko = ""
    if effective_mode in ("neutral_store_discount", "neutral_photo_reward"):
        badge_text, footer = _badge_texts(effective_mode, pct_str)
        footer_en = " " + footer["en"]
        footer_ko = " " + footer["ko"]

    templates: list[dict] = []

    def add(tid: str, kind: str, label_en: str, label_ko: str, en: str, ko: str,
            notes_en: str, notes_ko: str, sendable: bool = True,
            item_badge: dict | None = None) -> None:
        templates.append({
            "id": tid,
            "kind": kind,
            "label": {"en": label_en, "ko": label_ko},
            "sendable": sendable,
            "en": en,
            "ko": ko,
            "notes": {"en": notes_en, "ko": notes_ko},
            "badge_text": item_badge,
        })

    if channel == "own_site":
        if effective_mode == "neutral_photo_reward":
            req_en = (thanks_en
                      + " If you have a minute, share an honest review — any rating is welcome. "
                      + f"Add one photo and we'll send {pct_str}% of this order back as a thank-you: "
                      + "{intake_url}" + footer_en + " " + opt_en)
            req_ko = (thanks_ko
                      + " 시간 되실 때 솔직한 후기를 남겨주세요 — 어떤 별점이든 환영입니다. "
                      + f"사진을 1장 올려주시면 결제 금액의 {pct_str}%를 감사 리워드로 돌려드려요: "
                      + "{intake_url}" + footer_ko + " " + opt_ko)
            req_note_en = "Rating-independent photo reward. The disclosure footer and opt-out are mandatory and cannot be removed."
            req_note_ko = "별점 무관 사진 리워드입니다. 대가 고지 문구와 수신거부는 필수이며 뺄 수 없습니다."
        elif effective_mode == "neutral_store_discount":
            req_en = (thanks_en
                      + f" Share an honest review — any star rating is welcome — and get {pct_str}% off your next order. "
                      + "The reward is the same for every rating: {intake_url}" + footer_en + " " + opt_en)
            req_ko = (thanks_ko
                      + f" 솔직한 후기를 남겨주시면 다음 구매에 쓸 {pct_str}% 할인을 드려요 (어떤 별점이든 같은 혜택): "
                      + "{intake_url}" + footer_ko + " " + opt_ko)
            req_note_en = "Rating-independent next-order discount. The disclosure footer and opt-out are mandatory and cannot be removed."
            req_note_ko = "별점 무관 다음 구매 할인입니다. 대가 고지 문구와 수신거부는 필수이며 뺄 수 없습니다."
        else:
            req_en = (thanks_en + " If you have a minute, share an honest review — any rating is welcome: "
                      + "{intake_url} " + opt_en)
            req_ko = (thanks_ko + " 시간 되실 때 솔직한 후기를 남겨주세요 — 어떤 별점이든 환영합니다: "
                      + "{intake_url} " + opt_ko)
            req_note_en = "Neutral request with no reward mentioned. Every customer gets the same request."
            req_note_ko = "보상 언급이 없는 중립 요청입니다. 모든 고객에게 같은 요청을 보냅니다."
        add("request_first", "first_request", "First review request (email)", "1차 리뷰 요청(이메일)",
            req_en, req_ko, req_note_en, req_note_ko, item_badge=badge_text)

        rems = [
            ("reminder_1", "reminder_1", "Reminder 1 (T+24h)", "리마인드 1 (24시간 후)",
             "Hi {first_name}, just a gentle reminder — if you have a moment, share an honest review of {store} "
             + exp_en + " — any rating is welcome: {intake_url}" + footer_en + " " + opt_en,
             "{first_name}님, 잊으셨을까 봐 한 번만 더 알려드려요. 시간 되실 때 {store} " + exp_ko
             + " 솔직한 후기를 남겨주세요 — 어떤 별점이든 환영합니다: {intake_url}" + footer_ko + " " + opt_ko),
            ("reminder_2", "reminder_2", "Reminder 2 (T+72h)", "리마인드 2 (72시간 후)",
             "Hi {first_name}, one more note — your honest review of {store} " + exp_en
             + " is welcome any time: {intake_url}" + footer_en + " " + opt_en,
             "{first_name}님, 마지막으로 한 번만 더 안내드려요. {store} " + exp_ko
             + " 솔직한 후기는 언제든 환영합니다: {intake_url}" + footer_ko + " " + opt_ko),
            ("reminder_3", "reminder_3", "Reminder 3 — last note (T+7d)", "리마인드 3 — 마지막 안내 (7일 후)",
             "Hi {first_name}, this is our last note about a review — if you have a minute, any honest feedback helps: "
             + "{intake_url}" + footer_en + " " + opt_en,
             "{first_name}님, 후기 관련 마지막 안내입니다. 시간 되실 때 솔직한 이야기 남겨주시면 큰 힘이 됩니다: "
             + "{intake_url}" + footer_ko + " " + opt_ko),
        ]
        for tid, kind, len_, lko, en, ko in rems:
            add(tid, kind, len_, lko, en, ko,
                "Send only if the customer has not reviewed yet; cap all review-related messages at 4 per 30 days.",
                "아직 후기를 쓰지 않은 경우에만 보내세요. 리뷰 관련 메시지는 30일 4건을 넘기지 마세요.",
                item_badge=badge_text)

        widget_en = (ind["widget_question_en"]
                     + " Tap a star rating — any rating is welcome. Add one photo to help others."
                     + ((" " + badge_text["en"]) if badge_text else ""))
        widget_ko = (ind["widget_question_ko"]
                     + " 별점을 탭해 주세요 — 어떤 별점이든 환영합니다. 사진 1장을 더해주시면 큰 도움이 돼요."
                     + ((" " + badge_text["ko"]) if badge_text else ""))
        add("widget_card", "widget_card", "15-second review card (widget)", "15초 후기 카드(위젯)",
            widget_en, widget_ko,
            "Ratings 1-5 are the same size and colour; when a reward is on, the badge is rendered automatically and cannot be turned off.",
            "별점 1~5는 같은 크기·색으로 표시하고, 보상이 있으면 배지는 자동으로 표시되며 끌 수 없습니다.",
            item_badge=badge_text)

    elif channel == "google":
        req_en = (thanks_en + " If you'd like to share how it went on Google, here's a quick link: "
                  + "{google_review_link} — every honest experience helps. — {owner_name} " + opt_en)
        req_ko = (thanks_ko + " 어떠셨는지 Google에 남겨주실 수 있나요? {google_review_link} "
                  + "— 솔직한 경험이 큰 도움이 됩니다. — {owner_name} " + opt_ko)
        add("request_first", "first_request", "First Google review request (email)", "1차 Google 리뷰 요청(이메일)",
            req_en, req_ko,
            "Neutral, no-incentive wording sent identically to every customer. Never mention a reward or coupon here.",
            "보상·쿠폰 언급 없이 모든 고객에게 똑같이 보내는 중립 문구입니다.",
            item_badge=None)
        rems = [
            ("reminder_1", "reminder_1", "Reminder 1 (T+24h)", "리마인드 1 (24시간 후)",
             "Hi {first_name}, just a gentle reminder — if you have a moment, share how it went on Google: "
             "{google_review_link} — every honest experience helps. " + opt_en,
             "{first_name}님, 잊으셨을까 봐 한 번만 더 알려드려요. 시간 되실 때 Google에 어떠셨는지 남겨주실 수 있나요? "
             "{google_review_link} — 솔직한 경험이 큰 도움이 됩니다. " + opt_ko),
            ("reminder_2", "reminder_2", "Reminder 2 (T+72h)", "리마인드 2 (72시간 후)",
             "Hi {first_name}, one more note — if you'd like to share how it went on Google: "
             "{google_review_link} — every honest experience helps. " + opt_en,
             "{first_name}님, 마지막으로 한 번만 더 안내드려요. Google에 어떠셨는지 남겨주실 수 있다면 큰 도움이 됩니다: "
             "{google_review_link} " + opt_ko),
            ("reminder_3", "reminder_3", "Reminder 3 — last note (T+7d)", "리마인드 3 — 마지막 안내 (7일 후)",
             "Hi {first_name}, this is our last note — if you have a minute, an honest note on Google helps others: "
             "{google_review_link} " + opt_en,
             "{first_name}님, 마지막 안내입니다. 시간 되실 때 Google에 솔직한 경험을 남겨주시면 큰 힘이 됩니다: "
             "{google_review_link} " + opt_ko),
        ]
        for tid, kind, len_, lko, en, ko in rems:
            add(tid, kind, len_, lko, en, ko,
                "Neutral reminders only — no reward, no selective audience, no in-store pressure.",
                "중립 리마인드만 보내세요 — 보상·선택 발송·현장 압박 금지.",
                item_badge=None)

    elif channel == "shop_app":
        req_en = (thanks_en + " If you'd like to share how it went, here's a quick link: "
                  + "{shop_review_url} — any honest experience helps. " + opt_en)
        req_ko = (thanks_ko + " 어떠셨는지 남겨주실 수 있나요? {shop_review_url} "
                  + "— 솔직한 경험이 큰 도움이 됩니다. " + opt_ko)
        add("request_first", "first_request", "First Shop app review request (email)", "1차 Shop 앱 리뷰 요청(이메일)",
            req_en, req_ko,
            "Neutral wording only — Shop app guidelines prohibit rewards for reviews.",
            "중립 문구만 — Shop 앱 가이드라인은 후기 보상을 금지합니다.",
            item_badge=None)
        rems = [
            ("reminder_1", "reminder_1", "Reminder 1 (T+24h)", "리마인드 1 (24시간 후)",
             "Hi {first_name}, just a gentle reminder — if you have a moment, share how it went: "
             "{shop_review_url} — any honest experience helps. " + opt_en,
             "{first_name}님, 잊으셨을까 봐 한 번만 더 알려드려요. 시간 되실 때 어떠셨는지 남겨주실 수 있나요? "
             "{shop_review_url} — 솔직한 경험이 큰 도움이 됩니다. " + opt_ko),
            ("reminder_2", "reminder_2", "Reminder 2 (T+72h)", "리마인드 2 (72시간 후)",
             "Hi {first_name}, one more note — if you'd like to share how it went: "
             "{shop_review_url} — any honest experience helps. " + opt_en,
             "{first_name}님, 마지막으로 한 번만 더 안내드려요. 어떠셨는지 남겨주실 수 있다면 큰 도움이 됩니다: "
             "{shop_review_url} " + opt_ko),
            ("reminder_3", "reminder_3", "Reminder 3 — last note (T+7d)", "리마인드 3 — 마지막 안내 (7일 후)",
             "Hi {first_name}, this is our last note — if you have a minute, an honest note helps others: "
             "{shop_review_url} " + opt_en,
             "{first_name}님, 마지막 안내입니다. 시간 되실 때 솔직한 경험을 남겨주시면 큰 힘이 됩니다: "
             "{shop_review_url} " + opt_ko),
        ]
        for tid, kind, len_, lko, en, ko in rems:
            add(tid, kind, len_, lko, en, ko,
                "Neutral reminders only — no reward for reviews.",
                "중립 리마인드만 보내세요 — 후기 보상 금지.",
                item_badge=None)

    # Separate thank-you coupon (own_site / google / shop_app when requested).
    if channel in ("own_site", "google", "shop_app"):
        tpl = BADGE_TEMPLATES["thank_you_unconditional"]
        thank_badge = {"en": tpl["en"], "ko": tpl["ko"]}
        pct_thank = pct_str or str(DEFAULT_PERCENT)
        thanks_msg_en = (thanks_en
                         + f" Here's {pct_thank}% off your next order — no strings attached, no review needed. "
                         + "We just appreciate you. " + opt_en)
        thanks_msg_ko = (thanks_ko
                         + f" 다음 주문에 쓸 {pct_thank}% 쿠폰을 드려요. 리뷰는 전혀 필요 없어요. 그냥 감사해서 드립니다. "
                         + opt_ko)
        add("thank_you_separate", "thank_you_separate",
            "Unconditional thank-you coupon — separate message",
            "무조건부 감사 쿠폰 — 별도 메시지",
            thanks_msg_en, thanks_msg_ko,
            "Send as its own message with no review mention, to all buyers (all_buyers=true, unconditional=true). Never combine with the review request.",
            "리뷰 언급 없이 모든 구매자에게 별도 메시지로 보내세요(all_buyers=true, unconditional=true). 리뷰 요청과 합치지 마세요.",
            item_badge=thank_badge)

    # Owner message.
    add("owner_message", "owner_message",
        "Owner's personal note (2 sentences)",
        "사장님 진정성 메시지 (2문장)",
        "Hi, it's {owner_name}, the owner of {store}. " + ind["owner_sentence_en"],
        "안녕하세요, {store} 사장 {owner_name}입니다. " + ind["owner_sentence_ko"],
        "Two sentences, real name and store name, no pressure and no gift bait.",
        "두 문장, 실명과 가게 이름, 압박·선물 미끼 없음.",
        item_badge=None)

    return templates, badge_text, ({"en": footer_en.strip(), "ko": footer_ko.strip()}
                                   if (footer_en or footer_ko) else None)


def tool_get_legal_templates(args: dict) -> dict:
    industry = _norm_alias(_require(args, "industry"), INDUSTRY_ALIASES, "industry",
                           "invalid_industry", tuple(TEMPLATES_DATA["industries"].keys()))
    channel_raw = args.get("channel", "own_site")
    if channel_raw is None:
        channel_raw = "own_site"
    channel = _norm_alias(channel_raw, CHANNEL_ALIASES, "channel", "invalid_channel", CHANNELS)
    locale = _locale(args)
    mode_raw = args.get("incentive_mode", "none")
    if mode_raw is None:
        mode_raw = "none"
    requested_mode = _norm_alias(mode_raw, MODE_ALIASES, "incentive_mode", "invalid_incentive_mode", MODES)
    pct_dec = _opt_decimal(args.get("percent"), "percent", default=Decimal(DEFAULT_PERCENT),
                           lo=Decimal("0"), hi=Decimal(MAX_INCENTIVE_PERCENT))
    pct_str = _fmt_pct(pct_dec)

    ch_meta = TEMPLATES_DATA["channels"][channel]
    ind = TEMPLATES_DATA["industries"][industry]
    policy = _channel_policy(channel, requested_mode)
    effective_mode = policy["effective"]
    incentive_locked = bool(policy["locked"]) and requested_mode != "none"
    locked_reasons = list(policy["locked"])
    review_requests_allowed = policy["review_request_allowed"]

    locked_reasons_out: list[str] = []
    if not review_requests_allowed:
        locked_reasons_out.append(locked_reasons[0])
    if incentive_locked:
        for code in locked_reasons:
            if code not in locked_reasons_out:
                locked_reasons_out.append(code)

    templates, badge_text, request_footer = _compose_industry_templates(
        industry, channel, effective_mode, pct_str)
    badge_required = effective_mode in ("neutral_store_discount", "neutral_photo_reward")

    if not review_requests_allowed:
        notice = TEMPLATES_DATA["locked_notices"][channel]
        templates = [{
            "id": "blocked_notice",
            "kind": "blocked_notice",
            "label": {"en": f"Do not send review requests on {ch_meta['label_en']}",
                      "ko": f"{ch_meta['label_ko']}에서는 리뷰 요청을 보내지 마세요"},
            "sendable": False,
            "en": notice["en"],
            "ko": notice["ko"],
            "notes": {"en": ch_meta["note_en"], "ko": ch_meta["note_ko"]},
            "badge_text": None,
        }]
        if channel == "yelp":
            reply = TEMPLATES_DATA["public_reply"]["yelp"]
            templates.append({
                "id": "public_reply",
                "kind": "public_reply",
                "label": {"en": "Public reply to a review the customer left on their own",
                          "ko": "고객이 자발적으로 남긴 리뷰에 대한 공개 답글"},
                "sendable": True,
                "en": reply["en"],
                "ko": reply["ko"],
                "notes": {"en": "Reply only — never ask for a review or offer anything for it.",
                          "ko": "답글만 — 리뷰를 요청하거나 그 대가를 제안하지 마세요."},
                "badge_text": None,
            })

    compliance_notes: list[dict] = []
    if incentive_locked:
        notice_key = {
            "google": "incentive_on_google",
            "shop_app": "incentive_on_shop_app",
        }.get(channel)
        if notice_key:
            notice = TEMPLATES_DATA["locked_notices"][notice_key]
            compliance_notes.append({"en": notice["en"], "ko": notice["ko"]})
    if requested_mode == "thank_you_unconditional" and channel in ("own_site", "google", "shop_app"):
        compliance_notes.append({
            "en": "The thank-you coupon is sent as a separate message with no review mention — it is not part of the review request.",
            "ko": "감사 쿠폰은 리뷰 언급이 없는 별도 메시지로 보내며 리뷰 요청과 합치지 않습니다.",
        })
    compliance_notes.append({"en": ch_meta["note_en"], "ko": ch_meta["note_ko"]})
    compliance_notes.append({"en": ind["context_en"], "ko": ind["context_ko"]})

    if locale == "ko":
        summary = (f"{ind['label_ko']} × {ch_meta['label_ko']} · {len(templates)}개 템플릿 · "
                   f"보상 모드 {effective_mode}" + (f" ({pct_str}%)" if effective_mode != "none" else "")
                   + (" · 보상 자동 잠금" if incentive_locked else ""))
    else:
        summary = (f"{ind['label_en']} × {ch_meta['label_en']} · {len(templates)} template(s) · "
                   f"incentive mode {effective_mode}" + (f" ({pct_str}%)" if effective_mode != "none" else "")
                   + (" · incentive auto-locked" if incentive_locked else ""))

    r = _base_receipt(TOOL_TEMPLATES)
    r.update({
        "template_version": TEMPLATE_VERSION,
        "locale": locale,
        "industry": industry,
        "industry_label": {"en": ind["label_en"], "ko": ind["label_ko"]},
        "channel": channel,
        "channel_label": {"en": ch_meta["label_en"], "ko": ch_meta["label_ko"]},
        "sequence_category": ind["sequence_category"],
        "default_event": ind["default_event"],
        "review_requests_allowed": review_requests_allowed,
        "incentive_mode_requested": requested_mode,
        "incentive_mode_effective": effective_mode,
        "incentive_percent": pct_str if effective_mode != "none" else None,
        "incentive_locked": incentive_locked,
        "locked_reasons": locked_reasons_out,
        "badge_required": badge_required,
        "badge_text": badge_text,
        "request_footer": request_footer,
        "templates": templates,
        "do_not_say": TEMPLATES_DATA["do_not_say"],
        "required_disclosures": TEMPLATES_DATA["required_disclosures"],
        "compliance_notes": compliance_notes,
        "placeholders": list(TEMPLATES_DATA["placeholders"]),
        "source_basis": list(TEMPLATES_DATA["source_basis"]),
        "summary": summary,
    })
    return finalize_receipt(r)


# --------------------------------------------------------------------------- #
# Dispatcher + dataset summary
# --------------------------------------------------------------------------- #

def call_tool(tool: str, arguments: Any) -> dict:
    """Run one tool and return a deterministic receipt (never raises)."""
    if tool not in TOOL_NAMES:
        return error_receipt(tool or TOOL_CHECK, RCError(
            "unknown_tool", f"unknown tool: {tool}. Available: {', '.join(TOOL_NAMES)}."))
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return error_receipt(tool, RCError("invalid_arguments", "arguments must be a JSON object."))
    try:
        if tool == TOOL_CHECK:
            return tool_check_incentive_compliance(arguments)
        if tool == TOOL_PLAN:
            return tool_plan_review_sequence(arguments)
        if tool == TOOL_TEMPLATES:
            return tool_get_legal_templates(arguments)
        return tool_score_send_timing(arguments)
    except RCError as exc:
        return error_receipt(tool, exc)
    except Exception as exc:  # noqa: BLE001 — never crash the server
        sys.stderr.write(f"internal error in {tool}: {type(exc).__name__}: {exc}\n")
        sys.stderr.flush()
        return error_receipt(tool, RCError("internal_error", f"the {tool} tool failed unexpectedly"))


def dataset_summary() -> dict:
    cells = E.RULES["incentive_matrix"]["cells"]
    return {
        "rules": len(E.RULES["rules"]),
        "rule_ids": [r["id"] for r in E.RULES["rules"]],
        "matrix_modes": list(E.RULES["incentive_matrix"]["modes"]),
        "matrix_channels": list(E.RULES["incentive_matrix"]["channels"]),
        "matrix_cells": sum(len(v) for v in cells.values()),
        "industries": list(TEMPLATES_DATA["industries"].keys()),
        "channels": list(TEMPLATES_DATA["channels"].keys()),
        "templates_version": TEMPLATE_VERSION,
    }


# Starter input payloads (used by README/llms.txt examples and tests).
EXAMPLES = {
    TOOL_CHECK: {
        "platform": "own_site",
        "target": "own_store_review",
        "jurisdiction": "US",
        "incentive": {"mode": "neutral_store_discount", "percent": 10, "condition": "review"},
        "message": {"channel": "email", "locale": "ko",
                    "text": "5점 주시면 다음 구매 10% 할인해 드려요! · 수신거부"},
        "disclosure": {"badge_required": True, "badge_included": False, "badge_text": ""},
    },
    TOOL_PLAN: {
        "channel": "own_site",
        "event": "order_delivered",
        "occurred_at": "2026-12-22T18:30:00-10:00",
        "timezone": "Pacific/Honolulu",
        "locale": "ko",
        "category": "ecommerce",
        "incentive_mode": "photo_reward_pct",
        "incentive_pct": 10,
        "order_state": "delivered",
    },
    TOOL_TEMPLATES: {
        "industry": "cafe",
        "channel": "own_site",
        "locale": "ko",
        "incentive_mode": "neutral_photo_reward",
        "percent": 10,
    },
    TOOL_TIMING: {
        "event": "visit_completed",
        "occurred_at": "2026-12-22T16:45:00-10:00",
        "timezone": "Pacific/Honolulu",
        "category": "restaurant",
        "channel": "email",
        "locale": "ko",
    },
}


def _main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: tools.py <tool> <payload.json|->", file=sys.stderr)
        return 2
    tool = argv[1]
    if argv[2] == "-":
        payload = json.load(sys.stdin)
    else:
        with open(argv[2], "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    print(json.dumps(call_tool(tool, payload), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
