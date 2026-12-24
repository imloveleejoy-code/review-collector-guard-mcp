#!/usr/bin/env python3
"""
Review Collector Guard MCP server (Streamable HTTP, stateless JSON-RPC 2.0) — MCPlix edition.

Wraps the deterministic, $0 local Review Collector engine + templates
(engine.py + tools.py + data/rules_rc.json + data/legal_templates.json).
Python standard library only — no paid dependencies, no network calls, no LLM.

Tools (all deterministic, read-only, no network, no LLM)
--------------------------------------------------------
  check_incentive_compliance  Wraps the RC-001..RC-016 compliance engine: platform x incentive
                              matrix (4 modes x 5 channels), wording checks, disclosure badge,
                              safe rewrite and required badge text (EN/KO).
  plan_review_sequence        Order/visit event -> legal multi-touch review request sequence
                              (first request -> reminders -> stop rules) with channel reward
                              locks applied (EN/KO).
  get_legal_templates         Industry (cafe / local_service / ecommerce / salon / digital) x
                              channel (own_site / google / yelp / amazon / shop_app) x EN/KO
                              copy-paste legal templates + required disclosure badge.
  score_send_timing           "Happy moment" send-time score: base delay table, local 10:00-19:30
                              window, quiet hours 20:00-09:00 (TCPA/UX) and the 30-day 4-message
                              frequency cap.

Endpoints
---------
  POST /mcp (or /)        MCP JSON-RPC 2.0: initialize, ping, tools/list, tools/call,
                          notifications (202, no body). Batch requests supported. CORS enabled.
  OPTIONS /mcp            CORS preflight (204).
  GET  /health            Unauthenticated health check ({"status": "ok", ...}).
  GET  /                  Simple HTML guide (JSON when Accept prefers application/json).
  GET  /llms.txt                          Plain-text tool guide for AI agents.
  GET  /.well-known/mcp/server-card.json  Machine-readable MCP server card.
  GET  /mcp                               Service info JSON.
  DELETE /mcp                             204 (stateless — no session to terminate).

Free policy
-----------
  * No auth, no API key, no billing. 3 free tool calls per client key per UTC day
    (client key = X-Client-Key header, else first X-Forwarded-For IP, else socket IP).
  * UPGRADE_MODE is always off: there are no paid plans, checkout links or payment buttons.
  * Receipts never contain the raw message text or intake URL (length + sha256 prefix only).

Environment variables (all optional)
------------------------------------
  HOST                     listen address (default 0.0.0.0)
  PORT                     listen port (default 8080; Render sets 10000)
  MAX_REQUEST_BYTES        request body cap (default 1048576 = 1 MiB)
  FREE_CALLS_PER_DAY       free tool calls per client key per UTC day (default 3; 0 = unlimited)
  RATE_LIMIT_ENABLED       true (default) enables the per-IP tools/call rate limiter
  RATE_LIMIT_MAX_CALLS     max tools/call requests per client IP per window (default 60)
  RATE_LIMIT_WINDOW_SECONDS sliding window length in seconds (default 60)
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import traceback
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import tools as T
from tools import (
    CATEGORIES,
    CHANNELS,
    EVENTS,
    LOCALES,
    MODES,
    ORDER_STATES,
    SERVICE_NAME,
    SERVICE_VERSION,
    TEMPLATE_VERSION,
    TOOL_CHECK,
    TOOL_NAMES,
    TOOL_PLAN,
    TOOL_TEMPLATES,
    TOOL_TIMING,
    RULES_VERSION,
)

HERE = Path(__file__).resolve().parent
SERVER_VERSION = "1.0.0"
AGENT_V = "1.1"
TOOL_HUB_URL = "https://imloveleejoy-code.github.io/joyleestudio-tools/"
RATE_LIMIT_JSONRPC_CODE = -32029
QUOTA_JSONRPC_CODE = -32030
UPGRADE_MODE = "off"  # fixed: this server never emits paid plans or checkout links


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
        return v if v > 0 else default
    except ValueError:
        return default


def _env_int_zero_ok(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    if not raw.strip():
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


def _env_bool_default(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        v = float(raw)
        return v if v > 0 else default
    except ValueError:
        return default


@dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 8080
    max_request_bytes: int = 1024 * 1024
    free_calls_per_day: int = 3
    rate_limit_enabled: bool = True
    rate_limit_max_calls: int = 60
    rate_limit_window_seconds: float = 60.0

    @property
    def upgrade_mode(self) -> str:
        return UPGRADE_MODE


def load_config() -> Config:
    cfg = Config()
    cfg.host = os.environ.get("HOST", "0.0.0.0").strip() or "0.0.0.0"
    cfg.port = _env_int("PORT", 8080)
    cfg.max_request_bytes = _env_int("MAX_REQUEST_BYTES", 1024 * 1024)
    cfg.free_calls_per_day = _env_int_zero_ok("FREE_CALLS_PER_DAY", 3)
    cfg.rate_limit_enabled = _env_bool_default("RATE_LIMIT_ENABLED", True)
    cfg.rate_limit_max_calls = _env_int("RATE_LIMIT_MAX_CALLS", 60)
    cfg.rate_limit_window_seconds = _env_float("RATE_LIMIT_WINDOW_SECONDS", 60.0)
    return cfg


# --------------------------------------------------------------------------- #
# Free daily quota (UTC day, per client key, in-memory)
# --------------------------------------------------------------------------- #

class FreeDailyQuota:
    """Thread-safe in-memory '3 free calls per client key per UTC day' quota."""

    def __init__(self, free_calls_per_day: int = 3):
        self.limit = max(0, int(free_calls_per_day))
        self._lock = threading.Lock()
        self._usage: dict[str, tuple[str, int]] = {}

    @staticmethod
    def _utc_now(now: datetime | None) -> datetime:
        if now is None:
            return datetime.now(timezone.utc)
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc)

    @staticmethod
    def _day(now: datetime) -> str:
        return now.strftime("%Y-%m-%d")

    @staticmethod
    def _reset_at(now: datetime) -> datetime:
        return (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)

    def peek(self, key: str, now: datetime | None = None) -> dict:
        n = self._utc_now(now)
        day = self._day(n)
        with self._lock:
            d, count = self._usage.get(key, (day, 0))
            used = count if d == day else 0
        reset = self._reset_at(n)
        retry = int((reset - n).total_seconds()) + 1
        unlimited = self.limit <= 0
        return {
            "allowed": unlimited or used < self.limit,
            "limit": self.limit,
            "used": used,
            "remaining": None if unlimited else max(0, self.limit - used),
            "unlimited": unlimited,
            "resets_at": reset.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "retry_after_seconds": retry,
        }

    def check_and_consume(self, key: str, now: datetime | None = None) -> dict:
        """Check the quota and consume one call when allowed."""
        n = self._utc_now(now)
        day = self._day(n)
        with self._lock:
            if len(self._usage) > 10000:
                self._usage = {k: v for k, v in self._usage.items() if v[0] == day}
            d, count = self._usage.get(key, (day, 0))
            if d != day:
                count = 0
            unlimited = self.limit <= 0
            allowed = unlimited or count < self.limit
            if allowed:
                count += 1
                self._usage[key] = (day, count)
            reset = self._reset_at(n)
            retry = int((reset - n).total_seconds()) + 1
        return {
            "allowed": allowed,
            "limit": self.limit,
            "used": count,
            "remaining": None if unlimited else max(0, self.limit - count),
            "unlimited": unlimited,
            "resets_at": reset.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "retry_after_seconds": retry,
        }


class SlidingWindowRateLimiter:
    """Thread-safe per-client-IP sliding-window limiter for POST /mcp tools/call."""

    def __init__(self, max_calls: int = 60, window_seconds: float = 60.0, enabled: bool = True):
        self.max_calls = max(0, int(max_calls or 0))
        self.window_seconds = max(0.001, float(window_seconds or 60.0))
        self.enabled = bool(enabled)
        self._lock = threading.Lock()
        self._hits: dict[str, deque] = {}

    def allow(self, client: str) -> tuple[bool, int]:
        if not self.enabled or self.max_calls <= 0:
            return True, 0
        key = client or "unknown"
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 5000:
                cutoff = now - self.window_seconds
                self._hits = {k: dq for k, dq in self._hits.items() if dq and dq[-1] > cutoff}
            dq = self._hits.setdefault(key, deque())
            cutoff = now - self.window_seconds
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_calls:
                retry = max(1, int(self.window_seconds - (now - dq[0])) + 1)
                return False, retry
            dq.append(now)
            return True, 0


def _rate_limit_error(cfg: Config, retry_after: int) -> dict:
    return {
        "code": RATE_LIMIT_JSONRPC_CODE,
        "message": (
            f"Rate limit exceeded: at most {cfg.rate_limit_max_calls} tools/call requests per "
            f"{cfg.rate_limit_window_seconds:g}s per client IP. Retry in ~{retry_after}s."
        ),
        "data": {
            "code": "rate_limited",
            "retry_after_seconds": retry_after,
            "limit": cfg.rate_limit_max_calls,
            "window_seconds": cfg.rate_limit_window_seconds,
        },
    }


def _quota_error(quota_state: dict) -> dict:
    return {
        "code": QUOTA_JSONRPC_CODE,
        "message": (
            f"Free daily quota exceeded: {quota_state['limit']} free tool call(s) per client key per UTC day. "
            f"The quota resets at {quota_state['resets_at']}."
        ),
        "data": {
            "code": "free_quota_exceeded",
            "limit": quota_state["limit"],
            "used": quota_state["used"],
            "remaining": 0,
            "resets_at": quota_state["resets_at"],
            "retry_after_seconds": quota_state["retry_after_seconds"],
            "upgrade_mode": UPGRADE_MODE,
            "note": "This server is free. There are no paid plans or checkout links.",
        },
    }


# --------------------------------------------------------------------------- #
# Pricing / free-plan metadata (honest, no checkout links)
# --------------------------------------------------------------------------- #

def build_free_plan(cfg: Config) -> dict:
    return {
        "free_calls_per_day": cfg.free_calls_per_day,
        "reset": "UTC midnight",
        "auth": "none",
        "api_key_required": False,
        "client_key": "X-Client-Key header, else first X-Forwarded-For IP, else socket IP",
        "upgrade_mode": UPGRADE_MODE,
        "paid_plans": False,
        "checkout_links": False,
        "note": (
            f"First {cfg.free_calls_per_day} tool call(s) per client key per UTC day are free; "
            "no auth, no API key, no billing. This server is free — there are no paid plans or checkout links."
        ),
    }


# --------------------------------------------------------------------------- #
# Shared input-schema fragments
# --------------------------------------------------------------------------- #

_LOCALE_PROP = {
    "type": "string",
    "enum": list(LOCALES),
    "default": "en",
    "description": "Response language for summaries/explanations: 'en' (English) or 'ko' (Korean). Codes and ids stay English. 'lang' is accepted as an alias.",
    "examples": ["en", "ko"],
}

_QUIET_HOURS_PROP = {
    "type": "object",
    "description": "Local quiet hours to avoid: {start: 'HH:MM', end: 'HH:MM'} (24-hour). Default 20:00-09:00. Overnight windows (start > end) are supported.",
    "properties": {
        "start": {"type": "string", "description": "Quiet window start, 24-hour 'HH:MM'.", "examples": ["20:00"]},
        "end": {"type": "string", "description": "Quiet window end, 24-hour 'HH:MM'.", "examples": ["09:00"]},
    },
    "examples": [{"start": "20:00", "end": "09:00"}],
}

_CHECK_SCHEMA = {
    "type": "object",
    "description": (
        "Compliance gate for a review-reward message. Checks platform x incentive mode (4 modes x 5 channels), "
        "wording rules RC-001..RC-016, disclosure badge, audience, insider and delivery timing. Returns a "
        "deterministic receipt with verdict (allow | allow_with_disclosure | needs_fix | unverified | block), "
        "violations, required badge text (en/ko), a safe rewrite and a receipt_hash. The message text is never "
        "echoed back (length + sha256 prefix only)."
    ),
    "examples": [
        T.EXAMPLES[TOOL_CHECK],
        {
            "platform": "google",
            "target": "google_review",
            "jurisdiction": "US",
            "incentive": {"mode": "none"},
            "message": {
                "channel": "email",
                "locale": "en",
                "text": "Hi Jane, thanks for visiting Acme. If you'd like to share how it went on Google, here's a quick link: https://g.page/r/acme — every honest experience helps. · Unsubscribe",
            },
            "audience": {"segment": "all_customers"},
        },
        {
            "platform": "own_site",
            "target": "own_store_review",
            "incentive": {"mode": "neutral_photo_reward", "percent": 10, "condition": "photo"},
            "message": {
                "channel": "email",
                "locale": "en",
                "text": "Hi Jane, thanks for your order from Acme — we appreciate you. If you have a minute, share an honest review — any rating is welcome. Add one photo and we'll send 10% of this order back as a thank-you. You'll receive a 10% reward for sharing an honest photo review — any star rating counts. · Unsubscribe",
            },
            "disclosure": {"badge_required": True, "badge_included": True},
        },
    ],
    "required": ["platform", "target", "incentive", "message"],
    "properties": {
        "platform": {
            "type": "string",
            "enum": list(CHANNELS),
            "description": "Review platform/channel: own_site (own store/DTC), google, yelp, amazon, shop_app. Aliases accepted: own_store, dtc, google_business, gbp, shop, shopify_shop_app.",
            "examples": ["own_site", "google"],
        },
        "target": {
            "type": "string",
            "enum": ["own_store_review", "google_review", "yelp_review", "amazon_review", "shop_app_review"],
            "description": "Review target; must belong to the same platform as `platform` (else error target_platform_mismatch).",
            "examples": ["own_store_review", "google_review"],
        },
        "jurisdiction": {
            "type": "string",
            "enum": ["US", "KR"],
            "default": "US",
            "description": "'US' (default) or 'KR'. KR adds the Korean economic-disclosure check RC-013.",
            "examples": ["US", "KR"],
        },
        "incentive": {
            "type": "object",
            "description": (
                "Incentive configuration: {mode, percent, condition, all_buyers, unconditional, rating_dependent}. "
                "mode: none | thank_you_unconditional | neutral_store_discount | neutral_photo_reward "
                "(aliases: next_order_pct, photo_reward_pct). percent 0-50 (default 10). "
                "condition: none | review | photo. rating_dependent=true is blocked (RC-001)."
            ),
            "required": ["mode"],
            "properties": {
                "mode": {"type": "string", "enum": list(MODES), "description": "Incentive mode."},
                "percent": {"type": "number", "minimum": 0, "maximum": 50, "description": "Reward percentage (0-50, default 10).", "examples": [10]},
                "condition": {"type": "string", "enum": ["none", "review", "photo"], "description": "What the reward is conditioned on."},
                "all_buyers": {"type": "boolean", "description": "thank_you_unconditional only: true when every buyer gets the coupon."},
                "unconditional": {"type": "boolean", "description": "thank_you_unconditional only: true when no action is required."},
                "rating_dependent": {"type": "boolean", "description": "true when the reward amount varies with the star rating (blocked, RC-001)."},
            },
        },
        "message": {
            "type": "object",
            "description": (
                "The message to inspect: {channel, locale, text, opt_out_included}. channel: email (default) | sms | "
                "widget | display. locale: en (default) | ko. text: 1-20,000 chars — never echoed back. "
                "opt_out_included: optional explicit flag; otherwise the text is scanned for Unsubscribe/STOP/수신거부 (RC-016)."
            ),
            "required": ["text"],
            "properties": {
                "channel": {"type": "string", "enum": ["email", "sms", "widget", "display"], "default": "email", "description": "Message medium."},
                "locale": {"type": "string", "enum": list(LOCALES), "default": "en", "description": "Message language."},
                "text": {"type": "string", "minLength": 1, "maxLength": 20000, "description": "The exact message text to check. Never echoed back."},
                "opt_out_included": {"type": "boolean", "description": "Optional explicit opt-out flag; overrides text detection for RC-016."},
            },
        },
        "rating_condition": {
            "type": ["string", "null"],
            "enum": ["positive", "negative", "five_star", None],
            "description": "Any non-null value (positive | negative | five_star) is a high-risk sentiment condition and is blocked (RC-001).",
        },
        "disclosure": {
            "type": "object",
            "description": "Disclosure badge: {badge_required, badge_included, badge_text}. When an incentive is on, the badge is required and cannot be disabled (RC-003).",
            "properties": {
                "badge_required": {"type": "boolean", "description": "false with an incentive on is blocked (BADGE_REQUIRED_CANNOT_BE_DISABLED)."},
                "badge_included": {"type": "boolean", "description": "true when the disclosure badge/line is present."},
                "badge_text": {"type": "string", "description": "Optional badge text already in the message."},
            },
        },
        "audience": {
            "type": "object",
            "description": "Audience segment: {segment}. all_customers is clean; positive_only, satisfied_only, happy_only, negative_excluded are blocked (RC-005) and survey_pass_only is blocked (RC-011).",
            "properties": {
                "segment": {
                    "type": "string",
                    "enum": ["all_customers", "positive_only", "satisfied_only", "happy_only", "negative_excluded", "survey_pass_only", "unknown"],
                    "description": "Who receives the message.",
                }
            },
        },
        "insider": {
            "type": "object",
            "description": "Insider relationship: {relationship, disclosed}. employee/owner/family/relative/friend/... without disclosed=true is blocked (RC-012).",
            "properties": {
                "relationship": {
                    "type": "string",
                    "enum": ["customer", "employee", "executive", "manager", "staff", "owner", "family", "relative", "friend", "contractor", "unknown"],
                    "description": "Reviewer relationship to the business.",
                },
                "disclosed": {"type": "boolean", "description": "true when the relationship is disclosed in the review."},
            },
        },
        "delivery": {
            "type": "object",
            "description": "Delivery timing facts: {send_hour_local, quiet_hours, requests_30d}. Quiet hours (default 20:00-09:00, RC-014 info) and the 30-day cap of 4 requests (RC-015 info) are reported without blocking.",
            "properties": {
                "send_hour_local": {"type": ["integer", "string"], "description": "Local send hour: 0-23 or 'HH:MM'.", "examples": [22, "20:30"]},
                "quiet_hours": {"type": "object", "description": "{start: 'HH:MM', end: 'HH:MM'} (default 20:00-09:00)."},
                "requests_30d": {"type": "integer", "minimum": 0, "description": "Number of review-related messages already sent to this customer in 30 days."},
            },
        },
    },
}

_PLAN_SCHEMA = {
    "type": "object",
    "description": (
        "Plan a legal multi-touch review request sequence from one order/visit event. Applies the deterministic delay "
        "table (restaurant visit +45m, service +2h, digital fulfillment +1h, retail delivery +12h, beauty +48h, apparel "
        "+72h, ticket resolved +24h), local 10:00-19:30 send window, quiet hours (default 20:00-09:00), the 30-day "
        "4-message frequency cap, and channel reward locks (Google/Yelp/Amazon/Shop app never carry an incentive; Yelp "
        "gets no request at all). Returns eligible, track, steps (request + up to 3 reminders), stop rules, compliance "
        "(badge text en/ko) and the timing score."
    ),
    "examples": [
        T.EXAMPLES[TOOL_PLAN],
        {
            "channel": "google_business",
            "event": "visit_completed",
            "occurred_at": "2026-12-22T16:45:00-10:00",
            "timezone": "Pacific/Honolulu",
            "locale": "en",
            "category": "restaurant",
            "incentive_mode": "photo_reward_pct",
        },
        {
            "channel": "own_site",
            "event": "order_delivered",
            "occurred_at": "2026-12-22T09:15:00-05:00",
            "timezone": "America/New_York",
            "locale": "en",
            "category": "apparel",
            "incentive_mode": "none",
            "customer": {"consent_transactional": True, "consent_sms": False, "opted_out": False, "has_email": True, "has_phone": False},
        },
    ],
    "required": ["channel", "event", "occurred_at", "timezone"],
    "properties": {
        "channel": {
            "type": "string",
            "enum": list(CHANNELS),
            "description": "Review platform/channel: own_site, google, yelp, amazon, shop_app (aliases own_store, google_business accepted). Google -> neutral track; Yelp -> listen-only (not eligible); Amazon -> listen-only (not eligible); shop_app -> neutral only; own_site -> allows rating-independent rewards with a mandatory badge.",
            "examples": ["own_site", "google"],
        },
        "event": {
            "type": "string",
            "enum": list(EVENTS),
            "description": "Order/visit event that starts the sequence: order_paid (hold — not a review moment), order_fulfilled, order_delivered, visit_completed, service_completed, ticket_resolved.",
            "examples": ["order_delivered", "visit_completed"],
        },
        "occurred_at": {
            "type": "string",
            "description": "When the event happened — ISO-8601 with a UTC offset (e.g. 2026-12-22T18:30:00-10:00 or ...Z). Naive datetimes are rejected (invalid_datetime).",
            "examples": ["2026-12-22T18:30:00-10:00"],
        },
        "timezone": {
            "type": "string",
            "description": "Customer's IANA timezone, e.g. Pacific/Honolulu, America/New_York (unknown -> invalid_timezone).",
            "examples": ["Pacific/Honolulu", "America/New_York"],
        },
        "locale": _LOCALE_PROP,
        "category": {
            "type": "string",
            "enum": list(CATEGORIES),
            "description": "Business category for the delay table: restaurant, retail, apparel, beauty, service, home_services, digital. Aliases accepted: cafe, salon, ecommerce, local_service. Default: restaurant for visit_completed, service for service_completed/ticket_resolved, retail otherwise.",
            "examples": ["restaurant", "apparel"],
        },
        "order_amount_usd": {"type": "number", "minimum": 0, "default": 0, "description": "Order amount in USD (echoed in input_summary; no money math is done here)."},
        "incentive_mode": {
            "type": "string",
            "enum": list(MODES),
            "default": "none",
            "description": "Requested incentive: none | thank_you_unconditional | neutral_store_discount | neutral_photo_reward (aliases next_order_pct, photo_reward_pct). Locked to none on google/shop_app/amazon/yelp (locked_reasons returned). thank_you_unconditional is shown as a separate thank-you message on own_site/google/shop_app.",
            "examples": ["photo_reward_pct", "none"],
        },
        "incentive_pct": {"type": "number", "minimum": 0, "maximum": 50, "description": "Reward percentage for neutral reward modes (default 10)."},
        "customer": {
            "type": "object",
            "description": "Consent flags: {consent_transactional, consent_sms, opted_out, has_email, has_phone}. When omitted, email is assumed available with transactional consent (a warning is added). Email is preferred; SMS is used only with explicit SMS consent and a phone.",
            "properties": {
                "consent_transactional": {"type": "boolean"},
                "consent_sms": {"type": "boolean"},
                "opted_out": {"type": "boolean"},
                "has_email": {"type": "boolean"},
                "has_phone": {"type": "boolean"},
            },
        },
        "order_state": {
            "type": "string",
            "enum": list(ORDER_STATES),
            "default": "delivered",
            "description": "Order state: delivered (default), in_transit, returned, refund_pending, dispute_open, canceled. returned/refund_pending/dispute_open/canceled make the plan ineligible; in_transit holds delivery-triggered events.",
            "examples": ["delivered"],
        },
        "has_reviewed": {"type": "boolean", "default": False, "description": "true when the customer already left a review (not eligible)."},
        "max_reminders": {"type": "integer", "minimum": 0, "maximum": 3, "default": 3, "description": "Maximum reminder steps (0-3; offsets T+24h, T+72h, T+7d)."},
        "prior_requests_30d": {"type": "integer", "minimum": 0, "default": 0, "description": "Review-related messages already sent to this customer in the last 30 days. Reminders are trimmed so the total stays within the 30-day cap of 4; 4+ makes the plan ineligible."},
        "quiet_hours": _QUIET_HOURS_PROP,
        "intake_url": {"type": "string", "maxLength": 2000, "description": "Review widget URL. Never echoed raw (length + sha256 prefix only)."},
    },
}

_TEMPLATES_SCHEMA = {
    "type": "object",
    "description": (
        "Get copy-paste legal review-request templates for one industry x channel x locale (EN + KO): first request, "
        "3 reminders, 15-second widget card, unconditional thank-you coupon (separate message), owner message, plus "
        "the required disclosure badge, do-not-say examples and compliance notes. Channel locks are applied: google/"
        "shop_app stay neutral with no reward; yelp/amazon return a do-not-send notice (Yelp also gives a public-reply "
        "template)."
    ),
    "examples": [
        T.EXAMPLES[TOOL_TEMPLATES],
        {"industry": "ecommerce", "channel": "google", "locale": "en", "incentive_mode": "none"},
        {"industry": "salon", "channel": "own_site", "locale": "en", "incentive_mode": "neutral_store_discount", "percent": 10},
        {"industry": "local_service", "channel": "yelp", "locale": "ko"},
    ],
    "required": ["industry"],
    "properties": {
        "industry": {
            "type": "string",
            "enum": ["cafe", "local_service", "ecommerce", "salon", "digital"],
            "description": "Business type: cafe (also restaurant/coffee), local_service (home/trade services), ecommerce (online store), salon (beauty), digital (download/software).",
            "examples": ["cafe", "ecommerce"],
        },
        "channel": {
            "type": "string",
            "enum": list(CHANNELS),
            "default": "own_site",
            "description": "Review platform: own_site (default), google, yelp, amazon, shop_app.",
            "examples": ["own_site", "google"],
        },
        "locale": _LOCALE_PROP,
        "incentive_mode": {
            "type": "string",
            "enum": list(MODES),
            "default": "none",
            "description": "Requested incentive mode: none (default) | neutral_store_discount | neutral_photo_reward | thank_you_unconditional. Locked to none on google/shop_app; yelp/amazon are not eligible for requests.",
            "examples": ["neutral_photo_reward", "none"],
        },
        "percent": {"type": "number", "minimum": 0, "maximum": 50, "default": 10, "description": "Reward percentage used in copy and badge text (default 10)."},
    },
}

_TIMING_SCHEMA = {
    "type": "object",
    "description": (
        "Score the best send time for a review request: deterministic base delay (restaurant visit +45m, service +2h, "
        "digital fulfillment +1h, retail delivery +12h, beauty +48h, apparel +72h, ticket resolved +24h), the local "
        "10:00-19:30 send window, quiet hours (default 20:00-09:00 — TCPA/UX check) and the 30-day 4-message frequency "
        "cap. Returns score 0-100, band hot|good|wait|hold, best_send_at, candidates, reason_codes, hold and explain."
    ),
    "examples": [
        T.EXAMPLES[TOOL_TIMING],
        {
            "event": "order_delivered",
            "occurred_at": "2026-12-22T18:30:00-10:00",
            "timezone": "Pacific/Honolulu",
            "category": "retail",
            "channel": "email",
            "locale": "en",
        },
        {
            "event": "service_completed",
            "occurred_at": "2026-12-22T13:00:00-05:00",
            "timezone": "America/New_York",
            "category": "home_services",
            "channel": "sms",
            "request_count_30d": 4,
            "locale": "en",
        },
    ],
    "required": ["event", "occurred_at", "timezone", "category"],
    "properties": {
        "event": {
            "type": "string",
            "enum": list(EVENTS),
            "description": "Event that starts the delay: visit_completed, order_delivered, order_fulfilled, service_completed, ticket_resolved; order_paid is a hold (not a review moment).",
            "examples": ["visit_completed"],
        },
        "occurred_at": {
            "type": "string",
            "description": "When the event happened — ISO-8601 with a UTC offset. Naive datetimes are rejected.",
            "examples": ["2026-12-22T16:45:00-10:00"],
        },
        "timezone": {
            "type": "string",
            "description": "Customer's IANA timezone (e.g. Pacific/Honolulu). Unknown -> invalid_timezone.",
            "examples": ["Pacific/Honolulu"],
        },
        "category": {
            "type": "string",
            "enum": list(CATEGORIES),
            "description": "Business category: restaurant, retail, apparel, beauty, service, home_services, digital (aliases cafe, salon, ecommerce, local_service).",
            "examples": ["restaurant", "apparel"],
        },
        "channel": {
            "type": "string",
            "enum": ["email", "sms", "qr"],
            "default": "email",
            "description": "Delivery channel: email (default), sms (adds a TCPA consent warning), qr (offline card — quiet hours do not apply).",
            "examples": ["email", "sms"],
        },
        "quiet_hours": _QUIET_HOURS_PROP,
        "prior_opens": {"type": "integer", "minimum": 0, "default": 0, "description": "How many previous requests the customer opened without reviewing (1-2 slightly reduces the score, 3+ reduces it more)."},
        "request_count_30d": {"type": "integer", "minimum": 0, "default": 0, "description": "Review-related messages already sent to this customer in the last 30 days. 4+ -> hold (frequency cap); 3 -> near cap."},
        "locale": _LOCALE_PROP,
    },
}


def _receipt_output_schema(extra_props: dict | None = None, extra_required: list[str] | None = None) -> dict:
    props = {
        "status": {"type": "string", "enum": ["ok", "error"], "description": "Receipt status. 'error' means isError=true and error{} is present."},
        "tool": {"type": "string", "description": "Tool name that produced this receipt (the requested name is echoed for an unknown-tool error)."},
        "service": {"type": "string", "enum": [SERVICE_NAME], "description": "Service name (review-collector)."},
        "service_version": {"type": "string", "description": "Server / tool-layer version."},
        "rules_version": {"type": "string", "description": "Rules dataset version."},
        "legal_disclaimer": {
            "type": "object",
            "required": ["en", "ko"],
            "properties": {"en": {"type": "string"}, "ko": {"type": "string"}},
            "description": "Bilingual legal disclaimer (not legal advice).",
        },
        "honest_limits": {
            "type": "object",
            "required": ["en", "ko"],
            "properties": {"en": {"type": "string"}, "ko": {"type": "string"}},
            "description": "Bilingual statement of what this rule-based receipt does not establish.",
        },
        "receipt_hash": {"type": "string", "description": "sha256 over the canonical receipt (excluding receipt_hash). Identical for identical input."},
        "error": {
            "type": "object",
            "required": ["code", "message"],
            "properties": {
                "code": {"type": "string", "description": "Machine-readable error code (missing_field, invalid_type, invalid_value, invalid_datetime, invalid_timezone, invalid_locale, invalid_event, invalid_category, invalid_channel, invalid_incentive_mode, invalid_order_state, value_out_of_range, invalid_arguments, unknown_tool, internal_error, ...)."},
                "message": {"type": "string", "description": "Human-readable explanation."},
                "field": {"type": ["string", "null"], "description": "Argument that caused the error."},
                "details": {"type": "object", "description": "Optional machine-readable context."},
            },
        },
    }
    if extra_props:
        props.update(extra_props)
    required = ["status", "tool", "service", "service_version", "rules_version",
                "legal_disclaimer", "honest_limits", "receipt_hash"]
    if extra_required:
        required.extend(extra_required)
    return {
        "type": "object",
        "description": "Review Collector deterministic JSON receipt (content[0].text and structuredContent are identical).",
        "required": required,
        "properties": props,
        "additionalProperties": True,
    }


_CHECK_RESULT_PROPS = {
    "verdict": {"type": "string", "enum": ["allow", "allow_with_disclosure", "needs_fix", "unverified", "block"]},
    "verdict_group": {"type": "string", "enum": ["pass", "needs_fix", "unverified", "blocked"]},
    "compliant": {"type": "boolean"},
    "input_summary": {"type": "object", "description": "Normalized input echo — message text is represented by length + sha256 prefix only."},
    "violations": {"type": "array", "items": {"type": "object", "additionalProperties": True}, "description": "Findings with rule id (RC-001..RC-016), code, severity, detail, basis and source_urls."},
    "warnings": {"type": "array", "items": {"type": "object"}, "description": "Info-level findings (RC-014 quiet hours, RC-015 frequency cap)."},
    "unverified": {"type": "array", "items": {"type": "object"}, "description": "Facts that could not be assumed (bilingual)."},
    "required_badge_text": {"type": ["object", "null"], "description": "{en, ko} disclosure badge required when an incentive is on."},
    "request_footer_text": {"type": ["object", "null"], "description": "{en, ko} second-person footer for the request message."},
    "badge_required": {"type": "boolean"},
    "badge_included": {"type": "boolean"},
    "badge_satisfied": {"type": "boolean"},
    "locked_options": {"type": "array", "items": {"type": "object"}},
    "checks": {"type": "array", "items": {"type": "object"}},
    "safe_rewrite": {"type": ["object", "null"], "description": "{based_on, en, ko} safe replacement copy when a finding exists."},
    "summary": {"type": "string", "description": "Localized one-line summary."},
}

_PLAN_RESULT_PROPS = {
    "locale": {"type": "string", "enum": list(LOCALES)},
    "plan": {
        "type": "object",
        "description": "eligible, track, locked_reasons, ineligible_reasons, incentive_mode_effective, incentive_pct, steps[] {step, kind, channel, send_at, offset_hours?, template_id, badge_required}, stop_rules[].",
        "required": ["eligible", "track", "locked_reasons", "ineligible_reasons", "incentive_mode_effective", "steps", "stop_rules"],
        "properties": {
            "eligible": {"type": "boolean"},
            "track": {"type": "string", "description": "own_store_incentivized, own_store_neutral, google_neutral, shop_app_neutral, yelp_listen_only or amazon_listen_only."},
            "locked_reasons": {"type": "array", "items": {"type": "string"}},
            "ineligible_reasons": {"type": "array", "items": {"type": "object"}},
            "incentive_mode_effective": {"type": "string"},
            "incentive_pct": {"type": ["string", "null"]},
            "steps": {"type": "array", "items": {"type": "object"}},
            "stop_rules": {"type": "array", "items": {"type": "string"}},
        },
    },
    "compliance": {"type": "object", "description": "badge_required, rating_independent, badge_text {en, ko}, request_footer {en, ko}, opt_out_required, opt_out_hint {en, ko}."},
    "separate_message": {"type": ["object", "null"], "description": "Unconditional thank-you coupon that must be sent as its own message (no review mention)."},
    "timing": {"type": "object", "description": "score, band, best_send_at, reason_codes, hold, explain."},
    "warnings": {"type": "array", "items": {"type": "object"}},
    "summary": {"type": "string"},
    "input_summary": {"type": "object"},
}

_TEMPLATES_RESULT_PROPS = {
    "template_version": {"type": "string"},
    "locale": {"type": "string", "enum": list(LOCALES)},
    "industry": {"type": "string"},
    "industry_label": {"type": "object"},
    "channel": {"type": "string"},
    "channel_label": {"type": "object"},
    "sequence_category": {"type": "string"},
    "default_event": {"type": "string"},
    "review_requests_allowed": {"type": "boolean"},
    "incentive_mode_requested": {"type": "string"},
    "incentive_mode_effective": {"type": "string"},
    "incentive_percent": {"type": ["string", "null"]},
    "incentive_locked": {"type": "boolean"},
    "locked_reasons": {"type": "array", "items": {"type": "string"}},
    "badge_required": {"type": "boolean"},
    "badge_text": {"type": ["object", "null"], "description": "{en, ko} mandatory disclosure badge when a reward is on."},
    "request_footer": {"type": ["object", "null"], "description": "{en, ko} request footer (second person)."},
    "templates": {
        "type": "array",
        "items": {
            "type": "object",
            "required": ["id", "kind", "label", "sendable", "en", "ko", "notes", "badge_text"],
            "properties": {
                "id": {"type": "string"},
                "kind": {"type": "string", "description": "first_request, reminder_1, reminder_2, reminder_3, widget_card, thank_you_separate, owner_message, blocked_notice, public_reply."},
                "label": {"type": "object"},
                "sendable": {"type": "boolean"},
                "en": {"type": "string"},
                "ko": {"type": "string"},
                "notes": {"type": "object"},
                "badge_text": {"type": ["object", "null"]},
            },
        },
    },
    "do_not_say": {"type": "array", "items": {"type": "object"}},
    "required_disclosures": {"type": "array", "items": {"type": "object"}},
    "compliance_notes": {"type": "array", "items": {"type": "object"}},
    "placeholders": {"type": "array", "items": {"type": "string"}},
    "source_basis": {"type": "array", "items": {"type": "string"}},
    "summary": {"type": "string"},
}

_TIMING_RESULT_PROPS = {
    "event": {"type": "string"},
    "category": {"type": "string"},
    "channel": {"type": "string"},
    "timezone": {"type": "string"},
    "locale": {"type": "string", "enum": list(LOCALES)},
    "occurred_at_local": {"type": "string"},
    "base_delay_minutes": {"type": ["integer", "null"]},
    "raw_send_at": {"type": ["string", "null"]},
    "best_send_at": {"type": ["string", "null"]},
    "candidates": {"type": "array", "items": {"type": "string"}},
    "score": {"type": "integer", "minimum": 0, "maximum": 100},
    "band": {"type": "string", "enum": ["hot", "good", "wait", "hold"]},
    "reason_codes": {"type": "array", "items": {"type": "string"}},
    "hold": {"type": ["object", "null"]},
    "explain": {"type": "string"},
    "checks": {"type": "array", "items": {"type": "object"}},
    "quiet_hours": {"type": "object"},
    "frequency": {"type": "object"},
    "warnings": {"type": "array", "items": {"type": "object"}},
}

TOOLS = [
    {
        "name": TOOL_CHECK,
        "description": (
            "Compliance gate for a review-reward message before it is sent — the 16-rule firewall (RC-001..RC-016) for "
            "local businesses and AI agents. It evaluates (1) platform x incentive mode across the 4 modes (none, "
            "thank_you_unconditional, neutral_store_discount, neutral_photo_reward) x 5 channels (own_site, google, "
            "yelp, amazon, shop_app) matrix — incentives are auto-locked on Google/Yelp/Amazon/Shop app and Yelp "
            "review requests are blocked; (2) sentiment-conditioned rewards (5-star / positive / rating_dependent, "
            "RC-001) and implied positive wording ('loved it', '만족하셨다면', RC-002); (3) missing disclosure badge "
            "(RC-003, cannot be disabled) and Korean economic-disclosure (RC-013, KR); (4) selective solicitation / "
            "review gating (RC-005), survey gates (RC-011); (5) reward for editing/removing a review (RC-006), "
            "fake/guaranteed reviews (RC-007), discouraging negative reviews (RC-008), unconditional coupon bundled "
            "with a review request (RC-009), in-store pressure or specific content requests (RC-010), undisclosed "
            "insiders (RC-012); (6) quiet hours 20:00-09:00 (RC-014, info), 30-day cap of 4 requests (RC-015, info) "
            "and missing opt-out (RC-016). Verdict: block | needs_fix | unverified | allow_with_disclosure | allow, "
            "with violations, a safe rewrite and the required badge text in EN/KO. "
            "When to call: 'is this review request legal?', '5점 주시면 10% 할인해도 되나?', 'can I offer a discount "
            "for Google reviews?', 'does this SMS need an unsubscribe line?', 'is my thank-you coupon combined with "
            "a review ask?' "
            "When NOT to call: timing score -> score_send_timing; a full sequence -> plan_review_sequence; copy-paste "
            "templates -> get_legal_templates. "
            "Args: platform (own_site|google|yelp|amazon|shop_app); target (own_store_review|google_review|yelp_review|"
            "amazon_review|shop_app_review); incentive {mode, percent 0-50, condition, all_buyers, unconditional, "
            "rating_dependent}; message {channel: email|sms|widget|display, locale: en|ko, text, opt_out_included?}; "
            "optional jurisdiction (US|KR), rating_condition, disclosure {badge_required, badge_included, badge_text}, "
            "audience {segment}, insider {relationship, disclosed}, delivery {send_hour_local, quiet_hours, "
            "requests_30d}. "
            "Returns: verdict, verdict_group, compliant, input_summary (text length + sha256 prefix only), "
            "violations[{id, code, severity, detail, basis, source_urls, summary_en, summary_ko}], warnings, "
            "unverified, required_badge_text{en, ko}, request_footer_text, badge_required, badge_included, "
            "badge_satisfied, locked_options, checks, safe_rewrite{based_on, en, ko}, summary, legal_disclaimer{en, ko}, "
            "honest_limits{en, ko}, receipt_hash. Deterministic, read-only, idempotent, Python stdlib only, no LLM, "
            "no network; the first 3 tool calls per client key per UTC day are free and there are no paid plans."
        ),
        "inputSchema": _CHECK_SCHEMA,
        "outputSchema": _receipt_output_schema(_CHECK_RESULT_PROPS),
        "annotations": {
            "title": "Check Incentive Compliance (RC-001..RC-016 Matrix Gate)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": TOOL_PLAN,
        "description": (
            "Plan a legal multi-touch review request sequence from one order or visit event — the sequencing tool for "
            "local businesses and AI agents. It picks the deterministic first-request delay for the event x category "
            "(restaurant visit +45 min, service/home service +2 h, digital fulfillment +1 h, retail delivery +12 h, "
            "beauty +48 h, apparel +72 h, ticket resolved +24 h), moves the send into the customer's local 10:00-19:30 "
            "window outside quiet hours (default 20:00-09:00), adds up to 3 reminders (T+24h, T+72h, T+7d) trimmed to "
            "the 30-day cap of 4 review-related messages, and applies channel reward locks automatically: own_site "
            "allows rating-independent neutral_store_discount / neutral_photo_reward with a mandatory disclosure "
            "badge; Google and Shop app stay neutral with no reward (locked_reasons PLATFORM_PROHIBITS_INCENTIVE / "
            "SHOP_APP_INCENTIVE_PROHIBITED; a thank_you_unconditional coupon is only a separate message); Yelp returns "
            "eligible=false with track yelp_listen_only (review requests prohibited); Amazon returns eligible=false "
            "with track amazon_listen_only. Returns returned/refund_pending/dispute_open/canceled orders, already-"
            "reviewed customers, opt-outs, order_paid and the frequency cap as ineligible with bilingual reasons. "
            "When to call: '주문 배송 완료됐어 — 리뷰 요청 시퀀스 짜줘', 'plan review reminders after a visit', '사진 후기 "
            "10% 리워드 시퀀스', 'when should I send the review request?', 'Google 리뷰 링크 보낼 일정'. "
            "When NOT to call: checking one message's wording -> check_incentive_compliance; just a send-time score -> "
            "score_send_timing; copy-paste templates -> get_legal_templates. "
            "Args: channel (own_site|google|yelp|amazon|shop_app); event (order_paid|order_fulfilled|order_delivered|"
            "visit_completed|service_completed|ticket_resolved); occurred_at (ISO-8601 with UTC offset); timezone "
            "(IANA); optional locale (en|ko), category (restaurant|retail|apparel|beauty|service|home_services|"
            "digital; aliases cafe/salon/ecommerce/local_service), order_amount_usd, incentive_mode (none|"
            "thank_you_unconditional|neutral_store_discount|neutral_photo_reward; aliases next_order_pct, "
            "photo_reward_pct), incentive_pct (0-50), customer {consent_transactional, consent_sms, opted_out, "
            "has_email, has_phone}, order_state, has_reviewed, max_reminders (0-3), prior_requests_30d, quiet_hours "
            "{start, end}, intake_url (never echoed raw). "
            "Returns: plan{eligible, track, locked_reasons, ineligible_reasons, incentive_mode_effective, "
            "incentive_pct, steps[{step, kind, channel, send_at, offset_hours?, template_id, badge_required}], "
            "stop_rules}, compliance{badge_required, rating_independent, badge_text{en, ko}, request_footer, "
            "opt_out_required, opt_out_hint}, separate_message, timing{score, band, best_send_at, reason_codes, "
            "hold, explain}, warnings, summary, input_summary, legal_disclaimer{en, ko}, honest_limits{en, ko}, "
            "receipt_hash. Deterministic, read-only, idempotent, Python stdlib only, no LLM, no network; the first "
            "3 tool calls per client key per UTC day are free and there are no paid plans."
        ),
        "inputSchema": _PLAN_SCHEMA,
        "outputSchema": _receipt_output_schema(_PLAN_RESULT_PROPS),
        "annotations": {
            "title": "Plan Review Sequence (Legal Multi-Touch Timeline + Channel Reward Locks)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": TOOL_TEMPLATES,
        "description": (
            "Get copy-paste legal review-request templates for one industry x channel x locale — the template library "
            "for local businesses and AI agents. Industries: cafe (also restaurant/coffee), local_service (home/trade "
            "services), ecommerce (online store), salon (beauty), digital (download/software). Channels: own_site "
            "(DTC reviews — neutral, rating-independent next-order discount, or rating-independent photo reward), "
            "google (neutral wording only, no incentive, same request to every customer), shop_app (neutral only), "
            "yelp (review requests prohibited — returns a do-not-send notice plus a public-reply template), amazon "
            "(no tool-sent campaigns — returns a do-not-send notice). Every template is returned in both EN and KO "
            "with placeholders ({first_name}, {store}, {owner_name}, {intake_url}, {google_review_link}, "
            "{shop_review_url}, {business_contact}, {pct}), a mandatory disclosure badge (badge_text en/ko) for "
            "reward modes, notes, do-not-say examples, required disclosures and source basis. Every generated copy "
            "passes the RC-001..RC-016 engine. "
            "When to call: '카페 Google 리뷰 요청 문구 만들어줘', 'photo review reward template in Korean', '사진 후기 10% "
            "리워드 문구 합법적으로 써줘', 'Yelp에서 뭐라고 보내?', 'thank-you coupon message without asking for a review'. "
            "When NOT to call: checking a message you already wrote -> check_incentive_compliance; a timed sequence -> "
            "plan_review_sequence; timing -> score_send_timing. "
            "Args: industry (cafe|local_service|ecommerce|salon|digital); optional channel (own_site default|google|"
            "yelp|amazon|shop_app), locale (en|ko), incentive_mode (none default|neutral_store_discount|"
            "neutral_photo_reward|thank_you_unconditional), percent (0-50, default 10). "
            "Returns: industry_label, channel_label, sequence_category, default_event, review_requests_allowed, "
            "incentive_mode_requested, incentive_mode_effective, incentive_locked, locked_reasons, badge_required, "
            "badge_text{en, ko}, request_footer, templates[{id, kind, label{en, ko}, sendable, en, ko, notes{en, ko}, "
            "badge_text}], do_not_say, required_disclosures, compliance_notes, placeholders, source_basis, summary, "
            "legal_disclaimer{en, ko}, honest_limits{en, ko}, receipt_hash. Deterministic, read-only, idempotent, "
            "Python stdlib only, no LLM, no network; the first 3 tool calls per client key per UTC day are free and "
            "there are no paid plans."
        ),
        "inputSchema": _TEMPLATES_SCHEMA,
        "outputSchema": _receipt_output_schema(_TEMPLATES_RESULT_PROPS),
        "annotations": {
            "title": "Get Legal Templates (Industry x Channel x EN/KO Copy + Disclosure Badge)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": TOOL_TIMING,
        "description": (
            "Score the best send time for a review request — the 'happy moment' timing tool for local businesses and "
            "AI agents. From the event time, IANA timezone, category and quiet hours it applies the deterministic "
            "base delay table (restaurant visit +45 min, service/home service +2 h, digital fulfillment +1 h, retail "
            "delivery +12 h, beauty +48 h, apparel +72 h, ticket resolved +24 h), keeps the send inside the "
            "customer's local 10:00-19:30 window outside quiet hours (default 20:00-09:00 — the TCPA/UX check; "
            "raw sends that fall in quiet hours move to the next local 10:00 window) and checks the 30-day 4-message "
            "frequency cap (request_count_30d >= 4 -> hold). Channel: email (default), sms (adds a TCPA-consent "
            "warning) or qr (offline card — quiet hours do not apply). Returns score 0-100, band hot (85-100) / good "
            "(60-84) / wait (35-59) / hold (0-34), best_send_at, candidates, reason_codes, hold, checks and a "
            "localized explain. "
            "When to call: '식당 방문 45분 뒤가 좋을까?', 'best time to send review request after delivery?', 'is 8pm "
            "too late for a review SMS?', '30일 안에 리뷰 문자 4건 넘었나?'. "
            "When NOT to call: checking message wording -> check_incentive_compliance; a full sequence -> "
            "plan_review_sequence; templates -> get_legal_templates. "
            "Args: event (visit_completed|order_delivered|order_fulfilled|service_completed|ticket_resolved; order_paid "
            "is a hold); occurred_at (ISO-8601 with UTC offset); timezone (IANA); category (restaurant|retail|apparel|"
            "beauty|service|home_services|digital); optional channel (email|sms|qr), quiet_hours {start, end}, "
            "prior_opens (int), request_count_30d (int), locale (en|ko). "
            "Returns: event, category, channel, timezone, locale, occurred_at_local, base_delay_minutes, raw_send_at, "
            "best_send_at, candidates, score, band, reason_codes, hold, explain, checks, quiet_hours, frequency, "
            "warnings, legal_disclaimer{en, ko}, honest_limits{en, ko}, receipt_hash. Deterministic, read-only, "
            "idempotent, Python stdlib only, no LLM, no network; the first 3 tool calls per client key per UTC day are "
            "free and there are no paid plans."
        ),
        "inputSchema": _TIMING_SCHEMA,
        "outputSchema": _receipt_output_schema(_TIMING_RESULT_PROPS),
        "annotations": {
            "title": "Score Send Timing (Quiet Hours 20:00-09:00, 10:00-19:30 Window, 30-Day Cap 4)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

_INSTRUCTIONS = (
    "Review Collector Guard MCP server — deterministic rule-based review-request compliance for local businesses "
    "and AI agents (no LLM, no network). Tools: check_incentive_compliance (RC-001..RC-016: platform x incentive "
    "matrix, sentiment-conditioned reward, implied positive wording, disclosure badge, gating, insider, opt-out, "
    "quiet hours, frequency cap -> verdict + safe rewrite + required badge text en/ko), plan_review_sequence "
    "(event -> legal multi-touch sequence with channel reward locks, EN/KO), get_legal_templates (cafe / "
    "local_service / ecommerce / salon / digital x own_site / google / yelp / amazon / shop_app x EN/KO copy-paste "
    "templates + required disclosure badge), score_send_timing (base delay table, local 10:00-19:30 window, quiet "
    "hours 20:00-09:00 TCPA/UX check, 30-day 4-message cap). Every tool accepts locale ('en'|'ko') where relevant "
    "and returns a deterministic receipt with receipt_hash, legal_disclaimer (en/ko) and honest_limits (en/ko). "
    "Message text and intake URLs are never echoed back. Rule-based flags only — not legal advice. "
    f"Free: {3} tool calls per client key per UTC day (no auth, no API key); no paid plans."
)


def build_llms_txt(cfg: Config) -> str:
    free = build_free_plan(cfg)
    return f"""# Review Collector Guard MCP ({SERVICE_NAME})

Deterministic rule-based compliance for review requests and review incentives — for local businesses and AI agents: a 16-rule compliance gate (RC-001..RC-016) over a 4-mode x 5-channel matrix, a legal multi-touch sequence planner, an industry x channel EN/KO template library, and a "happy moment" send-time scorer with quiet-hours (20:00-09:00) and 30-day frequency-cap (4) checks. Python stdlib only; no LLM, no external API calls, no network. Rule-based reference only — not legal advice.

## Endpoint
- MCP (Streamable HTTP, JSON-RPC 2.0): POST /mcp
- Health: GET /health
- Server card: GET /.well-known/mcp/server-card.json
- Transport: streamable-http (stateless), CORS enabled (browser ping works)
- Auth: none — free {free['free_calls_per_day']} tool calls per client key per UTC day (client key = X-Client-Key header, else first X-Forwarded-For IP, else socket IP); no paid plans, no checkout links (UPGRADE_MODE=off)

## Tools

### check_incentive_compliance — Compliance Gate (RC-001..RC-016)
Arguments: platform (own_site|google|yelp|amazon|shop_app); target (own_store_review|google_review|yelp_review|amazon_review|shop_app_review); incentive {{mode: none|thank_you_unconditional|neutral_store_discount|neutral_photo_reward (aliases next_order_pct, photo_reward_pct), percent 0-50 (default 10), condition: none|review|photo, all_buyers?, unconditional?, rating_dependent?}}; message {{channel: email|sms|widget|display (default email), locale: en|ko (default en), text (1-20,000 chars, never echoed back), opt_out_included?}}; optional jurisdiction (US default|KR), rating_condition (null|positive|negative|five_star — any non-null is blocked), disclosure {{badge_required, badge_included, badge_text}}, audience {{segment: all_customers|positive_only|satisfied_only|happy_only|negative_excluded|survey_pass_only|unknown}}, insider {{relationship, disclosed}}, delivery {{send_hour_local 0-23 or "HH:MM", quiet_hours {{start, end}}, requests_30d}}.
Matrix (4 modes x 5 channels): own_site allows none / thank_you_unconditional (separate) / neutral_store_discount + badge / neutral_photo_reward + badge; google allows none (all customers, neutral) and thank_you_unconditional only as a separate message, all paid incentive modes are LOCKED (RC-004); yelp forbids review requests entirely; amazon is conditional on Amazon's own request feature and this tool does not run campaigns; shop_app is neutral-only and locks incentives.
Rules: RC-001 sentiment/rating-conditioned incentive (block); RC-002 implied positive wording (block); RC-003 missing disclosure badge (block, cannot be disabled); RC-004 platform prohibits incentive (block); RC-005 selective solicitation / gating (block); RC-006 reward for edit/removal (block); RC-007 fake/guaranteed review (block); RC-008 negative discouraging (block); RC-009 unconditional coupon bundled with review request (warn); RC-010 in-store pressure / specific content (warn); RC-011 survey gate (block); RC-012 undisclosed insider (block); RC-013 Korean economic disclosure (block, KR); RC-014 quiet hours 20:00-09:00 (info); RC-015 >4 requests in 30 days (info); RC-016 missing opt-out (warn).
Verdicts: block | needs_fix | unverified | allow_with_disclosure | allow. verdict_group: pass | needs_fix | unverified | blocked.
Returns: verdict, verdict_group, compliant, input_summary (text length + sha256 prefix only), violations[{{id, code, severity, detail, basis, source_urls, summary_en, summary_ko}}], warnings, unverified, required_badge_text{{en, ko}}, request_footer_text{{en, ko}}, badge_required, badge_included, badge_satisfied, locked_options, checks, safe_rewrite{{based_on, en, ko}}, summary, legal_disclaimer{{en, ko}}, honest_limits{{en, ko}}, receipt_hash.

### plan_review_sequence — Legal Multi-Touch Sequence Planner
Arguments: channel (own_site|google|yelp|amazon|shop_app); event (order_paid|order_fulfilled|order_delivered|visit_completed|service_completed|ticket_resolved); occurred_at (ISO-8601 with UTC offset); timezone (IANA); optional locale (en|ko), category (restaurant|retail|apparel|beauty|service|home_services|digital; aliases cafe, salon, ecommerce, local_service), order_amount_usd, incentive_mode (none|thank_you_unconditional|neutral_store_discount|neutral_photo_reward; aliases next_order_pct, photo_reward_pct), incentive_pct (0-50), customer {{consent_transactional, consent_sms, opted_out, has_email, has_phone}}, order_state (delivered|in_transit|returned|refund_pending|dispute_open|canceled), has_reviewed, max_reminders (0-3, default 3), prior_requests_30d, quiet_hours {{start, end}} (default 20:00-09:00), intake_url (never echoed raw).
Delay table: visit_completed + restaurant +45 min; service_completed service/home_services +2 h; order_fulfilled digital +1 h; order_delivered retail +12 h, beauty +48 h, apparel +72 h; ticket_resolved +24 h. Send window: local 10:00-19:30; outside it or inside quiet hours -> next local 10:00. Reminders: T+24h, T+72h, T+7d; total review-related messages stay within 4 per 30 days.
Channel locks: google -> track google_neutral, incentive_mode_effective "none", locked_reasons ["PLATFORM_PROHIBITS_INCENTIVE"]; shop_app -> track shop_app_neutral, locked_reasons ["SHOP_APP_INCENTIVE_PROHIBITED"]; yelp -> eligible=false, track yelp_listen_only (YELP_REQUEST_PROHIBITED); amazon -> eligible=false, track amazon_listen_only (AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED); own_site -> own_store_incentivized (neutral_store_discount / neutral_photo_reward + badge) or own_store_neutral. Ineligible: returned/refund_pending/dispute_open/canceled order, in_transit delivery event, already reviewed, opted out, no contact consent, order_paid, 4+ requests in 30 days.
Returns: plan{{eligible, track, locked_reasons, ineligible_reasons, incentive_mode_effective, incentive_pct, steps[{{step, kind, channel, send_at, offset_hours?, template_id, badge_required}}], stop_rules}}, compliance{{badge_required, rating_independent, badge_text{{en, ko}}, request_footer{{en, ko}}, opt_out_required, opt_out_hint}}, separate_message (thank_you_unconditional as its own message), timing{{score, band, best_send_at, reason_codes, hold, explain}}, warnings, summary, input_summary, legal_disclaimer{{en, ko}}, honest_limits{{en, ko}}, receipt_hash.

### get_legal_templates — Industry x Channel x EN/KO Template Library
Arguments: industry (cafe|local_service|ecommerce|salon|digital); optional channel (own_site default|google|yelp|amazon|shop_app), locale (en|ko), incentive_mode (none default|neutral_store_discount|neutral_photo_reward|thank_you_unconditional), percent (0-50, default 10).
Returns both EN and KO copy with placeholders {{first_name}}, {{store}}, {{owner_name}}, {{intake_url}}, {{google_review_link}}, {{shop_review_url}}, {{business_contact}}, {{pct}}.
Template kinds: first_request, reminder_1 (T+24h), reminder_2 (T+72h), reminder_3 (T+7d), widget_card (15-second review card), thank_you_separate (unconditional coupon — separate message, no review mention), owner_message (2 sentences), blocked_notice (yelp/amazon), public_reply (yelp reply only).
Rules: own_site reward modes include the mandatory disclosure badge text + opt-out; google/shop_app stay neutral with no reward (incentive_locked); yelp/amazon return review_requests_allowed=false. Every request/reminder/thank-you template passes the RC-001..RC-016 engine.
Returns: template_version, locale, industry_label, channel_label, sequence_category, default_event, review_requests_allowed, incentive_mode_requested, incentive_mode_effective, incentive_percent, incentive_locked, locked_reasons, badge_required, badge_text{{en, ko}}, request_footer{{en, ko}}, templates[{{id, kind, label{{en, ko}}, sendable, en, ko, notes{{en, ko}}, badge_text}}], do_not_say, required_disclosures, compliance_notes, placeholders, source_basis, summary, legal_disclaimer{{en, ko}}, honest_limits{{en, ko}}, receipt_hash.

### score_send_timing — Happy-Moment Send-Time Score
Arguments: event (visit_completed|order_delivered|order_fulfilled|service_completed|ticket_resolved; order_paid -> hold); occurred_at (ISO-8601 with UTC offset); timezone (IANA); category (restaurant|retail|apparel|beauty|service|home_services|digital); optional channel (email default|sms|qr), quiet_hours {{start, end}} (default 20:00-09:00), prior_opens (int), request_count_30d (int), locale (en|ko).
Scoring: base 55 + 25 inside the local 10:00-19:30 window (+8 in the 17:00-19:30 evening peak) or +10 after shifting out of quiet hours/outside the window + 6 when the 30-day frequency cap has room; -3 for 1-2 prior opens, -10 for 3+ prior opens. Holds: order_paid (ORDER_PAID_NOT_A_REVIEW_MOMENT) and 4+ requests in 30 days (FREQUENCY_CAP_REACHED). Bands: hot 85-100, good 60-84, wait 35-59, hold 0-34. QR cards skip quiet hours (QR_NO_SEND_TIME_CONSTRAINT). SMS adds a TCPA consent warning.
Returns: event, category, channel, timezone, locale, occurred_at_local, base_delay_minutes, raw_send_at, best_send_at, candidates, score, band, reason_codes, hold, explain, checks[QUIET_HOURS_OK, SEND_WINDOW_OK, FREQUENCY_CAP_OK, PRIOR_OPENS_OK], quiet_hours, frequency, warnings, legal_disclaimer{{en, ko}}, honest_limits{{en, ko}}, receipt_hash.

## Common conventions
- locale: "en" | "ko" — summaries and explanations (codes and rule ids stay English). "lang" is accepted as an alias.
- occurred_at must be ISO-8601 with a UTC offset (e.g. 2026-12-23T16:45:00-10:00 or ...Z); naive datetimes are rejected (invalid_datetime).
- Message text and intake URLs are never echoed back: input_summary carries length + sha256 prefix only.
- Every receipt: status, tool, service, service_version, rules_version, legal_disclaimer{{en, ko}}, honest_limits{{en, ko}}, receipt_hash (sha256, identical for identical input).
- Errors: status="error", error{{code, message, field?, details?}}, isError=true.

## Free plan (no auth, no API key, no billing)
- Free quota: {free['free_calls_per_day']} tool calls per client key per UTC day (client key = X-Client-Key header, else first X-Forwarded-For IP, else socket IP). Quota exceeded -> HTTP 429, JSON-RPC error code -32030, data.code "free_quota_exceeded" with resets_at and retry_after_seconds.
- upgrade_mode: "off" — there are no paid plans, checkout links or payment buttons.
- Rate limit: tools/call {cfg.rate_limit_max_calls} calls per {cfg.rate_limit_window_seconds:g}s per client IP (HTTP 429, JSON-RPC error code -32029). initialize, tools/list, /health, /llms.txt and the server card are never rate limited.

## Links
- MCPlix Tool Hub: {TOOL_HUB_URL}
"""


def build_server_card(cfg: Config) -> dict:
    free = build_free_plan(cfg)
    return {
        "name": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "agent_v": AGENT_V,
        "description": (
            "Deterministic rule-based review-request compliance for local businesses and AI agents: a 16-rule "
            "compliance gate (RC-001..RC-016) over a 4-mode x 5-channel matrix, a legal multi-touch sequence planner, "
            "an industry x channel EN/KO template library, and a happy-moment send-time scorer with quiet-hours "
            "(20:00-09:00) and 30-day frequency-cap (4) checks. Not legal advice."
        ),
        "transport": "streamable-http",
        "endpoint": "/mcp",
        "auth": "none",
        "cors": True,
        "tools": [
            {
                "name": t["name"],
                "title": t["annotations"]["title"],
                "description": t["description"],
                "annotations": dict(t["annotations"]),
            }
            for t in TOOLS
        ],
        "discovery": {
            "llms_txt": "/llms.txt",
            "server_card": "/.well-known/mcp/server-card.json",
        },
        "free_plan": free,
        "rate_limit": {
            "enabled": cfg.rate_limit_enabled,
            "max_calls": cfg.rate_limit_max_calls,
            "window_seconds": cfg.rate_limit_window_seconds,
            "applies_to": "POST /mcp tools/call only",
        },
        "links": {"tool_hub": TOOL_HUB_URL},
    }


def build_index_html(cfg: Config) -> str:
    free = build_free_plan(cfg)
    tool_rows = "".join(
        f"<tr><td><code>{t['name']}</code></td><td>{t['annotations']['title']}</td></tr>" for t in TOOLS
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review Collector Guard MCP — {SERVICE_NAME}</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; background:#0b1220; color:#e6edf7; margin:0; padding:40px 20px; line-height:1.55; }}
  main {{ max-width: 860px; margin: 0 auto; background:#111a2e; border:1px solid #24324f; border-radius:18px; padding:34px 36px; }}
  h1 {{ margin:0 0 6px; font-size:28px; letter-spacing:-.02em; }}
  .sub {{ color:#9fb1d1; margin:0 0 22px; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  pre {{ background:#0b1220; border:1px solid #24324f; border-radius:12px; padding:14px 16px; overflow:auto; font-size:13px; }}
  table {{ width:100%; border-collapse:collapse; margin:14px 0 22px; }}
  td, th {{ text-align:left; padding:9px 10px; border-bottom:1px solid #24324f; font-size:14px; }}
  a {{ color:#8ab4ff; }}
  .pill {{ display:inline-block; background:#1c2b4a; color:#bcd1ff; border-radius:999px; padding:2px 10px; font-size:12px; margin-right:6px; }}
</style>
</head>
<body>
<main>
  <h1>Review Collector Guard MCP</h1>
  <p class="sub">Deterministic review-request compliance for local businesses and AI agents — rule-based reference only, not legal advice.</p>
  <p><span class="pill">free {free['free_calls_per_day']} calls / day / client key (UTC)</span><span class="pill">no auth</span><span class="pill">no paid plans</span><span class="pill">Python stdlib only</span></p>
  <h2>Tools</h2>
  <table><tr><th>Tool</th><th>What it does</th></tr>{tool_rows}</table>
  <h2>Endpoints</h2>
  <ul>
    <li><code>POST /mcp</code> — MCP JSON-RPC 2.0 (initialize, ping, tools/list, tools/call) · CORS enabled</li>
    <li><code>GET /health</code> — health check</li>
    <li><code>GET /llms.txt</code> — plain-text guide for AI agents</li>
    <li><code>GET /.well-known/mcp/server-card.json</code> — MCP server card</li>
  </ul>
  <h2>Quick ping</h2>
  <pre>curl -s -X POST {{url}}/mcp -H 'Content-Type: application/json' \\
  -d '{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}'</pre>
  <p>More: <a href="/llms.txt">/llms.txt</a> · <a href="/.well-known/mcp/server-card.json">server card</a> · <a href="https://imloveleejoy-code.github.io/joyleestudio-tools/">MCPlix Tool Hub</a></p>
</main>
</body>
</html>
"""


def mcp_tool_result(payload: dict, is_error: bool = False) -> dict:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, default=str)}],
        "structuredContent": payload,
        "isError": bool(is_error),
    }


CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS, DELETE",
    "Access-Control-Allow-Headers": "Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version, X-Client-Key, X-Correlation-ID",
    "Access-Control-Max-Age": "86400",
    "Access-Control-Expose-Headers": "Retry-After",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    # --- helpers ---------------------------------------------------------

    @property
    def cfg(self) -> Config:
        return self.server.cfg  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, content_type: str | None = "application/json",
              extra_headers: dict | None = None) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in CORS_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj, extra_headers: dict | None = None) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", extra_headers)

    def _read_body(self) -> tuple[bytes | None, int]:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            try:
                while True:
                    line = self.rfile.readline(1024)
                    if not line:
                        break
                    size = int(line.split(b";", 1)[0].strip(), 16)
                    if size == 0:
                        self.rfile.readline(1024)
                        break
                    if total + size > self.cfg.max_request_bytes:
                        return None, 413
                    chunks.append(self.rfile.read(size))
                    total += size
                    self.rfile.read(2)
            except (ValueError, OSError):
                return None, 400
            return b"".join(chunks), 200
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len) if raw_len is not None else 0
        except ValueError:
            return None, 400
        if length < 0:
            return None, 400
        if length > self.cfg.max_request_bytes:
            return None, 413
        if length == 0:
            return b"", 200
        body = self.rfile.read(length)
        if len(body) != length:
            return None, 400
        return body, 200

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return first
        return self.client_address[0] if self.client_address else "unknown"

    def _client_key(self) -> str:
        header = self.headers.get("X-Client-Key")
        if header and header.strip():
            return "key:" + header.strip()[:64]
        return "ip:" + self._client_ip()

    # --- HTTP verbs ------------------------------------------------------

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(204, b"")

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/llms.txt":
            self._send(200, build_llms_txt(self.cfg).encode("utf-8"), "text/plain; charset=utf-8")
            return
        if path == "/.well-known/mcp/server-card.json":
            self._json(200, build_server_card(self.cfg))
            return
        if path == "/robots.txt":
            self._send(200, b"User-agent: *\nAllow: /\n", "text/plain; charset=utf-8")
            return
        if path == "/health":
            try:
                dataset = T.dataset_summary()
            except Exception as e:  # noqa: BLE001
                self._json(500, {"status": "error", "error": f"engine_load_failed: {type(e).__name__}: {e}"})
                return
            free = build_free_plan(self.cfg)
            self._json(200, {
                "status": "ok",
                "service": SERVICE_NAME,
                "service_version": SERVICE_VERSION,
                "server_version": SERVER_VERSION,
                "rules_version": RULES_VERSION,
                "engine_version": T.ENGINE_VERSION,
                "template_version": TEMPLATE_VERSION,
                "transport": "streamable-http",
                "auth": "none",
                "cors": True,
                "dataset": dataset,
                "tools": [t["name"] for t in TOOLS],
                "max_request_bytes": self.cfg.max_request_bytes,
                "free_calls_per_day": free["free_calls_per_day"],
                "upgrade_mode": UPGRADE_MODE,
                "paid_plans": False,
                "checkout_links": False,
                "rate_limit_enabled": self.cfg.rate_limit_enabled,
                "rate_limit_max_calls": self.cfg.rate_limit_max_calls,
                "rate_limit_window_seconds": self.cfg.rate_limit_window_seconds,
                "agent_v": AGENT_V,
                "annotations": True,
                "output_schema": True,
                "time": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            })
            return
        if path in ("/", ""):
            accept = (self.headers.get("Accept") or "").lower()
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            wants_json = ("application/json" in accept and "text/html" not in accept) or "format=json" in query
            if wants_json:
                self._json(200, self._service_info())
            else:
                self._send(200, build_index_html(self.cfg).encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/mcp":
            self._json(200, self._service_info())
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")

    def _service_info(self) -> dict:
        free = build_free_plan(self.cfg)
        return {
            "service": SERVICE_NAME,
            "service_version": SERVICE_VERSION,
            "rules_version": RULES_VERSION,
            "engine_version": T.ENGINE_VERSION,
            "transport": "HTTP POST JSON-RPC 2.0 (MCP, streamable-http, stateless)",
            "endpoints": {
                "mcp": "POST /mcp",
                "health": "GET /health",
                "llms_txt": "GET /llms.txt",
                "server_card": "GET /.well-known/mcp/server-card.json",
            },
            "tools": [t["name"] for t in TOOLS],
            "free_plan": free,
            "cors": True,
        }

    def do_DELETE(self) -> None:  # noqa: N802
        # MCP Streamable HTTP session termination; this server is stateless.
        self._send(204, b"")

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path not in ("/mcp", "/"):
            self._json(404, {"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32600, "message": "Invalid Request: POST to /mcp"}})
            return
        body, read_status = self._read_body()
        if body is None:
            self.close_connection = True
            if read_status == 413:
                self._json(413, {"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32001, "message": f"request body exceeds limit of {self.cfg.max_request_bytes:,} bytes",
                }}, {"Connection": "close"})
            else:
                self._json(400, {"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32700, "message": "could not read request body",
                }}, {"Connection": "close"})
            return
        try:
            msg = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"jsonrpc": "2.0", "id": None,
                             "error": {"code": -32700, "message": "Parse error: body is not JSON"}})
            return
        if isinstance(msg, list):
            if not msg:
                self._json(400, {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32600, "message": "Invalid Request: empty batch"}})
                return
            responses = [r for r in (self._jsonrpc_one(m) for m in msg) if r is not None]
            if not responses:
                self._send(202, b"")
            else:
                self._json(200, responses)
            return
        resp = self._jsonrpc_one(msg)
        if resp is None:
            self._send(202, b"")
            return
        err = resp.get("error") if isinstance(resp, dict) else None
        if isinstance(err, dict) and err.get("code") == RATE_LIMIT_JSONRPC_CODE:
            retry = int(((err.get("data") or {}).get("retry_after_seconds")) or 1)
            self._json(429, resp, {"Retry-After": str(retry)})
        elif isinstance(err, dict) and err.get("code") == QUOTA_JSONRPC_CODE:
            retry = int(((err.get("data") or {}).get("retry_after_seconds")) or 1)
            self._json(429, resp, {"Retry-After": str(retry)})
        else:
            self._json(200, resp)

    def _jsonrpc_one(self, msg) -> dict | None:
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: expected an object"}}
        has_id = "id" in msg
        rid = msg.get("id")
        method = msg.get("method")
        if not isinstance(method, str):
            return {"jsonrpc": "2.0", "id": rid if has_id else None,
                    "error": {"code": -32600, "message": "Invalid Request: method must be a string"}}
        if method.startswith("notifications/") or not has_id:
            return None
        try:
            if method == "initialize":
                client_pv = None
                params = msg.get("params")
                if isinstance(params, dict) and isinstance(params.get("protocolVersion"), str):
                    client_pv = params["protocolVersion"]
                result = {
                    "protocolVersion": client_pv or "2025-03-26",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVICE_NAME, "version": SERVICE_VERSION},
                    "instructions": _INSTRUCTIONS,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = msg.get("params")
                if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                    return {"jsonrpc": "2.0", "id": rid,
                            "error": {"code": -32602, "message": "Invalid params: 'name' is required"}}
                tool = params["name"].rsplit("/", 1)[-1]
                args = params.get("arguments")
                if args is not None and not isinstance(args, dict):
                    return {"jsonrpc": "2.0", "id": rid,
                            "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object"}}
                allowed, retry_after = self.server.limiter.allow(self._client_ip())  # type: ignore[attr-defined]
                if not allowed:
                    return {"jsonrpc": "2.0", "id": rid, "error": _rate_limit_error(self.cfg, retry_after)}
                quota_state = self.server.quota.check_and_consume(self._client_key())  # type: ignore[attr-defined]
                if not quota_state["allowed"]:
                    return {"jsonrpc": "2.0", "id": rid, "error": _quota_error(quota_state)}
                receipt = T.call_tool(tool, args if args is not None else {})
                result = mcp_tool_result(receipt, is_error=receipt.get("status") == "error")
            else:
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32601, "message": f"Method not found: {method}"}}
        except Exception as e:  # noqa: BLE001 — defensive
            sys.stderr.write(f"internal error in {method}: {type(e).__name__}: {e}\n")
            traceback.print_exc(file=sys.stderr)
            sys.stderr.flush()
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "Internal error"}}
        return {"jsonrpc": "2.0", "id": rid, "result": result}

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class ReviewCollectorHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, cfg: Config | None = None):
        self.cfg = cfg or load_config()
        self.quota = FreeDailyQuota(self.cfg.free_calls_per_day)
        self.limiter = SlidingWindowRateLimiter(
            self.cfg.rate_limit_max_calls, self.cfg.rate_limit_window_seconds, self.cfg.rate_limit_enabled
        )
        super().__init__(server_address, Handler)


def validate_startup() -> list[str]:
    errors: list[str] = []
    try:
        summary = T.dataset_summary()
        if summary.get("rules", 0) < 16:
            errors.append("rules dataset is incomplete (expected 16 rules)")
        if summary.get("matrix_cells", 0) != 20:
            errors.append("incentive matrix is incomplete (expected 20 cells)")
        if len(summary.get("industries", [])) != 5 or len(summary.get("channels", [])) != 5:
            errors.append("legal templates dataset is incomplete (expected 5 industries x 5 channels)")
    except Exception as e:  # noqa: BLE001
        errors.append(f"engine/templates could not be loaded: {type(e).__name__}: {e}")
    return errors


def write_static_files(cfg: Config | None = None) -> None:
    """Write llms.txt and server-card.json snapshots next to server.py."""
    cfg = cfg or load_config()
    (HERE / "llms.txt").write_text(build_llms_txt(cfg), encoding="utf-8")
    (HERE / "server-card.json").write_text(
        json.dumps(build_server_card(cfg), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if "--write-static" in argv:
        write_static_files(load_config())
        print("wrote llms.txt and server-card.json", flush=True)
        return 0
    errors = validate_startup()
    if errors:
        for e in errors:
            sys.stderr.write(f"startup error: {e}\n")
        return 2
    cfg = load_config()
    print(f"{SERVICE_NAME} {SERVICE_VERSION} (rules {RULES_VERSION}) listening on {cfg.host}:{cfg.port} "
          f"— mode: local MCP JSON-RPC, free {cfg.free_calls_per_day} calls/day/client (UTC), upgrade_mode={UPGRADE_MODE}",
          flush=True)
    ReviewCollectorHTTPServer((cfg.host, cfg.port), cfg).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
