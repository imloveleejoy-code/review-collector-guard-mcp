#!/usr/bin/env python3
"""
tests/test_server.py — deterministic tests for the Review Collector Guard MCP server.

Run from the workspace root:
    python3 -m unittest projects/review-collector-mcp/tests/test_server.py -v
or from the project folder:
    python3 -m unittest tests.test_server -v

Coverage:
  1. check_incentive_compliance wrapper: engine parity, 4 modes x 5 channels = 20 matrix cells,
     EN/KO, safe rewrite, badge, unverified, error codes.
  2. plan_review_sequence: delay table, send window, quiet hours, reminders, frequency cap,
     channel reward locks (google / yelp / amazon / shop_app / own_site), ineligible states,
     consent flags, SMS path, timezone/DST handling, EN/KO.
  3. get_legal_templates: 5 industries x 5 channels x 4 modes x 2 locales; every sendable
     request/reminder/thank-you template passes the RC-001..RC-016 engine (600 engine checks).
  4. score_send_timing: scoring/bands, quiet-hours shift, frequency cap hold, prior opens,
     qr/sms channels, order_paid hold, errors.
  5. Determinism: identical input -> byte-identical receipt and receipt_hash (all 4 tools);
     key order does not change the hash; different input changes the hash.
  6. PII: message text and intake_url are never echoed back (length + sha256 prefix only).
  7. Free quota: 3 free calls per client key per UTC day; UTC reset; unlimited mode.
  8. HTTP: /health, /llms.txt, server card, /, CORS preflight, JSON-RPC handshake
     (initialize / notifications/initialized 202 / ping / tools/list / tools/call), batch,
     error codes, 429 quota + Retry-After, rate limit 429, 413 body cap, 404.
"""
from __future__ import annotations

import copy
import hashlib
import http.client
import itertools
import json
import os
import sys
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import engine as E  # noqa: E402
import server as S  # noqa: E402
import tools as T  # noqa: E402

RULES = E.RULES
MATRIX = RULES["incentive_matrix"]["cells"]
MATRIX_MODES = list(RULES["incentive_matrix"]["modes"])
MATRIX_CHANNELS = list(RULES["incentive_matrix"]["channels"])

TARGET_BY_CHANNEL = {
    "own_site": "own_store_review",
    "google": "google_review",
    "yelp": "yelp_review",
    "amazon": "amazon_review",
    "shop_app": "shop_app_review",
}

SAFE_PHOTO_EN = (
    "Hi Jane, thanks for your order from Acme — we appreciate you. "
    "If you have a minute, share an honest review — any rating is welcome. "
    "Add one photo and we'll send 10% of this order back as a thank-you. "
    "You'll receive a 10% reward for sharing an honest photo review — any star rating counts. · Unsubscribe"
)
SAFE_PHOTO_KO = (
    "Jane님, Acme 주문해 주셔서 감사합니다. 시간 되실 때 솔직한 후기를 남겨주세요 — 어떤 별점이든 환영입니다. "
    "사진을 1장 올려주시면 결제 금액의 10%를 감사 리워드로 돌려드려요. "
    "솔직한 사진 후기를 올려주시면 결제 금액의 10%를 리워드로 드려요 (별점과 무관). · 수신거부"
)
SAFE_DISCOUNT_EN = (
    "Hi Jane, share an honest review — any star rating is welcome — and get 10% off your next order. "
    "The reward is the same for every rating. · Unsubscribe"
)
SAFE_GOOGLE_EN = (
    "Hi Jane, thanks for visiting Acme. If you'd like to share how it went on Google, here's a quick link: "
    "https://g.page/r/acme — every honest experience helps. — Sam · Unsubscribe"
)
SAFE_THANKYOU_EN = (
    "Thank you for your order! Here's 10% off your next order — no strings attached, no review needed. "
    "We just appreciate you. · Unsubscribe"
)
SAFE_SHOP_EN = (
    "Hi Jane, thanks for buying from Acme. If you'd like to share how it went, here's a quick link: "
    "https://shop.acme/x — any honest experience helps. · Unsubscribe"
)
SAFE_YELP_EN = "Hi Jane, thanks for visiting Acme. · Unsubscribe"
SAFE_AMAZON_EN = "Hi Jane, thanks for your order. · Unsubscribe"


def make_payload(text, *, mode="none", platform="own_site", target=None, jurisdiction="US",
                 locale="en", message_channel="email", percent=None, condition="auto",
                 badge=None, rating_condition=None, audience=None, insider=None,
                 delivery=None, opt_out_included=None, incentive_extra=None, **extra):
    """Build a BLUEPRINT §5.2.2 check_incentive_compliance payload."""
    if target is None:
        target = TARGET_BY_CHANNEL[platform]
    inc = {"mode": mode}
    if mode == "thank_you_unconditional":
        inc.update(condition="none", all_buyers=True, unconditional=True)
    elif mode == "neutral_store_discount":
        inc["condition"] = "review"
    elif mode == "neutral_photo_reward":
        inc["condition"] = "photo"
    if condition != "auto":
        inc["condition"] = condition
    if mode != "none":
        inc["percent"] = 10 if percent is None else percent
    if incentive_extra:
        inc.update(incentive_extra)

    msg = {"channel": message_channel, "locale": locale, "text": text}
    if opt_out_included is not None:
        msg["opt_out_included"] = opt_out_included

    payload = {
        "platform": platform,
        "target": target,
        "jurisdiction": jurisdiction,
        "incentive": inc,
        "message": msg,
    }
    if badge is True:
        payload["disclosure"] = {"badge_required": True, "badge_included": True}
    elif badge is not None:
        payload["disclosure"] = dict(badge)
    if rating_condition is not None:
        payload["rating_condition"] = rating_condition
    if audience is not None:
        payload["audience"] = audience
    if insider is not None:
        payload["insider"] = insider
    if delivery is not None:
        payload["delivery"] = delivery
    payload.update(extra)
    return payload


def call(tool, args):
    return T.call_tool(tool, args)


def canon(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def verify_receipt_envelope(tc: unittest.TestCase, r: dict):
    tc.assertIn(r["status"], ("ok", "error"))
    tc.assertEqual(len(r["receipt_hash"]), 64)
    tc.assertTrue(r["legal_disclaimer"]["en"] and r["legal_disclaimer"]["ko"])
    tc.assertTrue(r["honest_limits"]["en"] and r["honest_limits"]["ko"])
    tc.assertEqual(r["service"], T.SERVICE_NAME)
    tc.assertEqual(r["service_version"], T.SERVICE_VERSION)
    tc.assertEqual(r["rules_version"], T.RULES_VERSION)
    # receipt_hash must be the sha256 of the canonical receipt without receipt_hash
    body = {k: v for k, v in r.items() if k != "receipt_hash"}
    expected = hashlib.sha256(canon(body).encode("utf-8")).hexdigest()
    tc.assertEqual(r["receipt_hash"], expected)


PLAN_BASE = {
    "channel": "own_site",
    "event": "visit_completed",
    "occurred_at": "2026-12-22T16:45:00-10:00",
    "timezone": "Pacific/Honolulu",
    "locale": "en",
    "category": "restaurant",
}


# --------------------------------------------------------------------------- #
# 1. check_incentive_compliance
# --------------------------------------------------------------------------- #

class TestCheckIncentiveCompliance(unittest.TestCase):

    def test_example_block_ko(self):
        r = call(T.TOOL_CHECK, T.EXAMPLES[T.TOOL_CHECK])
        verify_receipt_envelope(self, r)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["verdict"], "block")
        self.assertEqual(r["verdict_group"], "blocked")
        self.assertFalse(r["compliant"])
        ids = [v["id"] for v in r["violations"]]
        self.assertIn("RC-001", ids)
        self.assertIn("RC-002", ids)
        self.assertIn("RC-003", ids)
        self.assertIsNotNone(r["safe_rewrite"])
        self.assertIn("10%", r["required_badge_text"]["ko"])
        self.assertIn("10%", r["required_badge_text"]["en"])
        self.assertIn("block", r["summary"])
        self.assertIn("RC-001", r["summary"])

    def test_engine_parity_fields_preserved(self):
        payload = make_payload(SAFE_PHOTO_EN, mode="neutral_photo_reward", badge=True)
        eng = E.check_incentive_compliance(payload)
        r = call(T.TOOL_CHECK, payload)
        verify_receipt_envelope(self, r)
        for key in ("verdict", "verdict_group", "compliant", "input_summary", "violations",
                    "warnings", "unverified", "required_badge_text", "request_footer_text",
                    "badge_required", "badge_included", "badge_satisfied", "locked_options",
                    "checks", "safe_rewrite"):
            self.assertEqual(r[key], eng[key], msg=key)
        # the wrapper hash differs (envelope adds service/honest_limits object) but stays deterministic
        self.assertNotEqual(r["receipt_hash"], eng["receipt_hash"])
        self.assertEqual(r["receipt_hash"], call(T.TOOL_CHECK, payload)["receipt_hash"])

    def test_safe_photo_reward_pass(self):
        r = call(T.TOOL_CHECK, make_payload(SAFE_PHOTO_EN, mode="neutral_photo_reward", badge=True))
        verify_receipt_envelope(self, r)
        self.assertEqual(r["verdict"], "allow_with_disclosure")
        self.assertEqual(r["verdict_group"], "pass")
        self.assertTrue(r["compliant"])
        self.assertEqual(r["violations"], [])
        self.assertIsNone(r["safe_rewrite"])
        self.assertTrue(r["badge_required"])
        self.assertTrue(r["badge_satisfied"])

    def test_safe_photo_reward_pass_ko(self):
        r = call(T.TOOL_CHECK, make_payload(SAFE_PHOTO_KO, mode="neutral_photo_reward", badge=True, locale="ko"))
        self.assertEqual(r["verdict"], "allow_with_disclosure")
        self.assertEqual(r["violations"], [])
        self.assertIn("allow_with_disclosure", r["summary"])

    def test_plain_allow_without_incentive(self):
        r = call(T.TOOL_CHECK, make_payload(
            "Hi Jane, thanks for your order. If you have a minute, share an honest review — any rating is welcome. · Unsubscribe"))
        verify_receipt_envelope(self, r)
        self.assertEqual(r["verdict"], "allow")
        self.assertFalse(r["badge_required"])
        self.assertTrue(r["compliant"])

    def test_unverified_thank_you_without_flags(self):
        payload = make_payload(SAFE_THANKYOU_EN, mode="thank_you_unconditional", badge=True)
        payload["incentive"].pop("all_buyers")
        payload["incentive"].pop("unconditional")
        r = call(T.TOOL_CHECK, payload)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["verdict"], "unverified")
        self.assertTrue(any(u["code"] == "UNCONDITIONAL_TERMS_UNVERIFIED" for u in r["unverified"]))

    def test_needs_fix_opt_out_missing(self):
        r = call(T.TOOL_CHECK, make_payload("Hi Jane, share an honest review — any rating is welcome.", mode="none"))
        self.assertEqual(r["verdict"], "needs_fix")
        self.assertIn("RC-016", [v["id"] for v in r["violations"]])

    def test_google_incentive_blocked(self):
        r = call(T.TOOL_CHECK, make_payload(SAFE_DISCOUNT_EN, mode="neutral_store_discount",
                                            platform="google", badge=True))
        self.assertEqual(r["verdict"], "block")
        self.assertIn("RC-004", [v["id"] for v in r["violations"]])
        self.assertFalse(r["compliant"])

    def test_safe_rewrite_ko_present(self):
        r = call(T.TOOL_CHECK, T.EXAMPLES[T.TOOL_CHECK])
        self.assertEqual(r["safe_rewrite"]["based_on"], "RC-001")
        self.assertIn("별점", r["safe_rewrite"]["ko"])

    def test_error_non_object(self):
        r = call(T.TOOL_CHECK, ["not", "an", "object"])
        verify_receipt_envelope(self, r)
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "invalid_arguments")

    def test_error_missing_fields(self):
        base = make_payload("Share an honest review — any rating is welcome. Unsubscribe")
        for key in ("platform", "target", "incentive", "message"):
            p = copy.deepcopy(base)
            del p[key]
            r = call(T.TOOL_CHECK, p)
            self.assertEqual(r["status"], "error", msg=key)
            self.assertEqual(r["error"]["code"], "missing_field")
            self.assertEqual(r["error"]["field"], key)
        p = copy.deepcopy(base)
        del p["message"]["text"]
        r = call(T.TOOL_CHECK, p)
        self.assertEqual(r["error"]["code"], "missing_field")
        self.assertEqual(r["error"]["field"], "message.text")
        p = copy.deepcopy(base)
        del p["incentive"]["mode"]
        r = call(T.TOOL_CHECK, p)
        self.assertEqual(r["error"]["code"], "missing_field")
        self.assertEqual(r["error"]["field"], "incentive.mode")

    def test_error_invalid_enums_lowercase_codes(self):
        base = make_payload("Share an honest review — any rating is welcome. Unsubscribe")
        cases = [
            ("platform", "facebook", "invalid_platform", "platform"),
            ("target", "facebook_review", "invalid_target", "target"),
            ("jurisdiction", "EU", "invalid_jurisdiction", "jurisdiction"),
            ("rating_condition", "four_star", "invalid_rating_condition", "rating_condition"),
        ]
        for key, value, code, field in cases:
            p = copy.deepcopy(base)
            p[key] = value
            r = call(T.TOOL_CHECK, p)
            self.assertEqual(r["status"], "error", msg=key)
            self.assertEqual(r["error"]["code"], code)
            self.assertEqual(r["error"]["field"], field)
            self.assertTrue(r["error"]["details"]["engine_code"])
        p = copy.deepcopy(base)
        p["incentive"]["mode"] = "five_star_bonus"
        r = call(T.TOOL_CHECK, p)
        self.assertEqual(r["error"]["code"], "invalid_incentive_mode")
        p = copy.deepcopy(base)
        p["message"]["channel"] = "fax"
        r = call(T.TOOL_CHECK, p)
        self.assertEqual(r["error"]["code"], "invalid_message_channel")
        p = copy.deepcopy(base)
        p["message"]["locale"] = "fr"
        r = call(T.TOOL_CHECK, p)
        self.assertEqual(r["error"]["code"], "invalid_locale")
        p = copy.deepcopy(base)
        p["target"] = "google_review"
        r = call(T.TOOL_CHECK, p)
        self.assertEqual(r["error"]["code"], "target_platform_mismatch")

    def test_empty_arguments_error(self):
        r = call(T.TOOL_CHECK, {})
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "missing_field")

    def test_message_text_never_echoed(self):
        secret = "UniqueSecretText jane.doe@example.com +1-808-555-0199 zxqv-4711"
        payload = make_payload(secret + " · Unsubscribe")
        r = call(T.TOOL_CHECK, payload)
        blob = json.dumps(r, ensure_ascii=False)
        self.assertNotIn("UniqueSecretText", blob)
        self.assertNotIn("jane.doe@example.com", blob)
        self.assertNotIn("+1-808-555-0199", blob)
        self.assertNotIn("zxqv-4711", blob)
        self.assertEqual(r["input_summary"]["message_text_length"], len(secret) + len(" · Unsubscribe"))
        self.assertEqual(r["input_summary"]["message_text_sha256_prefix"],
                         hashlib.sha256((secret + " · Unsubscribe").encode("utf-8")).hexdigest()[:12])

    def test_quiet_hours_and_frequency_info_not_blocking(self):
        r = call(T.TOOL_CHECK, make_payload(SAFE_PHOTO_EN, mode="neutral_photo_reward", badge=True,
                                            delivery={"send_hour_local": 22, "requests_30d": 5}))
        self.assertEqual(r["verdict"], "allow_with_disclosure")
        self.assertEqual({w["id"] for w in r["warnings"]}, {"RC-014", "RC-015"})


# --------------------------------------------------------------------------- #
# 2. 4 modes x 5 channels matrix (20 combinations) through the MCP tool
# --------------------------------------------------------------------------- #

MATRIX_TEXTS = {
    ("none", "own_site"): "Hi Jane, thanks for your order from Acme. If you have a minute, share an honest review — any rating is welcome. Unsubscribe",
    ("none", "google"): SAFE_GOOGLE_EN,
    ("none", "yelp"): SAFE_YELP_EN,
    ("none", "amazon"): SAFE_AMAZON_EN,
    ("none", "shop_app"): SAFE_SHOP_EN,
    ("thank_you_unconditional", "own_site"): SAFE_THANKYOU_EN,
    ("thank_you_unconditional", "google"): "Thank you for your visit! Here's 10% off your next order — no strings attached, no review needed. · Unsubscribe",
    ("thank_you_unconditional", "yelp"): SAFE_THANKYOU_EN,
    ("thank_you_unconditional", "amazon"): SAFE_THANKYOU_EN,
    ("thank_you_unconditional", "shop_app"): SAFE_THANKYOU_EN,
    ("neutral_store_discount", "own_site"): SAFE_DISCOUNT_EN,
    ("neutral_store_discount", "google"): SAFE_DISCOUNT_EN,
    ("neutral_store_discount", "yelp"): SAFE_DISCOUNT_EN,
    ("neutral_store_discount", "amazon"): SAFE_DISCOUNT_EN,
    ("neutral_store_discount", "shop_app"): SAFE_DISCOUNT_EN,
    ("neutral_photo_reward", "own_site"): SAFE_PHOTO_EN,
    ("neutral_photo_reward", "google"): SAFE_PHOTO_EN,
    ("neutral_photo_reward", "yelp"): SAFE_PHOTO_EN,
    ("neutral_photo_reward", "amazon"): SAFE_PHOTO_EN,
    ("neutral_photo_reward", "shop_app"): SAFE_PHOTO_EN,
}

EXPECTED_MATRIX_VERDICT = {
    ("none", "own_site"): "allow",
    ("none", "google"): "allow",
    ("none", "yelp"): "block",
    ("none", "amazon"): "block",
    ("none", "shop_app"): "allow",
    ("thank_you_unconditional", "own_site"): "allow_with_disclosure",
    ("thank_you_unconditional", "google"): "allow_with_disclosure",
    ("thank_you_unconditional", "yelp"): "block",
    ("thank_you_unconditional", "amazon"): "block",
    ("thank_you_unconditional", "shop_app"): "allow_with_disclosure",
    ("neutral_store_discount", "own_site"): "allow_with_disclosure",
    ("neutral_store_discount", "google"): "block",
    ("neutral_store_discount", "yelp"): "block",
    ("neutral_store_discount", "amazon"): "block",
    ("neutral_store_discount", "shop_app"): "block",
    ("neutral_photo_reward", "own_site"): "allow_with_disclosure",
    ("neutral_photo_reward", "google"): "block",
    ("neutral_photo_reward", "yelp"): "block",
    ("neutral_photo_reward", "amazon"): "block",
    ("neutral_photo_reward", "shop_app"): "block",
}


def _make_matrix_test(mode, channel):
    def test(self):
        cell = MATRIX[mode][channel]
        payload = make_payload(MATRIX_TEXTS[(mode, channel)], mode=mode, platform=channel,
                               badge=True if mode != "none" else None)
        r = call(T.TOOL_CHECK, payload)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["input_summary"]["matrix_decision"], cell["decision"])
        expected = EXPECTED_MATRIX_VERDICT[(mode, channel)]
        self.assertEqual(r["verdict"], expected,
                         msg=f"{mode}/{channel} -> {[v['id'] for v in r['violations']]}")
        ids = [v["id"] for v in r["violations"]]
        if expected == "block":
            self.assertIn("RC-004", ids)
            self.assertFalse(r["compliant"])
        else:
            self.assertNotIn("RC-004", ids)
            self.assertEqual(r["violations"], [])
            self.assertTrue(r["compliant"])
            if mode != "none":
                self.assertTrue(r["badge_required"])
                self.assertTrue(r["badge_satisfied"])
                self.assertIsNotNone(r["required_badge_text"])
    return test


class TestMatrix(unittest.TestCase):
    pass


for _mode in MATRIX_MODES:
    for _channel in MATRIX_CHANNELS:
        setattr(TestMatrix, f"test_matrix_{_mode}_x_{_channel}", _make_matrix_test(_mode, _channel))


class TestMatrixCoverage(unittest.TestCase):

    def test_20_matrix_test_methods_exist(self):
        names = [n for n in dir(TestMatrix) if n.startswith("test_matrix_")]
        self.assertEqual(len(names), 20)

    def test_matrix_verdict_map_covers_all_20_cells(self):
        self.assertEqual(set(EXPECTED_MATRIX_VERDICT.keys()),
                         {(m, c) for m in MATRIX_MODES for c in MATRIX_CHANNELS})
        self.assertEqual(len(EXPECTED_MATRIX_VERDICT), 20)


# --------------------------------------------------------------------------- #
# 3. plan_review_sequence
# --------------------------------------------------------------------------- #

class TestPlanReviewSequence(unittest.TestCase):

    def plan(self, **overrides):
        args = copy.deepcopy(T.EXAMPLES[T.TOOL_PLAN])
        args.update(overrides)
        return call(T.TOOL_PLAN, args)

    def test_example_ecommerce_photo_ko(self):
        r = self.plan()
        verify_receipt_envelope(self, r)
        self.assertEqual(r["status"], "ok")
        plan = r["plan"]
        self.assertTrue(plan["eligible"])
        self.assertEqual(plan["track"], "own_store_incentivized")
        self.assertEqual(plan["incentive_mode_effective"], "neutral_photo_reward")
        self.assertEqual(plan["incentive_pct"], "10")
        self.assertEqual(plan["locked_reasons"], [])
        self.assertEqual(len(plan["steps"]), 4)
        self.assertEqual([s["kind"] for s in plan["steps"]], ["request", "reminder", "reminder", "reminder"])
        self.assertEqual([s["offset_hours"] for s in plan["steps"][1:]], [24, 72, 168])
        self.assertTrue(all(s["badge_required"] for s in plan["steps"]))
        self.assertEqual(plan["steps"][0]["send_at"], "2026-12-23T10:00:00-10:00")
        self.assertEqual(plan["steps"][0]["template_id"], "own_photo_request_ko_v1")
        self.assertEqual(plan["steps"][1]["template_id"], "own_photo_reminder1_ko_v1")
        self.assertEqual(plan["stop_rules"],
                         ["opt_out", "already_reviewed", "returned_refunded", "dispute_open",
                          "order_canceled", "hard_bounce", "consent_revoked"])
        self.assertTrue(r["compliance"]["badge_required"])
        self.assertTrue(r["compliance"]["rating_independent"])
        self.assertIn("10%", r["compliance"]["badge_text"]["ko"])
        self.assertIn("10%", r["compliance"]["badge_text"]["en"])
        self.assertEqual(r["timing"]["best_send_at"], plan["steps"][0]["send_at"])
        self.assertIn("리마인드 3", r["summary"])

    def test_restaurant_visit_evening_peak(self):
        r = self.plan(event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="none", locale="en")
        self.assertTrue(r["plan"]["eligible"])
        self.assertEqual(r["plan"]["track"], "own_store_neutral")
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-22T17:30:00-10:00")
        self.assertEqual(r["timing"]["score"], 94)
        self.assertEqual(r["timing"]["band"], "hot")
        self.assertIn("BASE_DELAY_45M", r["timing"]["reason_codes"])
        self.assertIn("WITHIN_EVENING_WINDOW", r["timing"]["reason_codes"])
        self.assertEqual(r["plan"]["steps"][0]["template_id"], "own_neutral_request_en_v1")
        self.assertFalse(r["plan"]["steps"][0]["badge_required"])
        self.assertFalse(r["compliance"]["badge_required"])
        self.assertIsNone(r["compliance"]["badge_text"])

    def test_utc_z_input_converted_to_local(self):
        r = self.plan(occurred_at="2026-12-23T02:45:00Z", category="restaurant",
                      event="visit_completed", incentive_mode="none")
        self.assertEqual(r["input_summary"]["occurred_at_local"], "2026-12-22T16:45:00-10:00")
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-22T17:30:00-10:00")

    def test_retail_delivery_shifted_out_of_quiet_hours(self):
        r = self.plan(event="order_delivered", occurred_at="2026-12-22T18:30:00-10:00",
                      category="retail", incentive_mode="none")
        self.assertTrue(r["plan"]["eligible"])
        # +12h = 2026-12-23 06:30 local (quiet hours) -> same-day 10:00 window start
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-23T10:00:00-10:00")
        self.assertIn("SHIFTED_OUT_OF_QUIET_HOURS", r["timing"]["reason_codes"])
        self.assertEqual(r["timing"]["band"], "good")

    def test_apparel_delivery_72h_other_timezone(self):
        r = self.plan(channel="own_site", event="order_delivered", occurred_at="2026-12-22T09:15:00-05:00",
                      timezone="America/New_York", category="apparel", incentive_mode="none",
                      locale="en", order_state="delivered")
        # +72h = 2026-12-25 09:15 local -> quiet hours -> next local 10:00
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-25T10:00:00-05:00")
        self.assertIn("BASE_DELAY_72H", r["timing"]["reason_codes"])

    def test_beauty_delivery_48h(self):
        r = self.plan(event="order_delivered", occurred_at="2026-12-22T11:00:00-10:00",
                      category="beauty", incentive_mode="none")
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-24T11:00:00-10:00")

    def test_service_completed_2h(self):
        r = self.plan(event="service_completed", occurred_at="2026-12-22T13:00:00-05:00",
                      timezone="America/New_York", category="home_services", incentive_mode="none")
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-22T15:00:00-05:00")

    def test_digital_fulfilled_1h(self):
        r = self.plan(event="order_fulfilled", occurred_at="2026-12-22T13:00:00-10:00",
                      category="digital", incentive_mode="none")
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-22T14:00:00-10:00")
        self.assertIn("BASE_DELAY_1H", r["timing"]["reason_codes"])

    def test_ticket_resolved_24h(self):
        r = self.plan(event="ticket_resolved", occurred_at="2026-12-22T10:30:00-10:00",
                      category="service", incentive_mode="none")
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-23T10:30:00-10:00")
        self.assertIn("BASE_DELAY_24H", r["timing"]["reason_codes"])

    def test_category_aliases(self):
        for alias, canon_cat in (("cafe", "restaurant"), ("salon", "beauty"), ("ecommerce", "retail"),
                                 ("local_service", "service")):
            r = self.plan(category=alias, incentive_mode="none")
            self.assertEqual(r["input_summary"]["category"], canon_cat, msg=alias)

    def test_channel_alias_own_store_and_google_business(self):
        r = self.plan(channel="own_store", incentive_mode="none")
        self.assertEqual(r["input_summary"]["channel"], "own_site")
        r = self.plan(channel="google_business", event="visit_completed",
                      occurred_at="2026-12-22T16:45:00-10:00", category="restaurant",
                      incentive_mode="photo_reward_pct")
        self.assertEqual(r["input_summary"]["channel"], "google")
        self.assertEqual(r["plan"]["track"], "google_neutral")

    def test_google_reward_locked_neutral_track(self):
        r = self.plan(channel="google", event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="photo_reward_pct", incentive_pct=10,
                      locale="en")
        plan = r["plan"]
        self.assertTrue(plan["eligible"])
        self.assertEqual(plan["track"], "google_neutral")
        self.assertEqual(plan["incentive_mode_effective"], "none")
        self.assertIsNone(plan["incentive_pct"])
        self.assertEqual(plan["locked_reasons"], ["PLATFORM_PROHIBITS_INCENTIVE"])
        self.assertFalse(r["compliance"]["badge_required"])
        self.assertIsNone(r["compliance"]["badge_text"])
        self.assertEqual(plan["steps"][0]["template_id"], "google_neutral_request_en_v1")
        self.assertFalse(plan["steps"][0]["badge_required"])
        codes = [w["code"] for w in r["warnings"]]
        self.assertIn("INCENTIVE_LOCKED", codes)

    def test_google_thank_you_only_separate(self):
        r = self.plan(channel="google", event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="thank_you_unconditional")
        self.assertEqual(r["plan"]["incentive_mode_effective"], "none")
        self.assertEqual(r["plan"]["locked_reasons"], ["PLATFORM_PROHIBITS_INCENTIVE"])
        self.assertIsNotNone(r["separate_message"])
        self.assertEqual(r["separate_message"]["mode"], "thank_you_unconditional")
        self.assertTrue(r["separate_message"]["send_separately"])
        self.assertIn("SEPARATE_THANK_YOU", [w["code"] for w in r["warnings"]])

    def test_own_site_thank_you_unconditional_separate(self):
        r = self.plan(channel="own_site", event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="thank_you_unconditional", locale="ko")
        self.assertEqual(r["plan"]["track"], "own_store_neutral")
        self.assertEqual(r["plan"]["incentive_mode_effective"], "none")
        self.assertIsNotNone(r["separate_message"])
        self.assertEqual(r["plan"]["locked_reasons"], [])
        self.assertFalse(r["compliance"]["badge_required"])
        self.assertIn("SEPARATE_THANK_YOU", [w["code"] for w in r["warnings"]])

    def test_own_site_store_discount_track_and_badge(self):
        r = self.plan(channel="own_site", event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="next_order_pct", incentive_pct=15, locale="en")
        self.assertEqual(r["plan"]["track"], "own_store_incentivized")
        self.assertEqual(r["plan"]["incentive_mode_effective"], "neutral_store_discount")
        self.assertEqual(r["plan"]["incentive_pct"], "15")
        self.assertIn("15%", r["compliance"]["badge_text"]["en"])
        self.assertEqual(r["plan"]["steps"][0]["template_id"], "own_discount_request_en_v1")

    def test_yelp_not_eligible_listen_only(self):
        r = self.plan(channel="yelp", incentive_mode="none")
        plan = r["plan"]
        self.assertFalse(plan["eligible"])
        self.assertEqual(plan["track"], "yelp_listen_only")
        self.assertEqual(plan["steps"], [])
        self.assertEqual(plan["locked_reasons"], ["YELP_REQUEST_PROHIBITED"])
        self.assertIn("YELP_REQUEST_PROHIBITED", [x["code"] for x in plan["ineligible_reasons"]])
        self.assertIn("YELP_REQUEST_PROHIBITED", r["summary"])

    def test_amazon_not_eligible_listen_only(self):
        r = self.plan(channel="amazon", incentive_mode="none")
        plan = r["plan"]
        self.assertFalse(plan["eligible"])
        self.assertEqual(plan["track"], "amazon_listen_only")
        self.assertEqual(plan["steps"], [])
        self.assertIn("AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED", plan["locked_reasons"])
        r2 = self.plan(channel="amazon", incentive_mode="photo_reward_pct")
        self.assertIn("AMAZON_INCENTIVE_PROHIBITED", r2["plan"]["locked_reasons"])

    def test_shop_app_incentive_locked(self):
        r = self.plan(channel="shop_app", event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="photo_reward_pct", locale="en")
        plan = r["plan"]
        self.assertTrue(plan["eligible"])
        self.assertEqual(plan["track"], "shop_app_neutral")
        self.assertEqual(plan["incentive_mode_effective"], "none")
        self.assertEqual(plan["locked_reasons"], ["SHOP_APP_INCENTIVE_PROHIBITED"])
        self.assertEqual(plan["steps"][0]["template_id"], "shop_neutral_request_en_v1")
        self.assertFalse(r["compliance"]["badge_required"])

    def test_shop_app_thank_you_separate(self):
        r = self.plan(channel="shop_app", event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="thank_you_unconditional")
        self.assertIsNotNone(r["separate_message"])
        self.assertEqual(r["plan"]["incentive_mode_effective"], "none")

    def test_order_states_ineligible(self):
        for state in ("returned", "refund_pending", "dispute_open", "canceled"):
            r = self.plan(order_state=state)
            self.assertFalse(r["plan"]["eligible"], msg=state)
            self.assertEqual(r["plan"]["steps"], [])
            self.assertIn(f"ORDER_STATE_{state.upper()}", [x["code"] for x in r["plan"]["ineligible_reasons"]])

    def test_in_transit_delivery_event_ineligible(self):
        r = self.plan(order_state="in_transit", event="order_delivered", category="retail")
        self.assertFalse(r["plan"]["eligible"])
        self.assertIn("ORDER_NOT_DELIVERED_YET", [x["code"] for x in r["plan"]["ineligible_reasons"]])

    def test_order_paid_hold(self):
        r = self.plan(event="order_paid")
        self.assertFalse(r["plan"]["eligible"])
        self.assertIn("ORDER_PAID_NOT_A_REVIEW_MOMENT", [x["code"] for x in r["plan"]["ineligible_reasons"]])
        self.assertEqual(r["timing"]["band"], "hold")
        self.assertEqual(r["timing"]["hold"]["code"], "ORDER_PAID_NOT_A_REVIEW_MOMENT")
        self.assertIsNone(r["timing"]["best_send_at"])

    def test_already_reviewed_ineligible(self):
        r = self.plan(has_reviewed=True)
        self.assertFalse(r["plan"]["eligible"])
        self.assertIn("ALREADY_REVIEWED", [x["code"] for x in r["plan"]["ineligible_reasons"]])

    def test_opted_out_ineligible(self):
        r = self.plan(customer={"consent_transactional": True, "consent_sms": True, "opted_out": True,
                                "has_email": True, "has_phone": True})
        self.assertFalse(r["plan"]["eligible"])
        self.assertIn("CUSTOMER_OPTED_OUT", [x["code"] for x in r["plan"]["ineligible_reasons"]])

    def test_no_contact_consent_ineligible(self):
        r = self.plan(customer={"consent_transactional": False, "consent_sms": False, "opted_out": False,
                                "has_email": True, "has_phone": True})
        self.assertFalse(r["plan"]["eligible"])
        self.assertIn("NO_CONTACT_CONSENT", [x["code"] for x in r["plan"]["ineligible_reasons"]])
        self.assertNotIn("CUSTOMER_DEFAULTS_ASSUMED", [w["code"] for w in r["warnings"]])

    def test_sms_path_requires_explicit_sms_consent(self):
        r = self.plan(customer={"consent_transactional": False, "consent_sms": True, "opted_out": False,
                                "has_email": False, "has_phone": True}, locale="en")
        self.assertTrue(r["plan"]["eligible"])
        self.assertEqual(r["plan"]["steps"][0]["channel"], "sms")
        self.assertTrue(r["compliance"]["opt_out_required"])
        self.assertIn("SMS_OPT_OUT_REQUIRED", [w["code"] for w in r["warnings"]])
        self.assertIn("STOP", r["compliance"]["opt_out_hint"]["en"])

    def test_email_preferred_over_sms(self):
        r = self.plan(customer={"consent_transactional": True, "consent_sms": True, "opted_out": False,
                                "has_email": True, "has_phone": True})
        self.assertEqual(r["plan"]["steps"][0]["channel"], "email")

    def test_customer_omitted_defaults_warning(self):
        r = self.plan()
        self.assertIn("CUSTOMER_DEFAULTS_ASSUMED", [w["code"] for w in r["warnings"]])
        self.assertEqual(r["plan"]["steps"][0]["channel"], "email")

    def test_max_reminders(self):
        r = self.plan(max_reminders=0)
        self.assertEqual(len(r["plan"]["steps"]), 1)
        r = self.plan(max_reminders=1)
        self.assertEqual(len(r["plan"]["steps"]), 2)
        self.assertEqual(r["plan"]["steps"][1]["offset_hours"], 24)

    def test_frequency_cap_trims_reminders(self):
        r = self.plan(prior_requests_30d=2, max_reminders=3)
        self.assertTrue(r["plan"]["eligible"])
        self.assertEqual(len(r["plan"]["steps"]), 2)  # 1 request + 1 reminder = 4 total
        self.assertIn("FREQUENCY_CAP_TRIMMED", [w["code"] for w in r["warnings"]])

    def test_frequency_cap_reached_ineligible(self):
        r = self.plan(prior_requests_30d=4)
        self.assertFalse(r["plan"]["eligible"])
        self.assertIn("FREQUENCY_CAP_REACHED", [x["code"] for x in r["plan"]["ineligible_reasons"]])

    def test_prior_requests_3_allows_only_request(self):
        r = self.plan(prior_requests_30d=3, max_reminders=3)
        self.assertTrue(r["plan"]["eligible"])
        self.assertEqual(len(r["plan"]["steps"]), 1)

    def test_custom_quiet_hours_shift(self):
        # visit +45m = 12:45, custom quiet hours 12:00-14:00 -> next day 10:00
        r = self.plan(event="visit_completed", occurred_at="2026-12-22T12:00:00-10:00",
                      category="restaurant", incentive_mode="none",
                      quiet_hours={"start": "12:00", "end": "14:00"})
        self.assertEqual(r["plan"]["steps"][0]["send_at"], "2026-12-23T10:00:00-10:00")
        self.assertIn("SHIFTED_OUT_OF_QUIET_HOURS", r["timing"]["reason_codes"])

    def test_reminders_stay_in_window(self):
        r = self.plan(event="visit_completed", occurred_at="2026-12-22T16:45:00-10:00",
                      category="restaurant", incentive_mode="none")
        send_times = [s["send_at"] for s in r["plan"]["steps"]]
        self.assertEqual(send_times, ["2026-12-22T17:30:00-10:00", "2026-12-23T17:30:00-10:00",
                                      "2026-12-25T17:30:00-10:00", "2026-12-29T17:30:00-10:00"])

    def test_intake_url_not_echoed(self):
        url = "https://acme.example/r/abc?token=SECRET-TOKEN-9876"
        r = self.plan(intake_url=url)
        blob = json.dumps(r, ensure_ascii=False)
        self.assertNotIn("SECRET-TOKEN-9876", blob)
        self.assertNotIn("acme.example", blob)
        self.assertEqual(r["input_summary"]["intake_url_chars"], len(url))
        self.assertEqual(r["input_summary"]["intake_url_sha256_prefix"],
                         hashlib.sha256(url.encode("utf-8")).hexdigest()[:12])

    def test_customer_flags_echo_booleans_only(self):
        r = self.plan()
        self.assertTrue(r["input_summary"]["customer_flags_supplied"] is False)

    def test_summary_ko_and_en(self):
        ko = self.plan(locale="ko")
        en = self.plan(locale="en")
        self.assertIn("단계", ko["summary"])
        self.assertIn("step", en["summary"])
        self.assertIn("한국어" if False else "단계", ko["summary"])

    def test_explain_localized(self):
        ko = self.plan(locale="ko")
        en = self.plan(locale="en")
        self.assertIn("배송 완료 후", ko["timing"]["explain"])
        self.assertIn("after delivery", en["timing"]["explain"])

    def test_errors(self):
        base = copy.deepcopy(PLAN_BASE)
        for key in ("channel", "event", "occurred_at", "timezone"):
            p = copy.deepcopy(base)
            del p[key]
            r = call(T.TOOL_PLAN, p)
            self.assertEqual(r["status"], "error", msg=key)
            self.assertEqual(r["error"]["code"], "missing_field")
            self.assertEqual(r["error"]["field"], key)
        cases = [
            ({"channel": "facebook"}, "invalid_channel", "channel"),
            ({"event": "refund_done"}, "invalid_event", "event"),
            ({"occurred_at": "2026-12-22 16:45"}, "invalid_datetime", "occurred_at"),
            ({"occurred_at": "2026-12-22T16:45:00"}, "invalid_datetime", "occurred_at"),
            ({"timezone": "Mars/Olympus"}, "invalid_timezone", "timezone"),
            ({"locale": "fr"}, "invalid_locale", "locale"),
            ({"category": "spaceship"}, "invalid_category", "category"),
            ({"order_state": "lost"}, "invalid_order_state", "order_state"),
            ({"incentive_mode": "five_star_bonus"}, "invalid_incentive_mode", "incentive_mode"),
            ({"incentive_pct": 51}, "value_out_of_range", "incentive_pct"),
            ({"max_reminders": 4}, "value_out_of_range", "max_reminders"),
            ({"max_reminders": "3"}, "invalid_type", "max_reminders"),
            ({"has_reviewed": "yes"}, "invalid_type", "has_reviewed"),
            ({"quiet_hours": {"start": "25:00"}}, "invalid_time", "quiet_hours.start"),
            ({"prior_requests_30d": -1}, "value_out_of_range", "prior_requests_30d"),
            ({"order_amount_usd": "lots"}, "invalid_type", "order_amount_usd"),
        ]
        for patch, code, field in cases:
            p = copy.deepcopy(base)
            p.update(patch)
            r = call(T.TOOL_PLAN, p)
            self.assertEqual(r["status"], "error", msg=str(patch))
            self.assertEqual(r["error"]["code"], code, msg=str(patch))
            self.assertEqual(r["error"]["field"], field, msg=str(patch))
            verify_receipt_envelope(self, r)


# --------------------------------------------------------------------------- #
# 4. get_legal_templates
# --------------------------------------------------------------------------- #

SUBSTITUTIONS = {
    "{first_name}": "Jane", "{store}": "Acme", "{owner_name}": "Sam",
    "{intake_url}": "https://acme.example/r/abc",
    "{google_review_link}": "https://g.page/r/acme",
    "{shop_review_url}": "https://shop.acme/x",
    "{business_contact}": "help@acme.example",
    "{pct}": "10",
}
REQUEST_KINDS = ("first_request", "reminder_1", "reminder_2", "reminder_3")


def fill(template: str) -> str:
    out = template
    for k, v in SUBSTITUTIONS.items():
        out = out.replace(k, v)
    return out


class TestLegalTemplates(unittest.TestCase):

    def test_cafe_own_site_photo_ko(self):
        r = call(T.TOOL_TEMPLATES, T.EXAMPLES[T.TOOL_TEMPLATES])
        verify_receipt_envelope(self, r)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["industry"], "cafe")
        self.assertEqual(r["channel"], "own_site")
        self.assertEqual(r["incentive_mode_effective"], "neutral_photo_reward")
        self.assertTrue(r["badge_required"])
        self.assertIn("10%", r["badge_text"]["ko"])
        self.assertFalse(r["incentive_locked"])
        self.assertTrue(r["review_requests_allowed"])
        kinds = [t["kind"] for t in r["templates"]]
        for k in ("first_request", "reminder_1", "reminder_2", "reminder_3", "widget_card",
                  "thank_you_separate", "owner_message"):
            self.assertIn(k, kinds)
        req = next(t for t in r["templates"] if t["kind"] == "first_request")
        self.assertIn("{intake_url}", req["en"])
        self.assertIn("수신거부", req["ko"])
        self.assertIn("어떤 별점이든", req["ko"])
        self.assertIsNotNone(req["badge_text"])
        self.assertTrue(req["sendable"])
        self.assertIn("별점과 무관", req["ko"])
        owner = next(t for t in r["templates"] if t["kind"] == "owner_message")
        self.assertIn("{owner_name}", owner["ko"])
        self.assertIn("{store}", owner["ko"])

    def test_five_industries_labels_and_sequence_meta(self):
        expected = {"cafe": ("restaurant", "visit_completed"),
                    "local_service": ("service", "service_completed"),
                    "ecommerce": ("retail", "order_delivered"),
                    "salon": ("beauty", "visit_completed"),
                    "digital": ("digital", "order_fulfilled")}
        for industry, (cat, event) in expected.items():
            r = call(T.TOOL_TEMPLATES, {"industry": industry, "channel": "own_site", "locale": "en"})
            self.assertEqual(r["sequence_category"], cat, msg=industry)
            self.assertEqual(r["default_event"], event, msg=industry)
            self.assertTrue(r["industry_label"]["en"] and r["industry_label"]["ko"])
            self.assertEqual(r["incentive_mode_effective"], "none")
            self.assertFalse(r["badge_required"])
            req = next(t for t in r["templates"] if t["kind"] == "first_request")
            self.assertIn("{intake_url}", req["en"])
            self.assertNotIn("10%", req["en"])

    def test_industry_aliases(self):
        for alias, canon in (("restaurant", "cafe"), ("beauty", "salon"), ("retail", "ecommerce"),
                             ("service", "local_service"), ("software", "digital")):
            r = call(T.TOOL_TEMPLATES, {"industry": alias})
            self.assertEqual(r["industry"], canon, msg=alias)

    def test_google_locks_incentive_and_stays_neutral(self):
        r = call(T.TOOL_TEMPLATES, {"industry": "ecommerce", "channel": "google",
                                    "incentive_mode": "neutral_photo_reward", "percent": 10, "locale": "en"})
        self.assertTrue(r["incentive_locked"])
        self.assertEqual(r["locked_reasons"], ["PLATFORM_PROHIBITS_INCENTIVE"])
        self.assertEqual(r["incentive_mode_effective"], "none")
        self.assertIsNone(r["incentive_percent"])
        self.assertFalse(r["badge_required"])
        self.assertIsNone(r["badge_text"])
        req = next(t for t in r["templates"] if t["kind"] == "first_request")
        self.assertNotIn("%", req["en"])
        self.assertNotIn("reward", req["en"].lower())
        self.assertIn("{google_review_link}", req["en"])
        # thanks coupon is allowed only as a separate message
        self.assertIn("thank_you_separate", [t["kind"] for t in r["templates"]])
        # no widget card for Google
        self.assertNotIn("widget_card", [t["kind"] for t in r["templates"]])

    def test_shop_app_locks_incentive(self):
        r = call(T.TOOL_TEMPLATES, {"industry": "salon", "channel": "shop_app",
                                    "incentive_mode": "neutral_store_discount", "locale": "ko"})
        self.assertTrue(r["incentive_locked"])
        self.assertEqual(r["locked_reasons"], ["SHOP_APP_INCENTIVE_PROHIBITED"])
        self.assertEqual(r["incentive_mode_effective"], "none")
        self.assertFalse(r["badge_required"])
        req = next(t for t in r["templates"] if t["kind"] == "first_request")
        self.assertIn("{shop_review_url}", req["ko"])

    def test_yelp_locked_notice_and_public_reply(self):
        r = call(T.TOOL_TEMPLATES, {"industry": "cafe", "channel": "yelp", "locale": "ko"})
        self.assertFalse(r["review_requests_allowed"])
        self.assertIn("YELP_REQUEST_PROHIBITED", r["locked_reasons"])
        kinds = [t["kind"] for t in r["templates"]]
        self.assertEqual(kinds, ["blocked_notice", "public_reply"])
        notice = r["templates"][0]
        self.assertFalse(notice["sendable"])
        self.assertIn("Yelp", notice["ko"])
        reply = r["templates"][1]
        self.assertTrue(reply["sendable"])
        self.assertIn("{business_contact}", reply["ko"])

    def test_amazon_locked_notice(self):
        r = call(T.TOOL_TEMPLATES, {"industry": "digital", "channel": "amazon",
                                    "incentive_mode": "neutral_photo_reward", "locale": "en"})
        self.assertFalse(r["review_requests_allowed"])
        self.assertIn("AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED", r["locked_reasons"])
        self.assertEqual(r["templates"][0]["kind"], "blocked_notice")
        self.assertFalse(r["templates"][0]["sendable"])
        self.assertIn("Amazon", r["templates"][0]["en"])

    def test_own_site_thank_you_template_has_badge(self):
        r = call(T.TOOL_TEMPLATES, {"industry": "cafe", "channel": "own_site",
                                    "incentive_mode": "thank_you_unconditional", "percent": 10, "locale": "en"})
        self.assertEqual(r["incentive_mode_effective"], "none")
        self.assertFalse(r["badge_required"])
        thank = next(t for t in r["templates"] if t["kind"] == "thank_you_separate")
        self.assertIsNotNone(thank["badge_text"])
        self.assertIn("no review needed", thank["en"])
        self.assertIn("Unsubscribe", thank["en"])
        self.assertIn("리뷰는 전혀 필요 없어요", thank["ko"])

    def test_required_disclosures_and_do_not_say(self):
        r = call(T.TOOL_TEMPLATES, {"industry": "local_service", "channel": "own_site", "locale": "en"})
        self.assertGreaterEqual(len(r["required_disclosures"]), 5)
        self.assertGreaterEqual(len(r["do_not_say"]), 5)
        self.assertGreaterEqual(len(r["source_basis"]), 8)
        self.assertIn("{first_name}", r["placeholders"])
        self.assertIn("16 CFR 465.4", r["source_basis"])
        self.assertTrue(all(d["en"] and d["ko"] and d["why_en"] and d["why_ko"] for d in r["do_not_say"]))

    def test_every_sendable_template_passes_engine(self):
        """All 5 industries x 5 channels x 4 modes x 2 locales: every request/reminder/thank-you
        template must be clean under the RC-001..RC-016 engine."""
        checked = 0
        for industry, channel, mode, locale in itertools.product(
                ["cafe", "local_service", "ecommerce", "salon", "digital"],
                ["own_site", "google", "yelp", "amazon", "shop_app"],
                ["none", "neutral_store_discount", "neutral_photo_reward", "thank_you_unconditional"],
                ["en", "ko"]):
            out = call(T.TOOL_TEMPLATES, {"industry": industry, "channel": channel, "locale": locale,
                                          "incentive_mode": mode, "percent": 10})
            self.assertEqual(out["status"], "ok")
            eff = out["incentive_mode_effective"]
            for t in out["templates"]:
                if not t["sendable"]:
                    continue
                text = fill(t[locale])
                if t["kind"] in REQUEST_KINDS:
                    badge_included = eff in ("neutral_store_discount", "neutral_photo_reward")
                    payload = {
                        "platform": channel,
                        "target": TARGET_BY_CHANNEL[channel],
                        "jurisdiction": "KR" if locale == "ko" else "US",
                        "incentive": {"mode": eff, **({"percent": 10} if eff != "none" else {})},
                        "message": {"channel": "email", "locale": locale, "text": text},
                        "disclosure": {"badge_required": badge_included, "badge_included": badge_included},
                    }
                    if channel == "google":
                        payload["audience"] = {"segment": "all_customers"}
                    res = E.check_incentive_compliance(payload)
                    checked += 1
                    self.assertEqual(res["status"], "ok", msg=(industry, channel, eff, locale, t["id"]))
                    self.assertIn(res["verdict"], ("allow", "allow_with_disclosure"),
                                  msg=f"{industry}/{channel}/{mode}/{locale}/{t['id']} -> {res['verdict']} "
                                      f"{[(v['id'], v['detail']) for v in res['violations']]}")
                    if badge_included:
                        self.assertEqual(res["verdict"], "allow_with_disclosure")
                        self.assertTrue(res["badge_satisfied"])
                elif t["kind"] == "thank_you_separate":
                    payload = {
                        "platform": channel,
                        "target": TARGET_BY_CHANNEL[channel],
                        "jurisdiction": "KR" if locale == "ko" else "US",
                        "incentive": {"mode": "thank_you_unconditional", "percent": 10, "condition": "none",
                                      "all_buyers": True, "unconditional": True},
                        "message": {"channel": "email", "locale": locale, "text": text},
                        "disclosure": {"badge_required": True, "badge_included": True},
                    }
                    if channel == "google":
                        payload["audience"] = {"segment": "all_customers"}
                    res = E.check_incentive_compliance(payload)
                    checked += 1
                    self.assertEqual(res["status"], "ok")
                    self.assertEqual(res["verdict"], "allow_with_disclosure",
                                     msg=f"{industry}/{channel}/{locale}/{t['id']} -> {res['verdict']}")
        self.assertEqual(checked, 600)

    def test_unknown_placeholder_check(self):
        import re
        allowed = set(T.TEMPLATES_DATA["placeholders"])
        pattern = re.compile(r"\{[a-z_]+\}")
        for industry in T.TEMPLATES_DATA["industries"]:
            for channel in ["own_site", "google", "shop_app", "yelp", "amazon"]:
                for mode in ["none", "neutral_photo_reward", "thank_you_unconditional"]:
                    out = call(T.TOOL_TEMPLATES, {"industry": industry, "channel": channel,
                                                  "incentive_mode": mode})
                    for t in out["templates"]:
                        for loc in ("en", "ko"):
                            for ph in pattern.findall(t[loc]):
                                self.assertIn(ph, allowed, msg=f"{ph} in {industry}/{channel}/{t['id']}")

    def test_errors(self):
        r = call(T.TOOL_TEMPLATES, {})
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "missing_field")
        self.assertEqual(r["error"]["field"], "industry")
        cases = [
            ({"industry": "spaceship"}, "invalid_industry", "industry"),
            ({"industry": "cafe", "channel": "tiktok"}, "invalid_channel", "channel"),
            ({"industry": "cafe", "locale": "jp"}, "invalid_locale", "locale"),
            ({"industry": "cafe", "incentive_mode": "five_star"}, "invalid_incentive_mode", "incentive_mode"),
            ({"industry": "cafe", "percent": 51}, "value_out_of_range", "percent"),
            ({"industry": "cafe", "percent": "ten"}, "invalid_type", "percent"),
        ]
        for patch, code, field in cases:
            r = call(T.TOOL_TEMPLATES, patch)
            self.assertEqual(r["status"], "error", msg=str(patch))
            self.assertEqual(r["error"]["code"], code, msg=str(patch))
            self.assertEqual(r["error"]["field"], field, msg=str(patch))
            verify_receipt_envelope(self, r)

    def test_determinism(self):
        args = {"industry": "salon", "channel": "own_site", "locale": "ko",
                "incentive_mode": "neutral_store_discount", "percent": 12.5}
        a = call(T.TOOL_TEMPLATES, args)
        b = call(T.TOOL_TEMPLATES, {"percent": 12.5, "locale": "ko", "incentive_mode": "next_order_pct",
                                     "channel": "own_site", "industry": "beauty"})
        self.assertEqual(a["receipt_hash"], b["receipt_hash"])
        self.assertIn("12.5%", a["badge_text"]["en"])
        c = call(T.TOOL_TEMPLATES, dict(args, percent=15))
        self.assertNotEqual(a["receipt_hash"], c["receipt_hash"])


# --------------------------------------------------------------------------- #
# 5. score_send_timing
# --------------------------------------------------------------------------- #

class TestScoreSendTiming(unittest.TestCase):

    def score(self, **kwargs):
        args = copy.deepcopy(T.EXAMPLES[T.TOOL_TIMING])
        args.update(kwargs)
        return call(T.TOOL_TIMING, args)

    def test_example_restaurant_hot(self):
        r = self.score()
        verify_receipt_envelope(self, r)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["score"], 94)
        self.assertEqual(r["band"], "hot")
        self.assertEqual(r["best_send_at"], "2026-12-22T17:30:00-10:00")
        self.assertEqual(r["candidates"], ["2026-12-22T17:30:00-10:00", "2026-12-23T10:00:00-10:00"])
        self.assertIn("BASE_DELAY_45M", r["reason_codes"])
        self.assertIn("WITHIN_EVENING_WINDOW", r["reason_codes"])
        self.assertIn("NO_FREQUENCY_CAP", r["reason_codes"])
        self.assertIsNone(r["hold"])
        self.assertEqual(r["base_delay_minutes"], 45)
        self.assertEqual(r["raw_send_at"], "2026-12-22T17:30:00-10:00")
        self.assertTrue(all(c["passed"] for c in r["checks"]))
        self.assertIn("17:30", r["explain"])

    def test_delivery_shifted_out_of_quiet_hours(self):
        r = self.score(event="order_delivered", occurred_at="2026-12-22T18:30:00-10:00",
                       category="retail", locale="en")
        self.assertEqual(r["raw_send_at"], "2026-12-23T06:30:00-10:00")
        self.assertEqual(r["best_send_at"], "2026-12-23T10:00:00-10:00")
        self.assertEqual(r["score"], 71)
        self.assertEqual(r["band"], "good")
        self.assertIn("SHIFTED_OUT_OF_QUIET_HOURS", r["reason_codes"])
        self.assertTrue(r["quiet_hours"]["raw_in_quiet_hours"])
        self.assertFalse(r["quiet_hours"]["best_in_quiet_hours"])
        self.assertEqual(r["quiet_hours"]["start"], "20:00")
        self.assertEqual(r["quiet_hours"]["end"], "09:00")

    def test_shifted_to_next_window_when_outside_window(self):
        # 09:01 + 45m = 09:46 -> not quiet, before the 10:00 window -> same-day 10:00 window start
        r = self.score(event="visit_completed", occurred_at="2026-12-22T09:01:00-10:00",
                       category="restaurant", locale="en")
        self.assertEqual(r["raw_send_at"], "2026-12-22T09:46:00-10:00")
        self.assertEqual(r["best_send_at"], "2026-12-22T10:00:00-10:00")
        self.assertIn("SHIFTED_TO_NEXT_WINDOW", r["reason_codes"])
        self.assertEqual(r["score"], 71)

    def test_late_evening_event_shifted_to_quiet_hours(self):
        # 19:30 + 45m = 20:15 -> quiet hours -> next day 10:00
        r = self.score(event="visit_completed", occurred_at="2026-12-22T19:30:00-10:00",
                       category="restaurant")
        self.assertEqual(r["raw_send_at"], "2026-12-22T20:15:00-10:00")
        self.assertEqual(r["best_send_at"], "2026-12-23T10:00:00-10:00")
        self.assertIn("SHIFTED_OUT_OF_QUIET_HOURS", r["reason_codes"])

    def test_window_boundaries(self):
        # 19:30 is the inclusive end of the window: service_completed 17:30 +2h = 19:30 -> stays
        r = self.score(event="service_completed", occurred_at="2026-12-22T17:30:00-10:00",
                       category="service", locale="en")
        self.assertEqual(r["best_send_at"], "2026-12-22T19:30:00-10:00")
        self.assertIn("WITHIN_SEND_WINDOW", r["reason_codes"])
        self.assertIn("WITHIN_EVENING_WINDOW", r["reason_codes"])

    def test_daytime_send_hot_without_evening(self):
        r = self.score(event="service_completed", occurred_at="2026-12-22T13:00:00-05:00",
                       timezone="America/New_York", category="home_services")
        self.assertEqual(r["best_send_at"], "2026-12-22T15:00:00-05:00")
        self.assertEqual(r["score"], 86)
        self.assertEqual(r["band"], "hot")
        self.assertIn("WITHIN_SEND_WINDOW", r["reason_codes"])
        self.assertNotIn("WITHIN_EVENING_WINDOW", r["reason_codes"])

    def test_digital_fulfillment_1h(self):
        r = self.score(event="order_fulfilled", occurred_at="2026-12-22T13:00:00-10:00",
                       category="digital")
        self.assertEqual(r["base_delay_minutes"], 60)
        self.assertEqual(r["best_send_at"], "2026-12-22T14:00:00-10:00")
        self.assertIn("BASE_DELAY_1H", r["reason_codes"])

    def test_beauty_delivery_48h(self):
        r = self.score(event="order_delivered", occurred_at="2026-12-22T11:00:00-10:00",
                       category="beauty")
        self.assertEqual(r["base_delay_minutes"], 2880)
        self.assertEqual(r["best_send_at"], "2026-12-24T11:00:00-10:00")
        self.assertIn("BASE_DELAY_48H", r["reason_codes"])

    def test_apparel_delivery_72h_and_quiet_shift(self):
        r = self.score(event="order_delivered", occurred_at="2026-12-22T08:15:00-05:00",
                       timezone="America/New_York", category="apparel")
        self.assertEqual(r["base_delay_minutes"], 4320)
        self.assertEqual(r["raw_send_at"], "2026-12-25T08:15:00-05:00")
        self.assertEqual(r["best_send_at"], "2026-12-25T10:00:00-05:00")
        self.assertIn("BASE_DELAY_72H", r["reason_codes"])

    def test_ticket_resolved_24h(self):
        r = self.score(event="ticket_resolved", occurred_at="2026-12-22T10:30:00-10:00",
                       category="retail")
        self.assertEqual(r["base_delay_minutes"], 1440)
        self.assertEqual(r["best_send_at"], "2026-12-23T10:30:00-10:00")

    def test_frequency_cap_hold(self):
        r = self.score(request_count_30d=4)
        self.assertEqual(r["band"], "hold")
        self.assertEqual(r["score"], 20)
        self.assertEqual(r["hold"]["code"], "FREQUENCY_CAP_REACHED")
        self.assertTrue(r["frequency"]["exceeded"])
        self.assertEqual(r["frequency"]["remaining"], 0)
        self.assertIn("FREQUENCY_CAP_REACHED", r["reason_codes"])
        checks = {c["code"]: c["passed"] for c in r["checks"]}
        self.assertFalse(checks["FREQUENCY_CAP_OK"])

    def test_frequency_cap_near(self):
        r = self.score(request_count_30d=3)
        self.assertIn("FREQUENCY_CAP_NEAR", r["reason_codes"])
        self.assertNotIn("NO_FREQUENCY_CAP", r["reason_codes"])
        self.assertEqual(r["frequency"]["remaining"], 1)
        self.assertEqual(r["score"], 88)  # 55 + 25 + 8, no +6
        self.assertEqual(r["band"], "hot")

    def test_prior_opens_penalties(self):
        base = self.score()
        one = self.score(prior_opens=1)
        three = self.score(prior_opens=3)
        self.assertEqual(one["score"], base["score"] - 3)
        self.assertEqual(three["score"], base["score"] - 10)
        self.assertIn("PRIOR_OPENS_NOTED", one["reason_codes"])
        self.assertIn("PRIOR_OPENS_HIGH", three["reason_codes"])
        self.assertFalse({c["code"]: c["passed"] for c in three["checks"]}["PRIOR_OPENS_OK"])

    def test_order_paid_hold(self):
        r = self.score(event="order_paid")
        self.assertEqual(r["band"], "hold")
        self.assertEqual(r["hold"]["code"], "ORDER_PAID_NOT_A_REVIEW_MOMENT")
        self.assertIsNone(r["best_send_at"])
        self.assertEqual(r["candidates"], [])
        self.assertEqual(r["score"], 20)

    def test_qr_channel_skips_quiet_hours(self):
        r = self.score(event="visit_completed", occurred_at="2026-12-22T21:00:00-10:00",
                       category="restaurant", channel="qr", locale="en")
        self.assertIn("QR_NO_SEND_TIME_CONSTRAINT", r["reason_codes"])
        self.assertEqual(r["best_send_at"], "2026-12-22T21:45:00-10:00")
        self.assertFalse(r["quiet_hours"]["applies"])
        self.assertEqual(r["band"], "hot")
        self.assertTrue({c["code"]: c["passed"] for c in r["checks"]}["SEND_WINDOW_OK"])

    def test_sms_channel_warning(self):
        r = self.score(channel="sms", locale="en")
        self.assertIn("SMS_REQUIRES_CONSENT", [w["code"] for w in r["warnings"]])
        self.assertEqual(r["score"], 94)

    def test_custom_quiet_hours_inside_day(self):
        r = self.score(event="visit_completed", occurred_at="2026-12-22T12:00:00-10:00",
                       category="restaurant", quiet_hours={"start": "12:00", "end": "14:00"})
        self.assertEqual(r["best_send_at"], "2026-12-23T10:00:00-10:00")
        self.assertIn("SHIFTED_OUT_OF_QUIET_HOURS", r["reason_codes"])
        self.assertEqual(r["quiet_hours"]["start"], "12:00")
        self.assertEqual(r["quiet_hours"]["end"], "14:00")

    def test_utc_input_and_other_timezone(self):
        r = self.score(occurred_at="2026-12-23T02:45:00Z", timezone="Pacific/Honolulu")
        self.assertEqual(r["occurred_at_local"], "2026-12-22T16:45:00-10:00")
        self.assertEqual(r["best_send_at"], "2026-12-22T17:30:00-10:00")

    def test_explain_ko(self):
        r = self.score(locale="ko")
        self.assertIn("식당·카페", r["explain"])
        self.assertIn("17:30", r["explain"])

    def test_errors(self):
        base = copy.deepcopy(T.EXAMPLES[T.TOOL_TIMING])
        for key in ("event", "occurred_at", "timezone", "category"):
            p = copy.deepcopy(base)
            del p[key]
            r = call(T.TOOL_TIMING, p)
            self.assertEqual(r["status"], "error", msg=key)
            self.assertEqual(r["error"]["code"], "missing_field")
            self.assertEqual(r["error"]["field"], key)
        cases = [
            ({"event": "lunch"}, "invalid_event", "event"),
            ({"occurred_at": "yesterday"}, "invalid_datetime", "occurred_at"),
            ({"occurred_at": "2026-12-22T16:45:00"}, "invalid_datetime", "occurred_at"),
            ({"timezone": "Nowhere/City"}, "invalid_timezone", "timezone"),
            ({"category": "rocket"}, "invalid_category", "category"),
            ({"channel": "pigeon"}, "invalid_channel", "channel"),
            ({"locale": "de"}, "invalid_locale", "locale"),
            ({"prior_opens": -1}, "value_out_of_range", "prior_opens"),
            ({"request_count_30d": "four"}, "invalid_type", "request_count_30d"),
            ({"quiet_hours": {"end": "9am"}}, "invalid_time", "quiet_hours.end"),
        ]
        for patch, code, field in cases:
            p = copy.deepcopy(base)
            p.update(patch)
            r = call(T.TOOL_TIMING, p)
            self.assertEqual(r["status"], "error", msg=str(patch))
            self.assertEqual(r["error"]["code"], code, msg=str(patch))
            self.assertEqual(r["error"]["field"], field, msg=str(patch))
            verify_receipt_envelope(self, r)

    def test_quiet_hours_defaults_in_output(self):
        r = self.score()
        self.assertEqual(r["quiet_hours"]["start"], "20:00")
        self.assertEqual(r["quiet_hours"]["end"], "09:00")
        self.assertEqual(r["frequency"]["cap"], 4)


# --------------------------------------------------------------------------- #
# 6. Determinism, hashing, PII, unknown tools (all 4 tools)
# --------------------------------------------------------------------------- #

class TestDeterminismAndPrivacy(unittest.TestCase):

    def test_all_tools_byte_identical_and_hash_stable(self):
        for tool in T.TOOL_NAMES:
            args = T.EXAMPLES[tool]
            a = call(tool, args)
            b = call(tool, copy.deepcopy(args))
            self.assertEqual(canon(a), canon(b), msg=tool)
            self.assertEqual(a["receipt_hash"], b["receipt_hash"], msg=tool)
            verify_receipt_envelope(self, a)

    def test_key_order_does_not_change_hash(self):
        args = T.EXAMPLES[T.TOOL_CHECK]
        reversed_args = {k: args[k] for k in reversed(list(args))}
        a = call(T.TOOL_CHECK, args)
        b = call(T.TOOL_CHECK, reversed_args)
        self.assertEqual(a["receipt_hash"], b["receipt_hash"])
        self.assertEqual(canon(a), canon(b))

    def test_different_input_changes_hash(self):
        a = call(T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING])
        b = call(T.TOOL_TIMING, {**T.EXAMPLES[T.TOOL_TIMING], "channel": "sms"})
        self.assertNotEqual(a["receipt_hash"], b["receipt_hash"])
        c = call(T.TOOL_PLAN, T.EXAMPLES[T.TOOL_PLAN])
        d = call(T.TOOL_PLAN, {**T.EXAMPLES[T.TOOL_PLAN], "max_reminders": 1})
        self.assertNotEqual(c["receipt_hash"], d["receipt_hash"])

    def test_error_receipts_deterministic(self):
        for tool in T.TOOL_NAMES:
            a = call(tool, {})
            b = call(tool, {})
            self.assertEqual(a["status"], "error", msg=tool)
            self.assertEqual(canon(a), canon(b), msg=tool)
            verify_receipt_envelope(self, a)

    def test_input_is_not_mutated(self):
        for tool in T.TOOL_NAMES:
            args = copy.deepcopy(T.EXAMPLES[tool])
            snapshot = copy.deepcopy(args)
            call(tool, args)
            self.assertEqual(args, snapshot, msg=tool)

    def test_unknown_tool(self):
        r = call("delete_everything", {})
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "unknown_tool")
        self.assertIn("check_incentive_compliance", r["error"]["message"])
        verify_receipt_envelope(self, r)

    def test_invalid_arguments_type(self):
        for bad in (["x"], "text", 42):
            r = call(T.TOOL_PLAN, bad)
            self.assertEqual(r["status"], "error")
            self.assertEqual(r["error"]["code"], "invalid_arguments")

    def test_no_raw_text_anywhere(self):
        secret_email = "privacy-test-user@example.org"
        payload = make_payload(
            f"Hi {secret_email}, thanks! Share an honest review — any rating is welcome. · Unsubscribe",
            mode="none")
        r = call(T.TOOL_CHECK, payload)
        self.assertNotIn(secret_email, json.dumps(r, ensure_ascii=False))
        plan = call(T.TOOL_PLAN, {**T.EXAMPLES[T.TOOL_PLAN],
                                  "intake_url": "https://x.example/r?token=LEAKME123"})
        self.assertNotIn("LEAKME123", json.dumps(plan, ensure_ascii=False))

    def test_dataset_summary(self):
        s = T.dataset_summary()
        self.assertEqual(s["rules"], 16)
        self.assertEqual(s["matrix_cells"], 20)
        self.assertEqual(len(s["industries"]), 5)
        self.assertEqual(len(s["channels"]), 5)


# --------------------------------------------------------------------------- #
# 7. Free daily quota unit tests
# --------------------------------------------------------------------------- #

class TestFreeDailyQuota(unittest.TestCase):

    def test_three_free_calls_per_utc_day(self):
        q = S.FreeDailyQuota(3)
        now = datetime(2026, 12, 24, 22, 0, 0, tzinfo=timezone.utc)
        for i in range(3):
            st = q.check_and_consume("ip:1.2.3.4", now)
            self.assertTrue(st["allowed"], msg=i)
            self.assertEqual(st["used"], i + 1)
            self.assertEqual(st["limit"], 3)
        st = q.check_and_consume("ip:1.2.3.4", now)
        self.assertFalse(st["allowed"])
        self.assertEqual(st["used"], 3)
        self.assertEqual(st["remaining"], 0)
        self.assertEqual(st["resets_at"], "2026-12-25T00:00:00Z")
        self.assertEqual(st["retry_after_seconds"], 7201)

    def test_different_keys_are_independent(self):
        q = S.FreeDailyQuota(3)
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        for _ in range(3):
            q.check_and_consume("ip:a", now)
        self.assertFalse(q.check_and_consume("ip:a", now)["allowed"])
        self.assertTrue(q.check_and_consume("ip:b", now)["allowed"])

    def test_resets_at_utc_midnight(self):
        q = S.FreeDailyQuota(3)
        day1 = datetime(2026, 12, 24, 23, 59, 0, tzinfo=timezone.utc)
        day2 = datetime(2026, 12, 25, 0, 0, 1, tzinfo=timezone.utc)
        for _ in range(3):
            q.check_and_consume("ip:a", day1)
        self.assertFalse(q.check_and_consume("ip:a", day1)["allowed"])
        st = q.check_and_consume("ip:a", day2)
        self.assertTrue(st["allowed"])
        self.assertEqual(st["used"], 1)
        self.assertEqual(st["remaining"], 2)

    def test_peek_does_not_consume(self):
        q = S.FreeDailyQuota(3)
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        for _ in range(4):
            self.assertTrue(q.peek("ip:a", now)["allowed"])
        self.assertEqual(q.peek("ip:a", now)["used"], 0)

    def test_zero_limit_is_unlimited(self):
        q = S.FreeDailyQuota(0)
        now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        for _ in range(10):
            st = q.check_and_consume("ip:a", now)
            self.assertTrue(st["allowed"])
            self.assertTrue(st["unlimited"])
            self.assertIsNone(st["remaining"])


# --------------------------------------------------------------------------- #
# 8. HTTP / MCP JSON-RPC tests
# --------------------------------------------------------------------------- #

def _start_server(cfg: S.Config):
    srv = S.ReviewCollectorHTTPServer(("127.0.0.1", 0), cfg)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, port


def _stop_server(srv):
    srv.shutdown()
    srv.server_close()


def http_request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    out_headers = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, out_headers, raw


def rpc(port, method, params=None, rid=1, headers=None):
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return http_request(port, "POST", "/mcp", msg, headers=headers)


def call_http(port, tool, args, rid=1, headers=None):
    return rpc(port, "tools/call", {"name": tool, "arguments": args}, rid=rid, headers=headers)


class TestHttpMcp(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cfg = S.Config(host="127.0.0.1", port=0, free_calls_per_day=0,
                           rate_limit_enabled=False)
        cls.srv, cls.port = _start_server(cls.cfg)

    @classmethod
    def tearDownClass(cls):
        _stop_server(cls.srv)

    # --- GET endpoints ----------------------------------------------------

    def test_health(self):
        status, headers, raw = http_request(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("access-control-allow-origin"), "*")
        body = json.loads(raw)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["service"], "review-collector")
        self.assertEqual(body["tools"], T.TOOL_NAMES)
        self.assertEqual(body["free_calls_per_day"], 0)
        self.assertEqual(body["upgrade_mode"], "off")
        self.assertFalse(body["paid_plans"])
        self.assertFalse(body["checkout_links"])
        self.assertEqual(body["dataset"]["rules"], 16)
        self.assertTrue(body["cors"])

    def test_llms_txt(self):
        status, headers, raw = http_request(self.port, "GET", "/llms.txt")
        self.assertEqual(status, 200)
        self.assertIn("text/plain", headers["content-type"])
        text = raw.decode("utf-8")
        self.assertIn("# Review Collector Guard MCP", text)
        for tool in T.TOOL_NAMES:
            self.assertIn(tool, text)
        self.assertIn("RC-001", text)
        self.assertIn("20:00", text)
        self.assertIn("no paid plans", text)

    def test_server_card(self):
        status, headers, raw = http_request(self.port, "GET", "/.well-known/mcp/server-card.json")
        self.assertEqual(status, 200)
        card = json.loads(raw)
        self.assertEqual(card["name"], "review-collector")
        self.assertEqual(card["transport"], "streamable-http")
        self.assertEqual(card["endpoint"], "/mcp")
        self.assertEqual(card["auth"], "none")
        self.assertEqual([t["name"] for t in card["tools"]], T.TOOL_NAMES)
        self.assertFalse(card["free_plan"]["paid_plans"])
        self.assertEqual(card["free_plan"]["upgrade_mode"], "off")

    def test_index_html_and_json(self):
        status, headers, raw = http_request(self.port, "GET", "/", headers={"Accept": "text/html"})
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        html = raw.decode("utf-8")
        self.assertIn("Review Collector Guard MCP", html)
        for tool in T.TOOL_NAMES:
            self.assertIn(tool, html)
        status, headers, raw = http_request(self.port, "GET", "/?format=json",
                                            headers={"Accept": "application/json"})
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers["content-type"])
        body = json.loads(raw)
        self.assertEqual(body["service"], "review-collector")
        self.assertEqual(body["tools"], T.TOOL_NAMES)

    def test_get_mcp_info(self):
        status, _, raw = http_request(self.port, "GET", "/mcp")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["tools"], T.TOOL_NAMES)

    def test_robots_txt(self):
        status, _, raw = http_request(self.port, "GET", "/robots.txt")
        self.assertEqual(status, 200)
        self.assertIn(b"Allow: /", raw)

    def test_404_has_cors(self):
        status, headers, _ = http_request(self.port, "GET", "/nope")
        self.assertEqual(status, 404)
        self.assertEqual(headers.get("access-control-allow-origin"), "*")

    # --- CORS preflight -----------------------------------------------------

    def test_options_preflight(self):
        status, headers, raw = http_request(self.port, "OPTIONS", "/mcp", headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,mcp-session-id",
        })
        self.assertEqual(status, 204)
        self.assertEqual(raw, b"")
        self.assertEqual(headers.get("access-control-allow-origin"), "*")
        self.assertIn("POST", headers.get("access-control-allow-methods", ""))
        self.assertIn("OPTIONS", headers.get("access-control-allow-methods", ""))
        allowed_headers = headers.get("access-control-allow-headers", "").lower()
        self.assertIn("content-type", allowed_headers)
        self.assertIn("mcp-session-id", allowed_headers)
        self.assertIn("x-client-key", allowed_headers)

    def test_cors_headers_on_post(self):
        status, headers, _ = rpc(self.port, "ping")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("access-control-allow-origin"), "*")

    # --- JSON-RPC handshake -------------------------------------------------

    def test_initialize(self):
        status, _, raw = rpc(self.port, "initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "unittest", "version": "1.0"},
        })
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertEqual(body["jsonrpc"], "2.0")
        self.assertEqual(body["id"], 1)
        result = body["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertEqual(result["serverInfo"]["name"], "review-collector")
        self.assertEqual(result["serverInfo"]["version"], "1.0.0")
        self.assertIn("tools", result["capabilities"])
        self.assertIn("check_incentive_compliance", result["instructions"])

    def test_initialize_negotiates_protocol_version(self):
        status, _, raw = rpc(self.port, "initialize", {"protocolVersion": "2024-11-05"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["result"]["protocolVersion"], "2024-11-05")

    def test_notifications_initialized_202(self):
        status, _, raw = http_request(self.port, "POST", "/mcp",
                                      {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(status, 202)
        self.assertEqual(raw, b"")

    def test_ping(self):
        status, _, raw = rpc(self.port, "ping")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["result"], {})

    def test_tools_list(self):
        status, _, raw = rpc(self.port, "tools/list")
        self.assertEqual(status, 200)
        tools = json.loads(raw)["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], T.TOOL_NAMES)
        for t in tools:
            self.assertTrue(t["description"])
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertTrue(t["inputSchema"]["required"])
            self.assertTrue(t["inputSchema"]["properties"])
            self.assertEqual(t["outputSchema"]["type"], "object")
            ann = t["annotations"]
            self.assertTrue(ann["readOnlyHint"])
            self.assertFalse(ann["destructiveHint"])
            self.assertTrue(ann["idempotentHint"])
            self.assertFalse(ann["openWorldHint"])

    def test_tools_call_check_block(self):
        status, _, raw = call_http(self.port, T.TOOL_CHECK, T.EXAMPLES[T.TOOL_CHECK])
        self.assertEqual(status, 200)
        body = json.loads(raw)
        result = body["result"]
        self.assertFalse(result["isError"])
        sc = result["structuredContent"]
        self.assertEqual(sc["verdict"], "block")
        self.assertEqual(sc["status"], "ok")
        self.assertEqual(sc["tool"], T.TOOL_CHECK)
        # content[0].text is the same JSON as structuredContent
        self.assertEqual(json.loads(result["content"][0]["text"]), sc)
        verify_receipt_envelope(self, sc)

    def test_tools_call_plan(self):
        status, _, raw = call_http(self.port, T.TOOL_PLAN, T.EXAMPLES[T.TOOL_PLAN])
        self.assertEqual(status, 200)
        result = json.loads(raw)["result"]
        self.assertFalse(result["isError"])
        sc = result["structuredContent"]
        self.assertTrue(sc["plan"]["eligible"])
        self.assertEqual(len(sc["plan"]["steps"]), 4)

    def test_tools_call_templates(self):
        status, _, raw = call_http(self.port, T.TOOL_TEMPLATES, T.EXAMPLES[T.TOOL_TEMPLATES])
        self.assertEqual(status, 200)
        sc = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(sc["industry"], "cafe")
        self.assertIn("templates", sc)

    def test_tools_call_timing(self):
        status, _, raw = call_http(self.port, T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING])
        self.assertEqual(status, 200)
        sc = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(sc["band"], "hot")
        self.assertEqual(sc["score"], 94)

    def test_tools_call_error_result_is_error_true(self):
        status, _, raw = call_http(self.port, T.TOOL_CHECK, {"platform": "own_site"})
        self.assertEqual(status, 200)
        result = json.loads(raw)["result"]
        self.assertTrue(result["isError"])
        sc = result["structuredContent"]
        self.assertEqual(sc["status"], "error")
        self.assertEqual(sc["error"]["code"], "missing_field")
        self.assertIn("legal_disclaimer", sc)
        self.assertEqual(len(sc["receipt_hash"]), 64)

    def test_tools_call_unknown_tool(self):
        status, _, raw = call_http(self.port, "no_such_tool", {})
        self.assertEqual(status, 200)
        result = json.loads(raw)["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["error"]["code"], "unknown_tool")

    def test_tools_call_prefixed_tool_name(self):
        status, _, raw = call_http(self.port, "review-collector/score_send_timing",
                                   T.EXAMPLES[T.TOOL_TIMING])
        self.assertEqual(status, 200)
        sc = json.loads(raw)["result"]["structuredContent"]
        self.assertEqual(sc["tool"], T.TOOL_TIMING)
        self.assertEqual(sc["status"], "ok")

    def test_tools_call_invalid_arguments_type(self):
        status, _, raw = rpc(self.port, "tools/call", {"name": T.TOOL_TIMING, "arguments": ["x"]})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["error"]["code"], -32602)

    def test_tools_call_missing_name(self):
        status, _, raw = rpc(self.port, "tools/call", {"arguments": {}})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["error"]["code"], -32602)

    def test_unknown_method(self):
        status, _, raw = rpc(self.port, "resources/list")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["error"]["code"], -32601)

    def test_parse_error(self):
        status, _, raw = http_request(self.port, "POST", "/mcp", "{not json")
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw)["error"]["code"], -32700)

    def test_invalid_request_object(self):
        status, _, raw = http_request(self.port, "POST", "/mcp", {"jsonrpc": "2.0", "id": 5})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["error"]["code"], -32600)

    def test_batch_request(self):
        batch = [
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]
        status, _, raw = http_request(self.port, "POST", "/mcp", batch)
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertEqual(len(body), 2)
        self.assertEqual(body[0]["id"], 1)
        self.assertEqual([t["name"] for t in body[1]["result"]["tools"]], T.TOOL_NAMES)

    def test_empty_batch(self):
        status, _, raw = http_request(self.port, "POST", "/mcp", [])
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(raw)["error"]["code"], -32600)

    def test_delete_mcp_204(self):
        status, _, raw = http_request(self.port, "DELETE", "/mcp")
        self.assertEqual(status, 204)
        self.assertEqual(raw, b"")

    def test_post_other_path_404(self):
        status, _, raw = http_request(self.port, "POST", "/other", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(status, 404)

    def test_head_health(self):
        status, headers, raw = http_request(self.port, "HEAD", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertGreater(int(headers["content-length"]), 10)


class TestHttpQuotaAndLimits(unittest.TestCase):

    def test_free_quota_429_after_three_calls(self):
        cfg = S.Config(host="127.0.0.1", port=0, free_calls_per_day=3, rate_limit_enabled=False)
        srv, port = _start_server(cfg)
        try:
            headers = {"X-Client-Key": "quota-client-1"}
            for i in range(3):
                status, _, raw = call_http(port, T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING],
                                           rid=i + 1, headers=headers)
                self.assertEqual(status, 200, msg=f"call {i}")
                self.assertFalse(json.loads(raw)["result"]["isError"])
            status, resp_headers, raw = call_http(port, T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING],
                                                  rid=4, headers=headers)
            self.assertEqual(status, 429)
            self.assertEqual(resp_headers.get("access-control-allow-origin"), "*")
            self.assertIn("retry-after", resp_headers)
            err = json.loads(raw)["error"]
            self.assertEqual(err["code"], -32030)
            self.assertEqual(err["data"]["code"], "free_quota_exceeded")
            self.assertEqual(err["data"]["limit"], 3)
            self.assertEqual(err["data"]["used"], 3)
            self.assertEqual(err["data"]["upgrade_mode"], "off")
            self.assertIn("resets_at", err["data"])
            self.assertGreater(err["data"]["retry_after_seconds"], 0)
            # a different client key still gets its own free quota
            status, _, raw = call_http(port, T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING],
                                       headers={"X-Client-Key": "quota-client-2"})
            self.assertEqual(status, 200)
            # initialize / tools/list are never quota-limited
            status, _, _ = rpc(port, "tools/list", headers=headers)
            self.assertEqual(status, 200)
            status, _, _ = rpc(port, "initialize", {"protocolVersion": "2025-03-26"}, headers=headers)
            self.assertEqual(status, 200)
            # X-Forwarded-For is used when no X-Client-Key is supplied
            for _ in range(3):
                status, _, _ = call_http(port, T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING],
                                         headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"})
                self.assertEqual(status, 200)
            status, _, raw = call_http(port, T.TOOL_TIMING, T.EXAMPLES[T.TOOL_TIMING],
                                       headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"})
            self.assertEqual(status, 429)
            self.assertEqual(json.loads(raw)["error"]["code"], -32030)
        finally:
            _stop_server(srv)

    def test_health_reports_three_free_calls_default_shape(self):
        cfg = S.Config(host="127.0.0.1", port=0, free_calls_per_day=3, rate_limit_enabled=True,
                       rate_limit_max_calls=60, rate_limit_window_seconds=60.0)
        srv, port = _start_server(cfg)
        try:
            status, _, raw = http_request(port, "GET", "/health")
            body = json.loads(raw)
            self.assertEqual(status, 200)
            self.assertEqual(body["free_calls_per_day"], 3)
            self.assertTrue(body["rate_limit_enabled"])
            self.assertEqual(body["rate_limit_max_calls"], 60)
        finally:
            _stop_server(srv)

    def test_rate_limit_429(self):
        cfg = S.Config(host="127.0.0.1", port=0, free_calls_per_day=0, rate_limit_enabled=True,
                       rate_limit_max_calls=2, rate_limit_window_seconds=60.0)
        srv, port = _start_server(cfg)
        try:
            for i in range(2):
                status, _, raw = rpc(port, "tools/call", {"name": T.TOOL_TIMING,
                                                          "arguments": T.EXAMPLES[T.TOOL_TIMING]},
                                     rid=i + 1, headers={"X-Forwarded-For": "198.51.100.7"})
                self.assertEqual(status, 200)
            status, headers, raw = rpc(port, "tools/call", {"name": T.TOOL_TIMING,
                                                            "arguments": T.EXAMPLES[T.TOOL_TIMING]},
                                       rid=3, headers={"X-Forwarded-For": "198.51.100.7"})
            self.assertEqual(status, 429)
            self.assertIn("retry-after", headers)
            err = json.loads(raw)["error"]
            self.assertEqual(err["code"], -32029)
            self.assertEqual(err["data"]["code"], "rate_limited")
            # tools/list is not rate limited
            status, _, _ = rpc(port, "tools/list", headers={"X-Forwarded-For": "198.51.100.7"})
            self.assertEqual(status, 200)
        finally:
            _stop_server(srv)

    def test_request_body_cap_413(self):
        cfg = S.Config(host="127.0.0.1", port=0, free_calls_per_day=0, rate_limit_enabled=False,
                       max_request_bytes=200)
        srv, port = _start_server(cfg)
        try:
            big = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": T.TOOL_CHECK,
                              "arguments": make_payload("x" * 500 + " · Unsubscribe")}}
            status, _, raw = http_request(port, "POST", "/mcp", big)
            self.assertEqual(status, 413)
            self.assertEqual(json.loads(raw)["error"]["code"], -32001)
        finally:
            _stop_server(srv)

    def test_quota_unit_reset_next_day_via_server(self):
        # Direct unit check that the server's quota object resets on UTC midnight.
        q = S.FreeDailyQuota(3)
        late = datetime(2026, 12, 24, 23, 59, 59, tzinfo=timezone.utc)
        early = datetime(2026, 12, 25, 0, 0, 0, tzinfo=timezone.utc)
        for _ in range(3):
            self.assertTrue(q.check_and_consume("k", late)["allowed"])
        self.assertFalse(q.check_and_consume("k", late)["allowed"])
        self.assertTrue(q.check_and_consume("k", early)["allowed"])


# --------------------------------------------------------------------------- #
# 9. Config from env
# --------------------------------------------------------------------------- #

class TestConfig(unittest.TestCase):

    def test_defaults(self):
        old = {k: os.environ.pop(k, None) for k in (
            "PORT", "FREE_CALLS_PER_DAY", "RATE_LIMIT_ENABLED", "RATE_LIMIT_MAX_CALLS",
            "RATE_LIMIT_WINDOW_SECONDS", "MAX_REQUEST_BYTES")}
        try:
            cfg = S.load_config()
            self.assertEqual(cfg.port, 8080)
            self.assertEqual(cfg.free_calls_per_day, 3)
            self.assertTrue(cfg.rate_limit_enabled)
            self.assertEqual(cfg.rate_limit_max_calls, 60)
            self.assertEqual(cfg.rate_limit_window_seconds, 60.0)
            self.assertEqual(cfg.upgrade_mode, "off")
            self.assertEqual(cfg.max_request_bytes, 1024 * 1024)
        finally:
            for k, v in old.items():
                if v is not None:
                    os.environ[k] = v

    def test_env_overrides(self):
        old = {k: os.environ.get(k) for k in (
            "PORT", "FREE_CALLS_PER_DAY", "RATE_LIMIT_ENABLED", "RATE_LIMIT_MAX_CALLS",
            "RATE_LIMIT_WINDOW_SECONDS")}
        try:
            os.environ["PORT"] = "10000"
            os.environ["FREE_CALLS_PER_DAY"] = "5"
            os.environ["RATE_LIMIT_ENABLED"] = "false"
            os.environ["RATE_LIMIT_MAX_CALLS"] = "120"
            os.environ["RATE_LIMIT_WINDOW_SECONDS"] = "30"
            cfg = S.load_config()
            self.assertEqual(cfg.port, 10000)
            self.assertEqual(cfg.free_calls_per_day, 5)
            self.assertFalse(cfg.rate_limit_enabled)
            self.assertEqual(cfg.rate_limit_max_calls, 120)
            self.assertEqual(cfg.rate_limit_window_seconds, 30.0)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_upgrade_mode_is_always_off(self):
        old = os.environ.get("UPGRADE_MODE")
        try:
            os.environ["UPGRADE_MODE"] = "full"
            cfg = S.load_config()
            self.assertEqual(cfg.upgrade_mode, "off")
            card = S.build_server_card(cfg)
            self.assertEqual(card["free_plan"]["upgrade_mode"], "off")
            self.assertFalse(card["free_plan"]["checkout_links"])
        finally:
            if old is None:
                os.environ.pop("UPGRADE_MODE", None)
            else:
                os.environ["UPGRADE_MODE"] = old


class TestStaticFiles(unittest.TestCase):

    def test_write_static_files(self):
        import tempfile
        cfg = S.Config(free_calls_per_day=3)
        with tempfile.TemporaryDirectory() as td:
            # build_llms_txt / build_server_card are pure functions of cfg
            llms = S.build_llms_txt(cfg)
            card = S.build_server_card(cfg)
            self.assertIn("check_incentive_compliance", llms)
            self.assertIn("3 tool calls per client key per UTC day", llms)
            self.assertEqual(card["name"], "review-collector")
            self.assertEqual(len(card["tools"]), 4)
            self.assertEqual(card["free_plan"]["free_calls_per_day"], 3)

    def test_static_files_exist_and_match_builder(self):
        # llms.txt and server-card.json are shipped in the project root for GitHub / hub upload.
        llms_path = ROOT / "llms.txt"
        card_path = ROOT / "server-card.json"
        if not llms_path.exists() or not card_path.exists():
            self.skipTest("static files not generated yet (run python3 server.py --write-static)")
        self.assertEqual(llms_path.read_text(encoding="utf-8"), S.build_llms_txt(S.Config(free_calls_per_day=3)))
        self.assertEqual(json.loads(card_path.read_text(encoding="utf-8")),
                         S.build_server_card(S.Config(free_calls_per_day=3)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
