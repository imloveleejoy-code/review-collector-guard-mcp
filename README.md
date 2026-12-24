# Review Collector Guard MCP — MCPlix

> 리뷰 요청·리뷰 보상을 **보내기 전에** 결정적으로 검사하는 합법성 게이트 + 시퀀스 플래너 + 문구 라이브러리 + 발송 시점 스코어러.
> Python **stdlib only** · 네트워크 호출 0 · LLM 0 · 결정론(`receipt_hash`) · **법률 자문 아님**.

**Honest status (2026-12-24):** `0 external users` · `$0 revenue` · no paid plans. Free: **3 tool calls per client key per UTC day**, no auth, no API key.

> ⚠️ **Not legal advice / 법률 자문이 아닙니다.** 규칙 기반 참고 판정일 뿐입니다. 발송 전 최신 FTC·주 법령과 플랫폼 정책을 확인하세요. / Rule-based reference flags only — apply local law and current platform policies before sending.

## Live endpoint

- MCP (Streamable HTTP, JSON-RPC 2.0): `https://review-collector-guard-mcp.onrender.com/mcp`
- Health: `https://review-collector-guard-mcp.onrender.com/health`
- Server card: `https://review-collector-guard-mcp.onrender.com/.well-known/mcp/server-card.json`
- Agent guide: `https://review-collector-guard-mcp.onrender.com/llms.txt`
- Free Render instance sleeps after 15 min without traffic (first response may take ~50 s).

## Tools (4 — all deterministic, read-only, no network, no LLM)

| Tool | What it does |
| --- | --- |
| `check_incentive_compliance` | Wraps the Step-1 engine: `RC-001`~`RC-016`, 4 modes × 5 channels matrix, disclosure badge, safe rewrite, required badge text (EN/KO). |
| `plan_review_sequence` | Order/visit event → legal multi-touch sequence: happy-moment first request → reminders (T+24h / T+72h / T+7d) → stop rules. Channel reward locks applied automatically (EN/KO). |
| `get_legal_templates` | Industry `cafe` / `local_service` / `ecommerce` / `salon` / `digital` × channel `own_site` / `google` / `yelp` / `amazon` / `shop_app` × EN/KO copy-paste templates + required disclosure badge. |
| `score_send_timing` | Happy-moment send-time score: deterministic delay table, local 10:00–19:30 window, quiet hours 20:00–09:00 (TCPA/UX), 30-day 4-message frequency cap. |

Every receipt carries `receipt_hash` · `legal_disclaimer {en, ko}` · `honest_limits {en, ko}` · `service_version` · `rules_version`. Message text and intake URLs are never echoed back (length + sha256 prefix only).

### 1. `check_incentive_compliance`

Example — blocked (KO: "5점 주시면 10% 할인"):

```bash
curl -s -X POST https://review-collector-guard-mcp.onrender.com/mcp \
  -H 'Content-Type: application/json' -d '{
  "jsonrpc": "2.0", "id": 1, "method": "tools/call",
  "params": {"name": "check_incentive_compliance", "arguments": {
    "platform": "own_site", "target": "own_store_review", "jurisdiction": "US",
    "incentive": {"mode": "neutral_store_discount", "percent": 10, "condition": "review"},
    "message": {"channel": "email", "locale": "ko", "text": "5점 주시면 다음 구매 10% 할인해 드려요! · 수신거부"},
    "disclosure": {"badge_required": true, "badge_included": false, "badge_text": ""}
  }}}'
```

Response (trimmed):

```json
{
  "status": "ok", "verdict": "block", "verdict_group": "blocked", "compliant": false,
  "violations": [
    {"id": "RC-001", "code": "SENTIMENT_CONDITIONED_INCENTIVE", "severity": "block", "detail": "STAR_CONDITION_IN_TEXT"},
    {"id": "RC-002", "code": "IMPLIED_POSITIVE_WORDING", "severity": "block", "detail": "IMPLIED_POSITIVE_PHRASE"},
    {"id": "RC-003", "code": "INCENTIVE_NOT_DISCLOSED", "severity": "block", "detail": "BADGE_NOT_INCLUDED"}
  ],
  "required_badge_text": {
    "en": "This reviewer received a 10% discount on their next order for sharing an honest review (any star rating).",
    "ko": "이 후기 작성자는 솔직한 후기에 대해 다음 구매 10% 할인을 받았습니다 (별점과 무관)."
  },
  "safe_rewrite": {"based_on": "RC-001", "en": "...", "ko": "솔직한 후기를 남겨주시면 다음 구매에 쓸 10% 할인을 드려요 (어떤 별점이든 같은 혜택)."},
  "summary": "block — 3건 적발 (RC-001, RC-002, RC-003)"
}
```

Verdicts: `block` | `needs_fix` | `unverified` | `allow_with_disclosure` | `allow` (`verdict_group`: `pass` | `needs_fix` | `unverified` | `blocked`).

### 2. `plan_review_sequence`

Example — ecommerce delivery at 18:30 HST + photo review reward 10% (KO):

```json
{
  "channel": "own_site", "event": "order_delivered",
  "occurred_at": "2026-12-22T18:30:00-10:00", "timezone": "Pacific/Honolulu",
  "locale": "ko", "category": "ecommerce",
  "incentive_mode": "photo_reward_pct", "incentive_pct": 10, "order_state": "delivered"
}
```

Response highlights: `plan.eligible=true`, `track="own_store_incentivized"`, `incentive_mode_effective="neutral_photo_reward"`, 4 steps — request `2026-12-23T10:00:00-10:00` (delivery +12h lands in quiet hours → next local 10:00 window), then reminders at T+24h / T+72h / T+7d; `compliance.badge_required=true` with EN/KO badge text; `timing.score=71 band=good`.

Channel locks (automatic):

| channel | track | reward on the request | notes |
| --- | --- | --- | --- |
| `own_site` | `own_store_incentivized` / `own_store_neutral` | `neutral_store_discount` / `neutral_photo_reward` + badge | `thank_you_unconditional` is a separate message |
| `google` | `google_neutral` | locked → `none` (`PLATFORM_PROHIBITS_INCENTIVE`) | `thank_you_unconditional` separate message only |
| `shop_app` | `shop_app_neutral` | locked → `none` (`SHOP_APP_INCENTIVE_PROHIBITED`) | neutral wording only |
| `yelp` | `yelp_listen_only` | not eligible (`YELP_REQUEST_PROHIBITED`) | no review requests at all |
| `amazon` | `amazon_listen_only` | not eligible (`AMAZON_TOOL_CAMPAIGN_NOT_PROVIDED`) | use Seller Central's own request button |

Delay table (BLUEPRINT §3.1): restaurant visit +45 min; service / home service +2 h; digital fulfillment +1 h; retail delivery +12 h; beauty +48 h; apparel +72 h; ticket resolved +24 h. Send window local 10:00–19:30, quiet hours 20:00–09:00, 30-day cap 4 review-related messages per customer. Ineligible: returned / refund_pending / dispute_open / canceled order, in_transit delivery event, already reviewed, opted out, no contact consent, `order_paid`, 4+ requests in 30 days.

### 3. `get_legal_templates`

```json
{"industry": "cafe", "channel": "own_site", "locale": "ko", "incentive_mode": "neutral_photo_reward", "percent": 10}
```

Returns EN + KO copy for `first_request`, `reminder_1` (T+24h), `reminder_2` (T+72h), `reminder_3` (T+7d), `widget_card` (15-second card), `thank_you_separate` (unconditional coupon — separate message), `owner_message` (2 sentences), plus `badge_text`, `do_not_say`, `required_disclosures`, `placeholders` (`{first_name}`, `{store}`, `{owner_name}`, `{intake_url}`, `{google_review_link}`, `{shop_review_url}`, `{business_contact}`, `{pct}`), `source_basis`.

- `google` / `shop_app` with a reward requested → `incentive_locked=true`, neutral copy only (`incentive_mode_effective="none"`).
- `yelp` / `amazon` → `review_requests_allowed=false`, do-not-send notice (Yelp also gives a `public_reply` template).
- Every sendable request / reminder / thank-you template passes the `RC-001`~`RC-016` engine (600 engine checks in the test suite: 5 industries × 5 channels × 4 modes × 2 locales).

### 4. `score_send_timing`

```json
{"event": "visit_completed", "occurred_at": "2026-12-22T16:45:00-10:00", "timezone": "Pacific/Honolulu",
 "category": "restaurant", "channel": "email", "locale": "ko"}
```

Response highlights: `score=94`, `band="hot"`, `best_send_at="2026-12-22T17:30:00-10:00"`, `candidates=["2026-12-22T17:30:00-10:00","2026-12-23T10:00:00-10:00"]`, `reason_codes=["BASE_DELAY_45M","WITHIN_SEND_WINDOW","WITHIN_EVENING_WINDOW","NO_FREQUENCY_CAP"]`, `quiet_hours {start:"20:00", end:"09:00"}`, `frequency {cap:4}`.

- Bands: `hot` 85–100 · `good` 60–84 · `wait` 35–59 · `hold` 0–34.
- Holds: `order_paid` (`ORDER_PAID_NOT_A_REVIEW_MOMENT`), 4+ requests in 30 days (`FREQUENCY_CAP_REACHED`).
- `channel: "qr"` — offline card, quiet hours do not apply. `channel: "sms"` adds a TCPA consent warning.

## Compliance rules (RC-001 ~ RC-016)

| Code | Severity | Rule | Basis |
| --- | --- | --- | --- |
| `RC-001` | block | Sentiment/rating-conditioned incentive | 16 CFR 465.4 |
| `RC-002` | block | Implied positive wording ("loved it", "만족하셨다면") | 16 CFR 465.4 |
| `RC-003` | block | Missing disclosure badge (cannot be disabled) | 16 CFR 255.5 |
| `RC-004` | block | Platform prohibits incentive (Google/Yelp/Amazon/Shop; Yelp request itself) | Platform policies |
| `RC-005` | block | Selective solicitation / review gating | Google policy · FTC §5 · 465.7 |
| `RC-006` | block | Reward for editing/removing a review | FTC Q&A · Google · Yelp |
| `RC-007` | block | Guaranteed/fake reviews | 16 CFR 465.2 · 465.4 |
| `RC-008` | block | Discouraging negative reviews | Google policy · 465.7 |
| `RC-009` | warn | Unconditional coupon bundled with a review request | 16 CFR 465.4 (implied condition) |
| `RC-010` | warn | In-store pressure / specific content request | Google policy |
| `RC-011` | block | Survey gate before review | Gating · 465.7(b) |
| `RC-012` | block | Undisclosed insider (staff/family) review | 16 CFR 465.5 |
| `RC-013` | block | Korean economic-disclosure missing (KR) | 표시광고법 · 공정위 지침 |
| `RC-014` | info | Quiet hours (default 20:00–09:00) | UX · TCPA |
| `RC-015` | info | More than 4 requests in 30 days | UX · CAN-SPAM |
| `RC-016` | warn | Missing opt-out ("Unsubscribe" / "STOP" / "수신거부") | CAN-SPAM |

Full rule details and source URLs live in `data/rules_rc.json`. Templates and industry copy live in `data/legal_templates.json`.

## Free policy

- **3 free tool calls per client key per UTC day** — no auth, no API key, no billing.
- Client key = `X-Client-Key` header if present, else the first `X-Forwarded-For` IP, else the socket IP.
- Quota exceeded → HTTP 429, JSON-RPC error `-32030`, `data.code="free_quota_exceeded"`, `resets_at`, `retry_after_seconds`, `Retry-After` header.
- `upgrade_mode` is always **`off`**: there are no paid plans, checkout links or payment buttons.
- Rate limit: `tools/call` 60 calls / 60 s per client IP (HTTP 429, JSON-RPC `-32029`); `initialize`, `tools/list`, `/health`, `/llms.txt`, server card are never rate limited.
- CORS: `Access-Control-Allow-Origin: *` on every response; `OPTIONS /mcp` answers 204 so a browser `fetch` ping works.

## Run locally

```bash
cd projects/review-collector-mcp

# tests (165 tests: 4 tools, 20-cell matrix, determinism, PII, errors, HTTP/CORS, quota)
python3 -m unittest tests.test_server -v

# regenerate the shipped llms.txt / server-card.json snapshots
python3 server.py --write-static

# start the server (default http://127.0.0.1:8080)
python3 server.py

# quick checks
curl -s http://127.0.0.1:8080/health
curl -s -X POST http://127.0.0.1:8080/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Docker

```bash
docker build -t review-collector-guard-mcp .
docker run --rm -p 8080:8080 review-collector-guard-mcp
```

## Deploy (Render Free, $0)

- Repo: `https://github.com/imloveleejoy-code/review-collector-guard-mcp` (public)
- Render: New → Web Service → connect the repo → Runtime **Docker** → Plan **Free** ($0, no card) → Health Check Path `/health` → Deploy. `render.yaml` describes the same settings (name `review-collector-guard-mcp`, region oregon).
- Env vars (all optional): `FREE_CALLS_PER_DAY=3`, `RATE_LIMIT_ENABLED=true`, `RATE_LIMIT_MAX_CALLS=60`, `RATE_LIMIT_WINDOW_SECONDS=60`.

| Env var | Default | Meaning |
| --- | --- | --- |
| `HOST` / `PORT` | `0.0.0.0` / `8080` | listen address (Render sets `PORT=10000`) |
| `MAX_REQUEST_BYTES` | `1048576` | request body cap (413 above) |
| `FREE_CALLS_PER_DAY` | `3` | free tool calls per client key per UTC day (`0` = unlimited) |
| `RATE_LIMIT_ENABLED` | `true` | per-IP tools/call limiter |
| `RATE_LIMIT_MAX_CALLS` / `RATE_LIMIT_WINDOW_SECONDS` | `60` / `60` | sliding window |

## Files

```
projects/review-collector-mcp/
├── server.py              # HTTP JSON-RPC MCP server (stdlib only, CORS, free quota)
├── tools.py               # 4 deterministic tools + receipt envelope (receipt_hash)
├── engine.py              # copy of projects/review-collector/engine.py (unchanged)
├── data/rules_rc.json     # RC-001..RC-016 + 4×5 matrix + badge templates (unchanged copy)
├── data/legal_templates.json  # industry × channel packs, do-not-say, disclosures
├── tests/test_server.py   # 165 unittest cases
├── examples/              # request/response JSON pairs for all 4 tools
├── llms.txt               # agent guide (served at GET /llms.txt)
├── server-card.json       # MCP server card (served at GET /.well-known/mcp/server-card.json)
├── server.json            # official MCP Registry manifest (remote: review-collector-guard-mcp.onrender.com)
├── render.yaml            # Render Free blueprint
├── Dockerfile · requirements.txt · .dockerignore
└── README.md
```

> 원본 설계: `projects/review-collector/BLUEPRINT.md` · 원본 엔진: `projects/review-collector/engine.py` (읽기 전용 참조, 이 프로젝트 안에서 수정하지 않음).
