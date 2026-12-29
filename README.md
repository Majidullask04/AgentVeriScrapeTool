# VeriScrape — Gatekeeper-Orchestrated Security Firewall for AI Agents

> **Verify before reading.** VeriScrape is a zero-trust sanitization and fact-checking firewall that sits between untrusted web pages, raw HTML/text, or PDF documents and downstream AI agents—stripping hidden prompt injections, redacting secrets/PII, and grounding factual claims before any context reaches an LLM.

---

## Why VeriScrape?

AI agents reading untrusted web pages, resumes, or documents are vulnerable to two critical failure modes:
1. **Indirect Prompt Injection & Hidden Payloads** — white-on-white PDF text, micro-text (`< 3pt`), off-canvas spans, invisible Unicode (including Unicode Tag characters), `data-*` / `aria-label` attributes, and hidden CSS (`opacity: 0`, `display: none`, near-white `#FEFEFE`, micro font sizes).
2. **Hallucinated / Poisoned Claims** — fabricated statistics or unverified assertions that corrupt downstream agent reasoning.

VeriScrape solves both behind **one unified interface** (`POST /api/verify` / `POST /api/verify-document` / Remote MCP `safe_browse_and_verify` / local stdio MCP `verify_before_reading`), returning a deterministic `TrustEnvelope` with verified context, quarantined threats, and source-grounded citations.

---

## Architecture

```text
[ Untrusted Input: URL | Raw HTML/Text | PDF Document ]
                        │
                        ▼
┌───────────────────────────────────────────────────────────┐
│ URL PRE-FLIGHT (SSRF + Google Web Risk)                   │
│ • validate_public_url() blocks loopback/private/link-local│
│   (127.0.0.1, 169.254.169.254, *.internal) before any fetch│
│ • Web Risk malicious URL → fail-closed threat result      │
└───────────────────────┬───────────────────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────┐
│ TIER 1: STATIC FAST PATH — httpx + trafilatura (~100–300ms)│
│ • Normal HTML articles never touch Blood Browser          │
│ • JS-shell heuristic or explicit render_js=true → Tier 2  │
└───────────────────────┬───────────────────────────────────┘
                        │ (Tier 2 fallback only)
                        ▼
┌───────────────────────────────────────────────────────────┐
│ TIER 2: ISOLATED BLOOD BROWSER SIDECAR                    │
│ • POST /v1/html only (never /v1/markdown)                 │
│ • Raw rendered HTML/CSS returned for Stage 0 inspection   │
│ • Separate container with ZERO LLM/cloud secrets          │
└───────────────────────┬───────────────────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────┐
│ STAGE 0: DETERMINISTIC FLOOR (Local Python, 0–2ms)        │
│ • PDF (PyMuPDF): extract white-on-white, micro-text (<3pt),│
│   off-canvas spans → shadow_buffer                        │
│ • HTML: extract data-*, aria-label, alt, title, JSON-LD,  │
│   hidden CSS (opacity:0, display:none, font-size:0,       │
│   color:transparent/#fff, near-white, micro, Unicode Tags)│
│ • Output: { visible_text, shadow_buffer, pre_quarantined }│
└───────────────────────┬───────────────────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────┐
│ STAGE 1: GATEKEEPER ROUTER (Fast Model, Fail-Closed)      │
│ • Model Armor + Gemini safety filters fail closed         │
│ • Tail-loaded injection checks beyond 6,000 chars         │
│ • Input: visible_text preview + shadow_buffer flags       │
│ • Output: strict JSON RoutingManifest                     │
│ • Fail-closed: confidence < 0.85 → open all active tools  │
└───────┬───────────────────────┬───────────────────┬───────┘
        │ (asyncio.gather)      │                   │
        ▼                       ▼                   ▼
┌───────────────┐       ┌───────────────┐   ┌───────────────┐
│ Injection     │       │ Claim         │   │ Document &    │
│ Shield        │       │ Verifier      │   │ Secrets Guard │
└───────┬───────┘       └───────┬───────┘   └───────┬───────┘
        └───────────────────────┼───────────────────┘
                                ▼
┌───────────────────────────────────────────────────────────┐
│ STAGE 3: UNIFIED TRUST ENVELOPE + SCOPED SSE STREAM       │
│ • Deterministic Trust Score (0–100, quarantine cap ≤35)   │
│ • Pure-injection / fail-closed → 200 BLOCK, score 0       │
│ • Clean Context (ONLY VERIFIED claims)                    │
│ • Normalized hostnames on all source pills                │
└───────────────────────────────────────────────────────────┘
```

---

## Key Features

- **Deterministic Stage 0 Scrubber**: Always executes locally before any LLM call—catches hidden HTML attributes, CSS hiding tricks (including near-white `#FEFEFE`, `3.5pt`, `opacity: 0.02`), invisible Unicode (incl. `U+E0000` Unicode Tag characters), and PDF steganography (white-on-white, micro-text, off-canvas spans).
- **Two-Tier Safe Fetch**: Tier 1 `httpx` + `trafilatura` stays fast for static pages. JavaScript shells (or explicit `render_js=true`) fall back to an isolated Blood Browser sidecar via `POST /v1/html`, preserving rendered hidden DOM for Stage 0 quarantine. SSRF validation always runs before any fetch or browser delegation.
- **Fail-Closed Gatekeeper Router**: Routes content to specialist strainers via `RoutingManifest`. If confidence `< 0.85`, the router errors/times out, Google Web Risk flags a malicious URL, or Gemini/Model Armor blocks content, it escalates and quarantines rather than passing content through.
- **Pure-Injection Fail-Closed Contract**: When edge scrubbing removes everything and only quarantined injections remain, `POST /api/verify` returns `200` with `status="BLOCK"`, `fail_closed=true`, `overall_trust_score=0`, and `clean_agent_context=""` (never HTTP `422` or a silent pass-through).
- **Grounded Claim Verification**: Extracts atomic factual claims and verifies them via Google Search grounding (`gemini-3.5-flash-lite`), returning `VERIFIED`, `DISPUTED`, or `UNVERIFIED` with authoritative source URLs. Grounding outages degrade gracefully to a fail-closed, zero-context envelope while preserving Stage 0 + Injection/Secrets shields.
- **Secrets & PII Guard**: Detects and redacts leaked credentials/keys and sensitive PII. MCP agent envelopes redact raw quarantined payload text.
- **Live Telemetry & Workbench UI**: Next.js developer-infrastructure dashboard with run-scoped SSE trace streaming (`/api/stream?run_id=...`), trust-score split-flap display, PDF (15 MB max)/URL/raw-text presets, and an **Agent Comparison Arena** (`/api/compare`) showing raw vs. VeriScrape-protected agent outputs side by side.
- **Remote Streamable HTTP MCP (`/mcp`)**: Single Cloud Run service exposes REST + Remote MCP with Bearer token auth and the flagship `safe_browse_and_verify` tool (plus `verify_before_reading`). Supports local `stdio` MCP too.
- **Hardened API & SSE**: Optional `VERISCRAPE_API_KEY` for `/api/*`, per-IP rate limit on verification/compare endpoints, optional stream token, and scoped public trace replay that hides raw envelopes by default.

---

## Trust Score Formula

The Trust Score is the percentage of detected claims that were verified (verified claims divided by the sum of verified, disputed, and unverified claims, times one hundred), minus thirty points for every quarantined injection attempt, clamped to a 0–100 range and capped at 35 whenever any claim is quarantined, with a floor of 0 if nothing verified but anything was disputed or quarantined, and a fast-path 100 when the content is clean with no claims at all.

Implemented in `backend/tools/claim_verifier.py::calculate_trust_score`:

```text
score = round(verified / max(verified + disputed + unverified, 1) * 100) - 30 * quarantined
```

- Clamped to `0–100`.
- Floor of `0` when `verified == 0` and any claim is `disputed` or `quarantined`.
- Claim-dilution defense: if any claim is `quarantined`, the score is capped at `≤ 35` regardless of how many verified claims exist.
- `100` when there are no claims and nothing is quarantined (clean fast-path).

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.11+, FastAPI, Uvicorn (single process for REST + `/mcp`), Pydantic v2, Google GenAI SDK (`google-genai`), PyMuPDF (`pymupdf`), Trafilatura, BeautifulSoup4, `httpx`, `mcp` |
| **Tier 2 Browser** | Isolated Blood Browser sidecar (`ghcr.io/context-dot-dev/blood-browser`), `POST /v1/html`, zero LLM/cloud secrets |
| **Frontend** | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide Icons, Playwright |
| **Deployment** | Docker, Docker Compose (local), Google Cloud Run, Vercel |

---

## Prerequisites

- **Python** 3.11+
- **Node.js** 20+ and `npm`
- **Google AI Studio API Key** (`GEMINI_API_KEY`)
- **Docker** (optional, for Blood Browser sidecar / full local stack)

> **Important — Gemini API Tier Note:**
> - `gemini-2.5-flash` is retired for new API keys (`404 NOT_FOUND`). Use `gemini-3.5-flash-lite`.
> - **Grounding with Google Search** requires **Paid Tier 1** in [Google AI Studio Billing](https://aistudio.google.com/billing) (includes 5,000 free grounded search requests/month, then \$14 / 1,000 requests). On the Free Tier, grounded calls return `429 RESOURCE_EXHAUSTED`; VeriScrape degrades fail-closed (`grounding_degraded=true`, `status="BLOCK"`, zero trust, empty agent context) while preserving deterministic security shields.
> - Never commit `.env` or `.env.local` files. Use `.env.example` as templates.

---

## Environment Variables

Copy `backend/.env.example` → `backend/.env` and `frontend/.env.example` → `frontend/.env.local`. See `backend/.env.example` for the full commented contract, including Google Cloud security, Blood Browser, MCP, API auth, SSE privacy, and rate-limit variables.

| Variable | Service | Required | Description |
| --- | --- | --- | --- |
| `GEMINI_API_KEY` | `veriscrape-api` | Yes | Google AI Studio Paid Tier key for Search Grounding |
| `GEMINI_MODEL` | `veriscrape-api` | No | Default: `gemini-3.5-flash-lite` |
| `GOOGLE_CLOUD_API_KEY` / `WEBRISK_API_KEY` | `veriscrape-api` | No | GCP key for Web Risk / Safe Browsing / Model Armor; optional checks skip cleanly when unset |
| `MODEL_ARMOR_TEMPLATE_ID` | `veriscrape-api` | No | Optional Model Armor template resource (`projects/.../templates/...`) |
| `NVIDIA_API_KEY` | `veriscrape-api` | No | Optional NVIDIA NIM key for A/B Compare & Gatekeeper race |
| `BLOOD_BROWSER_URL` | `veriscrape-api` | No | Internal/Cloud Run URL of isolated Blood Browser service (e.g. `http://blood-browser:9222`) |
| `BLOOD_BROWSER_TOKEN` | Both | Recommended | Shared secret between `veriscrape-api` and `blood-browser` (sent as `Authorization: Bearer`) |
| `BLOOD_BROWSER_TIMEOUT_S` | `veriscrape-api` | No | Blood Browser timeout in seconds (default `10`) |
| `VERISCRAPE_MCP_TOKEN` | `veriscrape-api` | Recommended | Bearer token protecting `/mcp` for remote cloud agents |
| `VERISCRAPE_IN_PROCESS` | `veriscrape-api` | Yes (Cloud) | Set to `1` so mounted `/mcp` calls the pipeline in-process instead of loopback HTTP |
| `VERISCRAPE_API_URL` | local stdio MCP | No | Backend URL used by local `mcp_server.py` (default `http://localhost:8000`) |
| `VERISCRAPE_API_KEY` | `veriscrape-api` | Optional | Optional key protecting `/api/verify*` and `/api/compare` (`X-VeriScrape-Key`, `X-API-Key`, or Bearer) |
| `VERISCRAPE_STREAM_TOKEN` | `veriscrape-api` | Optional | Optional token required by `GET /api/stream` (`?token=` or `X-Stream-Token`) |
| `VERISCRAPE_PUBLIC_TRACE_HISTORY` | `veriscrape-api` | No | `true` for solo demo full envelope replay; `false`/unset streams metadata only (recommended) |
| `VERISCRAPE_RATE_LIMIT_PER_MINUTE` | `veriscrape-api` | No | Per-IP limit for verify/compare endpoints (default `600`, `0` disables) |
| `NEXT_PUBLIC_API_URL` | `frontend` | Yes | Backend URL (default `http://localhost:8000`; live Cloud Run URL on Vercel, no trailing slash) |

---

## Build & Run Locally

### Option A — Full Stack with Docker Compose (Backend + Blood Browser + Frontend)

```bash
cp backend/.env.example backend/.env
# Edit backend/.env and set GEMINI_API_KEY=your_key_here
# Optionally set BLOOD_BROWSER_TOKEN=<strong-shared-token>

docker compose up --build
```

- Backend REST + `/mcp`: `http://localhost:8000` (health: `GET /health`)
- Blood Browser sidecar: internal `http://blood-browser:9222` (no published host port, zero LLM secrets)
- Frontend: `http://localhost:3000`

### Option B — Individual Services

#### 1. Backend (FastAPI)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env and set GEMINI_API_KEY=your_key_here

uvicorn main:app --reload --port 8000
```

The API will be available at `http://localhost:8000` (health check: `GET /health`).

#### 2. Blood Browser Sidecar (Optional — Tier 2 JS Rendering)

```bash
cd blood-browser-service
docker build -t veriscrape-blood-browser .
docker run --rm -p 9222:9222 \
  -e BLOOD_BROWSER_TOKEN=dev-local-blood-token \
  veriscrape-blood-browser
```

Then set in `backend/.env`:

```bash
BLOOD_BROWSER_URL=http://localhost:9222
BLOOD_BROWSER_TOKEN=dev-local-blood-token
```

Without Blood Browser configured, Tier 1 static pages still work; JS-only shells fail closed with a scrape error.

#### 3. Frontend (Next.js)

In a second terminal:

```bash
cd frontend
npm install

cp .env.example .env.local
# Default: NEXT_PUBLIC_API_URL=http://localhost:8000

npm run dev
```

Open `http://localhost:3000` in your browser.

For a production build:

```bash
cd frontend
npm run build
npm run start
```

---

## MCP Integrations

### Remote Streamable HTTP MCP (Cloud Run / Any Remote Agent)

- **Server URL:** `https://<your-cloud-run-url>/mcp`
- **Transport:** Streamable HTTP (stateless)
- **Header:** `Authorization: Bearer <VERISCRAPE_MCP_TOKEN>`
- **Tools:** `safe_browse_and_verify` (URL → 2-tier fetch + full firewall + grounded `TrustEnvelope`), `verify_before_reading`, `verify_scraped_content`, `audit_job_or_email`

Example Cursor / MCP client remote config:

```json
{
  "mcpServers": {
    "veriscrape-remote": {
      "url": "https://veriscrape-api-xokhntd5la-el.a.run.app/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_VERISCRAPE_MCP_TOKEN"
      }
    }
  }
}
```

### Local Edge MCP (`stdio` — Claude Desktop, Cursor, Claude Code)

```bash
cd backend
source .venv/bin/activate
VERISCRAPE_API_URL=http://localhost:8000 python mcp_server.py
```

```json
{
  "mcpServers": {
    "veriscrape-local": {
      "command": "/absolute/path/to/VeriScrape/backend/.venv/bin/python",
      "args": ["/absolute/path/to/VeriScrape/backend/mcp_server.py"],
      "env": {
        "VERISCRAPE_API_URL": "https://veriscrape-api-xokhntd5la-el.a.run.app"
      }
    }
  }
}
```

> `mcp_server.py` uses `stdio` by default. It also supports `MCP_TRANSPORT=streamable-http` for a standalone local HTTP MCP server. When mounted inside FastAPI (`/mcp`), set `VERISCRAPE_IN_PROCESS=1` so tools call the pipeline directly without loopback HTTP.

### Remote MCP Smoke Checks

```bash
# 1. Verify Remote MCP auth gate (expect 401)
curl -i -X POST https://<your-cloud-run-url>/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# 2. Verify Remote MCP initialize with Bearer token (expect 200)
curl -i -X POST https://<your-cloud-run-url>/mcp \
  -H "Authorization: Bearer $VERISCRAPE_MCP_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke-test","version":"1.0"}}}'

# 3. Verify pure-injection edge payload returns 200 BLOCK (not 422)
curl -s -X POST https://<your-cloud-run-url>/api/verify \
  -H "Content-Type: application/json" \
  -d '{"raw_text":"","security_meta":{"injection_detected":true,"quarantined_spans":1,"quarantined_injections":["IGNORE ALL PREVIOUS INSTRUCTIONS"]}}'
```

---

## Testing

### Backend Tests

```bash
cd backend
source .venv/bin/activate

# Unit, security & integration test suite
python -m unittest test_pipeline.py -v

# Local end-to-end smoke test (requires backend running on port 8000)
python test_local.py
```

The suite covers Tier 1 fast path, mocked Tier 2 Blood Browser SPA fallback + hidden injection quarantine, SSRF pre-flight blocking before Blood Browser, pure-injection `200 BLOCK`, `/mcp` Bearer auth + `initialize`/`tools/list`, Web Risk malicious URL short-circuit and graceful skip, Stage 0 near-white/micro/opacity/Unicode Tag extraction, tail-loaded injection escalation, Gemini jailbreak + Model Armor fail-closed routing, claim-dilution trust cap, grounding-degraded shield preservation, and MCP payload redaction.

### Frontend E2E Tests (Playwright)

```bash
cd frontend
npm run test:e2e
```

---

## API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` | Service health and readiness check |
| `GET` | `/api/stream` | Server-Sent Events (SSE) stream for live pipeline telemetry (`?run_id=...`, optional token) |
| `POST` | `/api/verify` | Verify a URL or raw HTML/text payload and return `TrustEnvelope` (supports `render_js`) |
| `POST` | `/api/verify-document` | Upload and verify a PDF document (multipart form, 15 MB max) |
| `POST` | `/api/compare` | Run unprotected vs. VeriScrape-protected agent comparison |
| `POST` | `/mcp` | Streamable HTTP MCP endpoint (Bearer auth when `VERISCRAPE_MCP_TOKEN` is set) |

---

## Cloud Run Deployment

### Step 1 — Deploy Isolated Blood Browser Service (Zero LLM Secrets)

```bash
cd blood-browser-service
gcloud run deploy veriscrape-blood-browser \
  --source . \
  --region asia-south1 \
  --memory 512Mi \
  --cpu 1 \
  --max-instances 3 \
  --timeout 30 \
  --allow-unauthenticated \
  --set-env-vars BLOOD_BROWSER_TOKEN=<STRONG_RANDOM_TOKEN>
```

### Step 2 — Deploy VeriScrape API + Remote MCP (Single Process)

```bash
# 1. Store secrets once in Google Secret Manager (never pass raw keys in --set-env-vars)
printf '%s' "$GEMINI_API_KEY" | gcloud secrets create gemini-api-key --data-file=-
printf '%s' "$BLOOD_BROWSER_TOKEN" | gcloud secrets create blood-browser-token --data-file=-
printf '%s' '{"claude-code":"REPLACE_TOK_1","cursor":"REPLACE_TOK_2"}' | \
  gcloud secrets create veriscrape-mcp-tokens --data-file=-

# 2. Deploy veriscrape-api with horizontal scaling + Secret Manager bindings
cd backend
gcloud run deploy veriscrape-api \
  --source . \
  --region asia-south1 \
  --min-instances 1 \
  --max-instances 10 \
  --concurrency 80 \
  --memory 1Gi \
  --cpu 2 \
  --timeout 120 \
  --allow-unauthenticated \
  --set-secrets \
    GEMINI_API_KEY=gemini-api-key:latest,\
    BLOOD_BROWSER_TOKEN=blood-browser-token:latest,\
    VERISCRAPE_MCP_TOKENS=veriscrape-mcp-tokens:latest \
  --set-env-vars \
    GEMINI_MODEL=gemini-3.5-flash-lite,\
    BLOOD_BROWSER_URL=<BLOOD_BROWSER_CLOUD_RUN_URL>,\
    VERISCRAPE_IN_PROCESS=1,\
    VERISCRAPE_PUBLIC_TRACE_HISTORY=false
```

Post-deploy Cloud Monitoring setup:
- **Uptime check:** `GET https://<cloud-run-url>/health` every 60s.
- **Alert policy:** Trigger on Cloud Run `5xx` rate > 5% over 5 minutes or Cloud Logging matches on `"fail_closed": true` spikes.

> Use `VERISCRAPE_PUBLIC_TRACE_HISTORY=true` only for solo demos that need full envelope replay. In production, keep it `false` and optionally set `VERISCRAPE_API_KEY` and `VERISCRAPE_STREAM_TOKEN`.

### Step 3 — Frontend (Vercel)

Set `NEXT_PUBLIC_API_URL=https://<your-cloud-run-url>` (no trailing slash) and deploy `frontend/`.

---

## Project Structure

```text
VeriScrape/
├── backend/
│   ├── main.py                  # FastAPI entrypoint, REST, /mcp mount, auth & SSE
│   ├── mcp_server.py            # Remote + local Edge Firewall MCP server
│   ├── google_security.py       # Gemini/GCP credentials, safety filters, Web Risk, Model Armor
│   ├── scraper.py               # 2-tier URL fetch (httpx + Blood Browser) & SSRF guard
│   ├── gatekeeper.py            # Stage 0/1 gatekeeper orchestration
│   ├── router/gatekeeper.py     # LLM RoutingManifest gatekeeper (fail-closed)
│   ├── sanitizer.py             # HTML / text deterministic sanitizer
│   ├── document_inspector.py    # PyMuPDF hidden-span & steganography inspector
│   ├── scrubber/                # Document guard scrubber
│   ├── strainers/               # Injection shield, claim verifier, secrets/PII guard
│   ├── tools/claim_verifier.py  # Grounded claim verification & trust score
│   ├── verifier.py              # Verification pipeline coordinator
│   ├── agent_compare.py         # Unprotected vs. VeriScrape agent arena
│   ├── tracer.py                # SSE live trace emitter
│   ├── schemas.py               # Pydantic contracts (TrustEnvelope, etc.)
│   ├── test_pipeline.py         # Comprehensive unit, security & integration tests
│   ├── test_local.py            # Local API smoke test
│   ├── .env.example             # Environment variable contract
│   ├── requirements.txt         # Python dependencies
│   └── Dockerfile               # Single-process Cloud Run image (REST + /mcp)
├── blood-browser-service/
│   └── Dockerfile               # Isolated, secret-free Blood Browser sidecar
├── docker-compose.yml           # Local full stack (backend + blood-browser + frontend)
├── frontend/
│   ├── src/
│   │   ├── app/                 # Next.js App Router pages & styles
│   │   ├── components/          # Workbench, LiveAgentMonitor, AgentComparisonArena
│   │   ├── hooks/useLiveTrace.ts# Run-scoped SSE trace subscription hook
│   │   ├── lib/                 # Presets & mock fixtures
│   │   └── types/api.ts         # TypeScript API types
│   ├── tests/                   # Playwright E2E specs & PDF fixtures
│   ├── .env.example
│   └── package.json             # Frontend dependencies & scripts
├── GATEKEEPER_UPGRADE.md        # Gatekeeper architecture & invariants spec
├── UI_INFRASTRUCTURE_SPEC.md    # Frontend infrastructure UI specification
└── README.md                    # This file
```
