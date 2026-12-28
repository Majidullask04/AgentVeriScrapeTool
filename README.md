# VeriScrape — Gatekeeper-Orchestrated Security Firewall for AI Agents

> **Verify before reading.** VeriScrape is a zero-trust sanitization and fact-checking firewall that sits between untrusted web pages, raw HTML/text, or PDF documents and downstream AI agents—stripping hidden prompt injections, redacting secrets/PII, and grounding factual claims before any context reaches an LLM.

---

## Why VeriScrape?

AI agents reading untrusted web pages, resumes, or documents are vulnerable to two critical failure modes:
1. **Indirect Prompt Injection & Hidden Payloads** — white-on-white PDF text, micro-text (`< 3pt`), off-canvas spans, invisible Unicode, `data-*` / `aria-label` attributes, and hidden CSS (`opacity: 0`, `display: none`).
2. **Hallucinated / Poisoned Claims** — fabricated statistics or unverified assertions that corrupt downstream agent reasoning.

VeriScrape solves both behind **one unified interface** (`POST /api/verify` / `POST /api/verify-document` / MCP `verify_before_reading`), returning a deterministic `TrustEnvelope` with verified context, quarantined threats, and source-grounded citations.

---

## Architecture

```text
[ Untrusted Input: URL | Raw HTML/Text | PDF Document ]
                        │
                        ▼
┌───────────────────────────────────────────────────────────┐
│ STAGE 0: DETERMINISTIC FLOOR (Local Python, 0–2ms)        │
│ • PDF (PyMuPDF): extract white-on-white (#FFFFFF),        │
│   micro-text (< 3pt), off-canvas spans → shadow_buffer    │
│ • HTML: extract data-*, aria-label, alt, title, JSON-LD,  │
│   hidden CSS (opacity:0, display:none, font-size:0,       │
│   color:transparent/#fff) → shadow_buffer                 │
│ • Output: { visible_text, shadow_buffer, pre_quarantined }│
└───────────────────────┬───────────────────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────────────────┐
│ STAGE 1: GATEKEEPER ROUTER (Fast Model, Fail-Closed)      │
│ • Input: visible_text preview + shadow_buffer flags        │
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
│ STAGE 3: UNIFIED TRUST ENVELOPE + LIVE SSE STREAM         │
│ • Deterministic Trust Score (0–100)                       │
│ • Clean Context (ONLY VERIFIED claims)                    │
│ • Normalized hostnames on all source pills                │
└───────────────────────────────────────────────────────────┘
```

---

## Key Features

- **Deterministic Stage 0 Scrubber**: Always executes locally before any LLM call—catches hidden HTML attributes, CSS hiding tricks, invisible Unicode, and PDF steganography (white-on-white, micro-text, off-canvas spans).
- **Fail-Closed Gatekeeper Router**: Routes content to specialist strainers via `RoutingManifest`. If confidence `< 0.85` or the router errors/times out, it escalates to all active tools.
- **Grounded Claim Verification**: Extracts atomic factual claims and verifies them via Google Search grounding (`gemini-3.5-flash-lite`), returning `VERIFIED`, `DISPUTED`, or `UNVERIFIED` with authoritative source URLs.
- **Secrets & PII Guard**: Detects and redacts leaked credentials/keys and sensitive PII.
- **Live Telemetry & Workbench UI**: Next.js developer-infrastructure dashboard with real-time SSE trace streaming (`/api/stream`), trust-score split-flap display, PDF/URL/raw-text presets, and an **Agent Comparison Arena** (`/api/compare`) showing raw vs. VeriScrape-protected agent outputs side by side.
- **MCP Edge Server**: Expose `verify_before_reading` over stdio via `backend/mcp_server.py` for Claude Desktop, Cursor, or any MCP-compatible agent.

---

## Trust Score Formula

Implemented in `backend/tools/claim_verifier.py::calculate_trust_score`:

```text
score = round(verified / max(verified + disputed + unverified, 1) * 100) - 30 * quarantined
```

- Clamped to `0–100`.
- Floor of `0` when `verified == 0` and any claim is `disputed` or `quarantined`.
- `100` when there are no claims and nothing is quarantined (clean fast-path).

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, Google GenAI SDK (`google-genai`), PyMuPDF (`pymupdf`), Trafilatura, BeautifulSoup4, `httpx`, `mcp` |
| **Frontend** | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS v4, Lucide Icons, Playwright |
| **Deployment** | Docker, Google Cloud Run |

---

## Prerequisites

- **Python** 3.11+
- **Node.js** 20+ and `npm`
- **Google AI Studio API Key** (`GEMINI_API_KEY`)

> **Important — Gemini API Tier Note:**
> - `gemini-2.5-flash` is retired for new API keys (`404 NOT_FOUND`). Use `gemini-3.5-flash-lite`.
> - **Grounding with Google Search** requires **Paid Tier 1** in [Google AI Studio Billing](https://aistudio.google.com/billing) (includes 5,000 free grounded search requests/month, then \$14 / 1,000 requests). On the Free Tier, grounded calls return `429 RESOURCE_EXHAUSTED` and `/api/verify` responds with `503 GROUNDING_UNAVAILABLE`.
> - Never commit `.env` or `.env.local` files. Use `.env.example` as templates.

---

## Build & Run Locally

### 1. Backend (FastAPI)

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

### 2. Frontend (Next.js)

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

### 3. MCP Server (Optional — Local Agent Integration)

```bash
cd backend
source .venv/bin/activate
VERISCRAPE_API_URL=http://localhost:8000 python mcp_server.py
```

---

## Testing

### Backend Tests

```bash
cd backend
source .venv/bin/activate

# Unit & pipeline test suite
python -m unittest test_pipeline.py

# Local end-to-end smoke test (requires backend running on port 8000)
python test_local.py
```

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
| `GET` | `/api/stream` | Server-Sent Events (SSE) stream for live pipeline telemetry |
| `POST` | `/api/verify` | Verify a URL or raw HTML/text payload and return `TrustEnvelope` |
| `POST` | `/api/verify-document` | Upload and verify a PDF document (multipart form) |
| `POST` | `/api/compare` | Run unprotected vs. VeriScrape-protected agent comparison |

---

## Cloud Run Deployment (Backend)

```bash
cd backend
gcloud run deploy veriscrape-api \
  --source . \
  --region asia-south1 \
  --allow-unauthenticated \
  --set-env-vars GEMINI_API_KEY=your_key_here,GEMINI_MODEL=gemini-3.5-flash-lite
```

---

## Project Structure

```text
VeriScrape/
├── backend/
│   ├── main.py                  # FastAPI entrypoint & endpoints
│   ├── mcp_server.py            # Local Edge Firewall MCP server (stdio)
│   ├── gatekeeper.py            # Stage 0/1 gatekeeper orchestration
│   ├── router/gatekeeper.py     # LLM RoutingManifest gatekeeper
│   ├── sanitizer.py             # HTML / text deterministic sanitizer
│   ├── document_inspector.py    # PyMuPDF hidden-span & steganography inspector
│   ├── scraper.py               # URL fetch & content extraction
│   ├── scrubber/                # Document guard scrubber
│   ├── strainers/               # Injection shield, claim verifier, secrets/PII guard
│   ├── tools/claim_verifier.py  # Grounded claim verification & trust score
│   ├── verifier.py              # Verification pipeline coordinator
│   ├── agent_compare.py         # Unprotected vs. VeriScrape agent arena
│   ├── tracer.py                # SSE live trace emitter
│   ├── schemas.py               # Pydantic contracts (TrustEnvelope, etc.)
│   ├── test_pipeline.py         # Comprehensive unit & pipeline tests
│   ├── test_local.py            # Local API smoke test
│   ├── requirements.txt         # Python dependencies
│   └── Dockerfile               # Container image for Cloud Run
├── frontend/
│   ├── src/
│   │   ├── app/                 # Next.js App Router pages & styles
│   │   ├── components/          # Workbench, LiveAgentMonitor, AgentComparisonArena
│   │   ├── hooks/useLiveTrace.ts# SSE trace subscription hook
│   │   ├── lib/                 # Presets & mock fixtures
│   │   └── types/api.ts         # TypeScript API types
│   ├── tests/                   # Playwright E2E specs & PDF fixtures
│   └── package.json             # Frontend dependencies & scripts
├── GATEKEEPER_UPGRADE.md        # Gatekeeper architecture & invariants spec
├── UI_INFRASTRUCTURE_SPEC.md    # Frontend infrastructure UI specification
└── README.md                    # This file
```
