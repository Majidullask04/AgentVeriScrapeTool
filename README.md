# VeriScrape — 1-Day Sprint Starter Kit (Team VeriScrape)

## Trust Score Formula
`round(verified / max(verified + disputed + unverified, 1) × 100) − 30 × quarantined`, clamped to 0–100, with a zero floor when no claims are verified and any claim is disputed or quarantined, and 100 when there are no claims and nothing is quarantined (clean fast-path); implemented in `backend/tools/claim_verifier.py::calculate_trust_score`.


## Quick Local Test (Tonight — 10 Minutes)
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Paste your own Google AI Studio key into .env (see Gemini API tier note below)
# Live Google Search grounding requires Paid Tier; extraction works on Free Tier
uvicorn main:app --reload --port 8000
```
In a second terminal:
```bash
cd backend && source .venv/bin/activate
python test_local.py
```

## 1-Command Cloud Run Deploy (Monday Afternoon)
```bash
cd backend
gcloud run deploy veriscrape-api \
  --source . \
  --region asia-south1 \
  --allow-unauthenticated \
  --set-env-vars GEMINI_API_KEY=your_key_here,GEMINI_MODEL=gemini-3.5-flash-lite
```

> **Important — Gemini API tier requirement (checked Dec 2026):**
> - `gemini-2.5-flash` is retired for new API keys (`404 NOT_FOUND`). Use `gemini-3.5-flash-lite`.
> - **Grounding with Google Search is not included in the Gemini API Free Tier for Gemini 3+ models.** Grounded calls return `429 RESOURCE_EXHAUSTED`, and the API will answer `/api/verify` with `503 GROUNDING_UNAVAILABLE` and an actionable message.
> - Enable billing / **Paid Tier 1** in [Google AI Studio Billing](https://aistudio.google.com/billing) (includes 5,000 free grounded search requests per month shared across Gemini 3+ models, then $14 / 1,000 search requests) and use a fresh API key.
> - Do **not** substitute an ungrounded model-knowledge fallback: in local testing it confidently marked the false "Solar PV = 95%" claim as `VERIFIED`.
> - The local server itself needs no Google Cloud deployment. If port `8000` is already in use, run `uvicorn main:app --reload --port 8010` and test with `VERISCRAPE_API_URL=http://localhost:8010/api/verify python test_local.py`.
> - Never commit `.env`; `.env.example` is now a placeholder only. If a real key was ever shared, revoke it in AI Studio and generate a new one.

## Frontend Setup (Srinidhi)
1. Scaffold Next.js (`npx create-next-app@latest frontend --typescript --tailwind --app`) and install `lucide-react`.
2. Copy `frontend/src/types/api.ts` and `frontend/src/lib/mock.json` into the Next.js project.
3. Feed `UI_INFRASTRUCTURE_SPEC.md` into Antigravity / Cline / OpenCode to generate the developer-infrastructure workbench UI.
