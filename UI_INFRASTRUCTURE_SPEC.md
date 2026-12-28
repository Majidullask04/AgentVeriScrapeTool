# VeriScrape — Developer Infrastructure UI/UX Specification
**Target Aesthetic:** Linear / Vercel / Stripe API Explorer / Cloudflare Radar  
**Core Mandate:** Make VeriScrape look like a $100M developer guardrail infrastructure tool—never a generic hackathon "AI wrapper."

---

## 1. Strict "Anti-AI-Slop" Guardrails (BANNED Patterns)
Any AI coding agent (Antigravity, Cline, OpenCode) or developer building `/frontend` MUST reject these patterns:
- **NO** purple, violet, or cyan-to-magenta gradients anywhere.
- **NO** glowing box-shadows, neon borders, or glassmorphism (`backdrop-blur`) cards.
- **NO** emojis in headings, buttons, or badges (use crisp `lucide-react` 16px stroke icons only).
- **NO** giant marketing hero sections, testimonials, pricing tables, or multi-page navbars. The app opens directly into the live Verification Workbench.
- **NO** rounded-3xl pill-everything cards. Use sharp, technical radii: `rounded-md` (6px) for containers, `rounded` (4px) for badges and inputs.

---

## 2. Design Tokens (High-Contrast Light Workbench + Dark Code Inspector)

### Color Palette
| Token | Hex | Usage |
| :--- | :--- | :--- |
| `bg-canvas` | `#FAFAFA` | Page background |
| `bg-surface` | `#FFFFFF` | Cards, input bar, claim rows |
| `bg-subtle` | `#F4F4F5` | Secondary pills, table headers, segmented controls |
| `border-hairline` | `#E4E4E7` | 1px structural borders everywhere (no heavy shadows) |
| `text-primary` | `#09090B` | Primary headings, claims, numbers |
| `text-secondary` | `#52525B` | Explanations, subtitles, labels |
| `text-muted` | `#71717A` | Metadata, timestamps, placeholders |
| `accent-action` | `#09090B` | Primary CTA button (`Verify URL`), hover `#27272A` |
| `code-bg` | `#0C0C0E` | Dark terminal surface for Agent JSON & `curl` |

### Semantic Status Badges (1px border + tinted surface + mono uppercase)
- **VERIFIED:** `bg-emerald-50 text-emerald-700 border-emerald-200` (`#ECFDF5` / `#047857`)
- **DISPUTED:** `bg-rose-50 text-rose-700 border-rose-200` (`#FFF1F2` / `#BE123C`)
- **UNVERIFIED:** `bg-amber-50 text-amber-700 border-amber-200` (`#FFFBEB` / `#B45309`)

### Typography
- **UI Font:** `Inter` or `Geist Sans` (tight tracking `-0.02em` on headings).
- **Data / Code / Metrics Font:** `JetBrains Mono` or `Geist Mono` (`tabular-nums` enabled for trust scores, confidence %, and latency ms).

---

## 3. Single-Screen Workbench Layout (Zero Scrolling for Core Demo)

```text
+-----------------------------------------------------------------------------------+
| [●] VeriScrape  v1.0-sprint    POST /api/verify     [ 2,410 ms | MISS ] [ Live ]  |
+-----------------------------------------------------------------------------------+
|  ( URL ) ( Paste Raw Text )                                                       |
|  [ https://example.com/article                                ] [ Verify -> ]     |
|  Presets: [ 1. Clean IEA Report ] [ 2. Outdated / Scammy Claim ] [ 3. Mixed ]     |
+-----------------------------------------+-----------------------------------------+
|  HUMAN TRUST REPORT (Left 60%)          |  AI AGENT FIREWALL OUTPUT (Right 40%)   |
|                                         |                                         |
|  OVERALL TRUST SCORE: 76 / 100          |  [ Clean Context ] [ Full JSON ] [cURL] |
|  [==================------]             |  +-----------------------------------+  |
|  3 of 4 verified · 1 disputed filtered  |  | // DISPUTED claims auto-stripped  |  |
|                                         |  | {                                 |  |
|  +-----------------------------------+  |  |   "overall_trust_score": 76,      |  |
|  | [VERIFIED]              96% conf  |  |  |   "clean_agent_context": "..."    |  |
|  | Global renewable capacity grew... |  |  | }                                 |  |
|  | Confirmed by IEA Renewables 2023. |  |  +-----------------------------------+  |
|  | Sources: [iea.org] [reuters.com]  |  |  [ Copy Clean Context ] [ Copy JSON ]   |
|  +-----------------------------------+  |                                         |
|                                         |  BEFORE vs. AFTER PROOF STRIP           |
|  +-----------------------------------+  |  Raw Scrape -> Hallucinated 95% stat    |
|  | [DISPUTED]  STRIPPED    88% conf  |  |  VeriScrape -> Blocked before LLM       |
|  | Solar accounted for 95% of all... |  +-----------------------------------------+
|  +-----------------------------------+                                            |
+-----------------------------------------------------------------------------------+
```

---

## 4. Essential Micro-Interactions (What Makes Judges Lean Forward)
1. **Live Telemetry Pill (Top Bar):** Reads `X-Latency-Ms` and `X-Cache-Status` from FastAPI response headers. Shows `2,410 ms · LIVE` on first run and `18 ms · CACHED` (emerald dot) on second click.
2. **Stepwise Loading State:** While awaiting `/api/verify`, show a compact monospace pipeline indicator:
   `1. Fetching & cleaning HTML` -> `2. Extracting atomic claims` -> `3. Parallel Gemini Search Grounding` -> `4. Computing Trust Envelope`.
3. **Automatic Fallback Banner:** If the API returns HTTP `422` (`SCRAPE_BLOCKED`), display a calm amber alert banner with a one-click **"Switch to Paste Raw Text"** button—never a raw browser error.
4. **Stripped Claim Indicator:** On `DISPUTED` claim cards, show a crisp muted tag `FILTERED FROM AGENT CONTEXT` so judges visually connect the red badge to the clean JSON on the right.
5. **One-Click Copy Buttons:** Both `Copy Clean Context` (copies `clean_agent_context` string) and `Copy cURL` (copies a ready-to-run terminal command pointing to the live Cloud Run URL) must flip to `Copied` with a check icon for 2 seconds.

---

## 5. Master Prompt for Antigravity / Cline / OpenCode (Copy-Paste)
> Build the VeriScrape frontend in Next.js (App Router) + TypeScript + Tailwind CSS + `lucide-react` following `UI_INFRASTRUCTURE_SPEC.md` strictly.
>
> Requirements:
> 1. Aesthetic: High-contrast developer infrastructure workbench (Linear / Vercel / Stripe Docs). Crisp `#FAFAFA` canvas, `#FFFFFF` cards, `1px solid #E4E4E7` hairline borders, `#09090B` primary ink, `JetBrains Mono` for metrics/URLs/JSON, dark `#0C0C0E` code inspector panel. Zero purple gradients, zero glow shadows, zero emojis.
> 2. Load initial state from `src/lib/mock.json` when `NEXT_PUBLIC_USE_MOCK=true`, or call `${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/api/verify` via `POST` with `{ url, raw_text, max_claims: 4 }`.
> 3. Read `X-Latency-Ms` and `X-Cache-Status` headers from the fetch response and render them in the top utility bar telemetry pill.
> 4. Include a segmented toggle for `URL` vs `Paste Raw Text`, plus 3 one-click preset demo chips below the input bar.
> 5. Split desktop view (`lg:grid-cols-12`): Left 7 cols = Overall Trust Score bar + Claim Audit Cards (`VERIFIED` emerald, `DISPUTED` rose + `FILTERED FROM AGENT CONTEXT` tag, `UNVERIFIED` amber) with clickable source domain chips. Right 5 cols = Sticky dark code inspector with 3 tabs (`Clean Context`, `Full JSON`, `cURL`) and working clipboard copy buttons.
> 6. Handle HTTP `422` cleanly by showing a banner offering to switch to the `Paste Raw Text` tab.
