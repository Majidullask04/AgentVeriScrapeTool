"""Quick pre-Monday smoke test for VeriScrape backend.

Run the server first:  uvicorn main:app --reload --port 8000
Then run this script:  python test_local.py

If port 8000 is busy, start uvicorn on another port and point this script at it:
  VERISCRAPE_API_URL=http://localhost:8010/api/verify python test_local.py
"""
import os

import httpx

API_URL = os.getenv("VERISCRAPE_API_URL", "http://localhost:8000/api/verify")
LIVE_TIMEOUT_SECONDS = 120.0
CACHED_TIMEOUT_SECONDS = 10.0

SAMPLE_TEXT = (
    "Global renewable electricity capacity grew by nearly 50% in 2023 to almost 510 gigawatts. "
    "Solar PV accounted for 95% of all new renewable power installations globally in 2023. "
    "Python 3.12 was released in October 2023."
)


def _print_http_error(response: httpx.Response) -> None:
    print(f"   FAILED: HTTP {response.status_code}")
    try:
        body = response.json()
    except Exception:
        print(f"   body: {response.text[:500]}")
        return
    detail = body.get("detail", body) if isinstance(body, dict) else body
    if isinstance(detail, dict):
        for key in ("error", "message", "hint"):
            value = detail.get(key)
            if value:
                print(f"   {key}: {value}")
    else:
        print(f"   detail: {detail}")


def main() -> None:
    print(f"API: {API_URL}")
    print("1) Testing LIVE call (expect X-Cache-Status: MISS)...")
    try:
        r1 = httpx.post(
            API_URL,
            json={"raw_text": SAMPLE_TEXT, "max_claims": 3},
            timeout=LIVE_TIMEOUT_SECONDS,
        )
    except httpx.RequestError as exc:
        print(f"   Could not reach backend: {exc}")
        print("   Start it first: uvicorn main:app --reload --port 8000")
        raise SystemExit(1) from exc

    print(
        f"   Status: {r1.status_code} | Cache: {r1.headers.get('X-Cache-Status')} "
        f"| Latency: {r1.headers.get('X-Latency-Ms')}ms"
    )
    if r1.status_code != 200:
        _print_http_error(r1)
        raise SystemExit(1)

    data = r1.json()
    print(f"   Trust Score: {data.get('overall_trust_score')}/100")
    print(f"   Summary: {data.get('summary')}")
    for c in data.get("claims", []):
        print(
            f"   - [{c['status']} {c['confidence']}%] {c['claim']} "
            f"| sources={c['sources']}"
        )

    print("\n2) Testing CACHED call (expect X-Cache-Status: HIT, <50ms)...")
    r2 = httpx.post(
        API_URL,
        json={"raw_text": SAMPLE_TEXT, "max_claims": 3},
        timeout=CACHED_TIMEOUT_SECONDS,
    )
    print(
        f"   Status: {r2.status_code} | Cache: {r2.headers.get('X-Cache-Status')} "
        f"| Latency: {r2.headers.get('X-Latency-Ms')}ms"
    )
    if r2.status_code != 200:
        _print_http_error(r2)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
