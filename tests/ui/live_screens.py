"""Live UI smoke + screenshots of the DEPLOYED app (real data).

    uv run -q --no-project --python 3.11 --index-url https://pypi.org/simple/ --with playwright \
        python tests/ui/live_screens.py --url <your-app-url> [--profile DEFAULT] [--shots docs/screenshots]

For every route: waits for the page header and for skeletons to clear, fails on an error boundary / error state,
records the source pill(s) and console errors, and saves `live-<route>.png`. Exit code 1 if any page fails or any
page is served from the synthetic tier (pass --allow-synthetic to only warn).
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

ROUTES = [
    "/how-it-works", "/", "/security", "/security/alerts", "/security/access", "/security/privileged",
    "/security/findings", "/security/certifications", "/security/history", "/security/compliance",
    "/cost", "/cost/explorer", "/cost/anomalies", "/cost/budgets", "/cost/optimization", "/cost/chargeback",
    "/remediation", "/audit", "/genie", "/data-model", "/coverage", "/admin",
    "/security/access?principal=GROUP:account%20users",
    "/security/access?securable=demo_catalog&type=CATALOG",
]


def token(profile: str) -> str:
    out = subprocess.check_output(["databricks", "auth", "token", "-p", profile, "-o", "json"])
    return json.loads(out)["access_token"]


def slug(route: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", route.lower()).strip("-")
    return s or "command-center"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--profile", default="DEFAULT")
    ap.add_argument("--shots", default="docs/screenshots")
    ap.add_argument("--allow-synthetic", action="store_true")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    from playwright.sync_api import sync_playwright

    base = args.url.rstrip("/")
    host = urlparse(base).netloc
    bearer = {"Authorization": f"Bearer {token(args.profile)}"}
    shots = Path(args.shots)
    shots.mkdir(parents=True, exist_ok=True)
    routes = [r for r in ROUTES if not args.only or re.search(args.only, r)]
    failures, synthetic, results = [], [], []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        ctx = browser.new_context(viewport={"width": 1600, "height": 1000}, device_scale_factor=1)

        def add_token(route, request):
            headers = dict(request.headers)
            if urlparse(request.url).netloc == host:
                headers.update(bearer)
            route.continue_(headers=headers)

        ctx.route("**/*", add_token)
        page = ctx.new_page()
        errors: list[str] = []
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        for r in routes:
            errors.clear()
            t0 = time.time()
            page.goto(base + r, wait_until="domcontentloaded", timeout=90_000)
            ok, note = True, ""
            try:
                page.wait_for_selector('[data-testid="page-header"]', timeout=60_000)
                # let data load: wait until no skeletons remain (bounded)
                deadline = time.time() + 45
                while time.time() < deadline and page.locator('[data-testid^="skeleton"]').count() > 0:
                    page.wait_for_timeout(500)
                page.wait_for_timeout(1500)
            except Exception as exc:  # noqa: BLE001
                ok, note = False, f"no page header: {exc}"
            if page.locator('[data-testid="error-boundary"]').count():
                ok, note = False, "error boundary"
            pills = page.locator('[data-testid="source-pill"]')
            sources = sorted({pills.nth(i).get_attribute("data-source") or "?" for i in range(pills.count())})
            if "synthetic" in sources and not r.startswith("/how-it-works"):  # How It Works shows all tiers as a legend
                synthetic.append(r)
            real_errors = [e for e in errors if "fonts.g" not in e and "favicon" not in e]
            page.screenshot(path=str(shots / f"live-{slug(r)}.png"), full_page=False)
            dt = round(time.time() - t0, 1)
            results.append({"route": r, "ok": ok, "sources": sources, "seconds": dt, "console_errors": real_errors[:3], "note": note})
            print(f"{'OK ' if ok else 'ERR'} {dt:>5}s {r:<55} sources={sources} errors={len(real_errors)} {note}")
            if not ok:
                failures.append(r)
        browser.close()
    (shots / "live_results.json").write_text(json.dumps(results, indent=1))
    print(f"\n{len(routes) - len(failures)}/{len(routes)} pages OK; synthetic on: {synthetic or 'none'}")
    if failures or (synthetic and not args.allow_synthetic):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
