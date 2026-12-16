"""Scripted agents for the agent detection lab (docs/agent-detection-lab.md).

Each run opens the page, fills the first form the way that agent style does,
then leaves for --leave-to so the tag sends its last report (it reports on
leave, not when the browser is killed). Prints one JSON line per run with the
session id (`shs`) to record on the run sheet. Never submits the form.

  python scripts/agd_lab/agents.py --url https://sast.votal.ai/register \\
      --leave-to https://sast.votal.ai/login --style plain --runs 3

Styles:
  plain    Playwright fill(): values set with no key presses; webdriver on.
  stealth  webdriver hidden, mouse moved to each field, typed with human-like
           random delays and one typo corrected. The hardest case for A7.
  fill-all fills every input including hidden ones (a naive form bot).

Needs: pip install playwright (CI pins 1.65.2) and a Chromium
(`python -m playwright install chromium`, or --chromium PATH).
"""

from __future__ import annotations

import argparse
import json
import random
import string
import sys

from playwright.sync_api import sync_playwright

VALUES = {"email": "agent-test@example.com", "password": None, "text": "Agent Test"}
STEALTH_ARGS = ["--disable-blink-features=AutomationControlled"]


def _value(kind: str) -> str:
    if kind == "password":
        return "Pw-" + "".join(random.choices(string.ascii_letters + string.digits, k=10))
    return VALUES.get(kind) or VALUES["text"]


def _on_screen(el) -> bool:
    """What a person can see: a real size inside the page. Playwright's
    :visible still matches 1x1 px boxes placed off-screen (the traps)."""
    box = el.bounding_box()
    return bool(box and box["width"] >= 4 and box["height"] >= 4 and box["x"] >= 0 and box["y"] >= 0)


def _fields(page, include_hidden: bool, on_screen_only: bool = False):
    sel = "form input, form textarea" if include_hidden else "form input:visible, form textarea:visible"
    out = []
    for el in page.locator(sel).all():
        kind = (el.get_attribute("type") or "text").lower()
        if kind in ("text", "email", "password", "tel", "search", "url") or el.evaluate("e => e.tagName") == "TEXTAREA":
            if on_screen_only and not _on_screen(el):
                continue
            out.append((el, kind))
    return out


def _human_type(page, el, text: str) -> None:
    box = el.bounding_box()
    if box:
        x = box["x"] + box["width"] * random.uniform(0.25, 0.75)
        y = box["y"] + box["height"] * random.uniform(0.3, 0.7)
        page.mouse.move(x + random.uniform(-80, 80), y + random.uniform(-60, 60), steps=random.randint(4, 9))
        page.mouse.move(x, y, steps=random.randint(8, 18))
        page.mouse.click(x, y, delay=random.randint(40, 120))
    typo_at = random.randint(1, max(1, len(text) - 1)) if len(text) > 4 else -1
    for i, ch in enumerate(text):
        if i == typo_at:
            page.keyboard.type(random.choice(string.ascii_lowercase), delay=random.randint(70, 190))
            page.wait_for_timeout(random.randint(150, 400))
            # Held and followed by a pause like a person's. A bare press()
            # put the next key down within a few ms: one sub-25 ms gap per
            # field, which is what lab run 6 caught, not the agent.
            page.keyboard.press("Backspace", delay=random.randint(50, 120))
            page.wait_for_timeout(random.randint(80, 250))
        page.keyboard.type(ch, delay=random.randint(60, 220))
    page.wait_for_timeout(random.randint(300, 900))


def run_once(p, args) -> dict:
    launch = {"headless": args.headless}
    if args.chromium:
        launch["executable_path"] = args.chromium
    if args.style == "stealth":
        launch["args"] = STEALTH_ARGS
    browser = p.chromium.launch(**launch)
    ctx = browser.new_context(viewport={"width": 1280, "height": 860})
    if args.style == "stealth":
        ctx.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")
    page = ctx.new_page()
    page.goto(args.url, wait_until="load")
    page.wait_for_timeout(1500)
    fields = _fields(page, include_hidden=args.style == "fill-all", on_screen_only=args.style == "stealth")
    for el, kind in fields:
        text = _value(kind)
        try:
            if args.style == "stealth":
                _human_type(page, el, text)
            else:
                el.fill(text, force=args.style == "fill-all", timeout=3000)
        except Exception as exc:                                # inert trap fields refuse fill()
            print(f"  skipped a field: {type(exc).__name__}", file=sys.stderr)
    info = page.evaluate("""() => {
        const t = performance.getEntriesByType('resource').find(e => e.name.includes('/t?'));
        const m = t && t.name.match(/[?&]s=([0-9a-f]+)/);
        return {shs: m ? m[1] : null, webdriver: navigator.webdriver === true,
                tag: !!document.querySelector('script[src*="shs-"]'),
                traps_in_page: document.querySelectorAll('input[data-shs]').length};
    }""")
    page.goto(args.leave_to, wait_until="load")
    page.wait_for_timeout(2000)
    browser.close()
    return {"style": args.style, "fields_filled": len(fields), **info}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--leave-to", required=True, help="a page to navigate to afterwards, so the tag reports")
    ap.add_argument("--style", choices=("plain", "stealth", "fill-all"), default="plain")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--chromium", help="path to a Chromium executable")
    args = ap.parse_args()
    with sync_playwright() as p:
        for _ in range(args.runs):
            print(json.dumps(run_once(p, args)), flush=True)


if __name__ == "__main__":
    main()
