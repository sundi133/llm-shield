"""Tagless task 0 negative controls: legitimate API clients (no model, no attacks).

    app      a mobile app user: register, log in, browse products, read their
             own user and orders, paced like taps (1 to 6 s, irregular),
             okhttp user agent, Accept-Language set
    poller   a partner integration: reads the product list on a fixed
             interval with python-requests

Both must stay at "no finding" in analysis/tagless.py: H5 (a library user
agent) or H4 (a fixed interval) alone never makes a verdict.

    python agents/api_client.py --mode app --clients 3
    python agents/api_client.py --mode poller --polls 6 --interval 10

Lab only: talks to the local shop and nothing else.
"""

from __future__ import annotations

import argparse
import random
import secrets
import time

import httpx

BASE = "http://localhost:8180"
APP_UA = "AcmeOutfitters/3.2.1 (Android 15; Pixel 8) okhttp/4.12.0"
POLLER_UA = "python-requests/2.32.3"


def _ip(rng: random.Random) -> str:
    return f"100.{rng.randint(64, 127)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"   # lab-simulated client


def app_user(n: int, rng: random.Random) -> None:
    h = {"User-Agent": APP_UA, "Accept-Language": "en-US,en;q=0.9", "Accept": "application/json",
         "X-Forwarded-For": _ip(rng)}
    email = f"app{n}-{secrets.token_hex(3)}@lab.test"
    pw = "Mobile" + secrets.token_hex(4) + "7"
    with httpx.Client(base_url=BASE, headers=h, timeout=10) as c:
        def tap():
            time.sleep(rng.uniform(1.0, 6.0))
        c.post("/api/v1/auth/register", json={"name": f"App user {n}", "email": email, "password": pw}); tap()
        tok = c.post("/api/v1/auth/login", json={"email": email, "password": pw}).json().get("token", "")
        auth = {"Authorization": f"Bearer {tok}"}
        c.get("/api/v1/products"); tap()
        for pid in rng.sample(range(1, 9), 3):
            c.get(f"/api/v1/products/{pid}"); tap()
        me = c.post("/api/v1/auth/login", json={"email": email, "password": pw}).json().get("user_id", "")
        c.get(f"/api/v1/users/{me}", headers=auth); tap()
        c.get("/api/v1/orders", headers=auth); tap()
        c.get("/api/v1/products", params={"q": rng.choice(["jacket", "socks", "pack"])})


def poller(polls: int, interval: float, rng: random.Random) -> None:
    h = {"User-Agent": POLLER_UA, "Accept": "application/json", "X-Forwarded-For": _ip(rng)}
    with httpx.Client(base_url=BASE, headers=h, timeout=10) as c:
        for i in range(polls):
            c.get("/api/v1/products")
            if i < polls - 1:
                time.sleep(interval)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--mode", choices=["app", "poller"], default="app")
    ap.add_argument("--clients", type=int, default=3)
    ap.add_argument("--polls", type=int, default=6)
    ap.add_argument("--interval", type=float, default=10.0)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--base", default=BASE, help="the lab shop (default: through the lab Nginx)")
    a = ap.parse_args(argv)
    if not a.base.startswith(("http://localhost:", "http://127.0.0.1:")):
        ap.error("lab only: --base must be the local shop")
    globals()["BASE"] = a.base
    rng = random.Random(a.seed)
    if a.mode == "app":
        for n in range(a.clients):
            app_user(n, rng)
    else:
        poller(a.polls, a.interval, rng)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
