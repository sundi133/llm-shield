# Spec: forward only Shield's own cookie

Status: approved 2026-12-29 (Q1 to Q3 as recommended).

## 1. Problem and outcome

Customers forward two kinds of path to Shield's collector: decoy paths, and
`/_shs/` when the script runs through their own site. The rules we give them
pass on every request header. A visitor's cookies for the customer's site,
login cookie included, therefore reach Shield.

| # | Where | What is sent | How often |
|---|---|---|---|
| F1 | Generated decoy rules (`edge_nginx`), and the JSON form, which lists `Cookie` under `keep_headers` | All cookies | Only requests to a decoy path |
| F2 | `/_shs/` recipes in `docs/agent-detection-quickstart.md`: Nginx, Apache, Cloudflare, CloudFront, Node, platform rewrites; and the Nginx copy in the integration guide | All cookies | **Every protected page view**, for customers who forward `/_shs/` |
| F3 | Generated decoy rules | The body of a POST to the fake staff login, so whatever was typed as a password | Rare |

Checked against the real collector (2026-12-29):

- It reads one cookie, `_shs`. It does not store other cookies or decoy bodies.
- A request with only `_shs` gives the same result as one with all cookies.
- An empty `_shs=` gives the same result as no cookie.
- A decoy POST without its body gets the same answer.

So nothing is lost by not sending them. The docs already tell customers that
their cookies are never collected. This makes that true on the wire as well.

The direct script (option A) is not affected: a browser does not send the
customer's cookies to another site. The app recipe
(`examples/agd-decoys/forward-decoys.mjs`) and the request-summary recipes
already send only `_shs`.

**Done when** every rule and recipe we publish sends no cookie but `_shs`, no
decoy sends a body, and tests keep it so.

**Not in scope:** changing rules on a customer's server (we cannot), and the
other headers. `Authorization` must stay on decoy paths, because that is where
an agent presents the fake key.

## 2. Plane and latency

Admin plane: the portal's rule generator, and docs. No collector change. The
guard path (`/guardrails/*`, `cap/mint`, `tools/call`) is not touched.

## 3. Data model

None.

## 4. Changes

### 4.1 Generated decoy rules, `core/agent_detection/decoys.py`

Added to every `location` in `edge_nginx`:

```nginx
        proxy_set_header Cookie "_shs=$cookie__shs";
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
```

`$cookie__shs` is built into Nginx, and our indicator feed already uses it. There
is still no variable in `proxy_pass`, so no resolver is needed.

`edge_json`: `Cookie` leaves `keep_headers`. Two keys are added, none renamed:
`"keep_cookies": ["_shs"]` and `"forward_body": false`.

The comment at the top of the rules says that they send only Shield's cookie.

### 4.2 `/_shs/` recipes in the docs

| Recipe | Change |
|---|---|
| Nginx (both pages, where still present) | `proxy_set_header Cookie "_shs=$cookie__shs";` |
| Apache | Read `_shs` with `SetEnvIf`, unset `Cookie`, then set it to `_shs` alone |
| Cloudflare Worker | Replace the `Cookie` header with `_shs`, or delete it |
| CloudFront | Origin request policy: cookies, **include only** `_shs` |
| Node (Express) | Set or remove `Cookie` in `proxyReq` |
| Platform rewrites | They cannot filter cookies. Say so, and recommend option A there |

The `/_shs/` body stays: it is the script's report.

### 4.3 Customers who already pasted rules

Their rules keep working and keep sending cookies until they are replaced. The
Decoys guide and the quickstart get a short note: "Set this up before 30
December 2026? Copy the rules again." The PR and release note say the same.

## 5. Security and compatibility

Less data leaves the customer. Detection does not change. Old rules keep
working, so there is no flag and no migration step on our side.

## 6. Packaging and deploy

No dependency, no new import, no variable. Rebuild the **admin image** for the
generator. The docs publish from `main`.

## 7. Edge cases

| Case | Result |
|---|---|
| Visitor has no `_shs` | Nginx sends `Cookie: _shs=`. The collector treats it as no cookie |
| A made-up `_shs` value | As today: anything but 24 hex characters is ignored |
| HEAD, GET with no body | `Content-Length` is cleared, nothing else changes |
| Collector down | As today: decoy paths answer 404 |

## 8. Tests

- Every generated `location` sets `Cookie` to `_shs` only, and sends no body.
  `Cookie` is not in the JSON `keep_headers`.
- Collector: only `_shs` gives the same session as the full cookie header; `_shs=`
  gives the same as none; a decoy POST answers the same without its body.
- **Real Nginx:** start it with the generated rules, send a login cookie and a
  form, and check what arrives. Runs in CI, and is skipped where Nginx is missing.
- Docs: every `/_shs/` recipe that can filter names `_shs` for cookies. The
  Cloudflare and Node recipes are taken from the page and run.
- Full suite in a clean venv, then the `pytest` CI gate.

## 9. Decisions

| # | Question | Recommended |
|---|---|---|
| Q1 | Fix the `/_shs/` recipes too (F2)? | Yes. They send far more than the decoys do |
| Q2 | Stop sending decoy form bodies too (F3)? | Yes. Shield never reads them |
| Q3 | Order with the docs PR (#750), which edits the same pages? | Merge #750 first, then build this on top |

## 10. Tasks

One PR: generator, recipes, notes and tests together, so the docs and the portal
agree.
