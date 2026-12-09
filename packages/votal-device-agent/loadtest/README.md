# Device agent load test

Measures what the Votal device agent adds to AI traffic on a laptop under
heavy use (POC test AG-60). Spec: `docs/specs/device-agent-load-test.md`.

It runs the agent's own proxy and decision engine against a local fake AI
service, sends every request once through the agent and once directly, and
reports the difference, plus the agent's CPU, memory and queues. Nothing is
sent to a real AI provider or to Shield, and nothing is added to the laptop's
certificate store.

## Run it

```bash
python -m venv /tmp/lt && /tmp/lt/bin/pip install -r packages/votal-device-agent/loadtest/requirements.txt
/tmp/lt/bin/python packages/votal-device-agent/loadtest/run_load.py --profile smoke
```

| Profile | What it does | Time |
|---|---|---|
| `smoke` | 4 tabs, fake Shield (50 ms); the CI check | 1 min |
| `poc` | 8 tabs ramping up, uploads to 1 MiB and over | 10 min |
| `saturate` | 16 tabs, a slow fake Shield (400 ms), then 5 min idle to watch the backlog drain | 10 min |

Options:

- Shield's `/guardrails/input` is always a scripted fake: from agent 0.5.3
  there is no local model, and a load test must not load the real Shield.
- `--model-latency-ms N`: how slow the fake Shield is.
- `--duration-s N`: shorten or lengthen a profile.
- `--allow-battery`: grade a laptop run on battery (refused by default, since
  battery power and heat skew the numbers).

Each run writes `reports/<hardware>-<profile>-<model>-<date>.json` and `.md`.
The exit code is 0 when every enforced budget passes, 1 when one fails or the
run is invalid, 2 for a harness error.

## Reading the report

- **Added latency** per request class: p50, p95 and p99 of (through the agent)
  minus (direct).
- **Budgets**: every limit with its measured value. Budgets marked "reported
  only" never fail the run. A run is invalid, and grades nothing, when the load
  generator itself uses more than 80 % of a core.
- **Shield p95**: the fake Shield's answer time as the agent measured it.
- Blocked prompts (the evaluation set includes sensitive ones) are counted as
  outcomes, not failures.

The budgets are our own proposals from the spec, not an industry standard.

## Observe mode tunnel (unknown AI discovery)

`tunnel_bench.py` is observe mode's release gate (`docs/specs/unknown-ai-sites.md`,
task 4): what a raw tunnel through the agent adds to a connection that is not
to an AI host, against a local TLS server, through and around the agent's
real proxy.

```bash
/tmp/lt/bin/python packages/votal-device-agent/loadtest/tunnel_bench.py --connections 400 --mb 256
```

Budgets: added connection setup (CONNECT and TLS handshake) p50 under 2 ms,
and at least 500 Mbit/s through the tunnel. Exit code 0 when both pass.
