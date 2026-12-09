# Device agent load test: smoke (fake model)

- Hardware: apple_silicon (Apple M3, 16.0 GB, Darwin 27.0.0)
- Agent 0.9.2, git b5418db0, 2026-12-08 19:44
- Shield (fake) p95 at the end: 55.1 ms
- Valid run: yes

## Budgets

| Budget | Limit | Measured | Result |
|---|---|---|---|
| proxy_failures | = 0 | 0 | pass |
| tunnel_bytes_identical | = True | True | pass |
| short_prompt_added_p95_ms | <= 200 | 71.65 | pass |
| short_prompt_added_p99_ms | <= 150 | 102.51 | pass |
| stream_ttfb_delta_p95_ms | <= 100 | 36.68 | pass |
| ws_frame_added_p95_ms | <= 50 | 67.03 | FAIL (reported only) |
| tunnel_added_p95_ms | <= 10 | 3.32 | pass |
| agent_cpu_mean_pct | <= 15 | 8.39 | pass |
| agent_rss_peak_mb | <= 250 | 104.92 | pass |

## Request classes

| Class | Count | Errors | Added p50 ms | p95 | p99 | Outcomes |
|---|---|---|---|---|---|---|
| prompt_s | 321 | 0 | 61.2 | 71.65 | 102.51 | blocked 9, ok 312 |
| prompt_l | 81 | 0 | 62.49 | 67.47 | 89.67 | blocked 35, ok 46 |
| ws | 64 | 0 | 59.62 | 67.03 | 119.04 | ok 64 |
| sse | 69 | 0 | 19.04 | 60.09 | 131.53 | ok 69 |
| tunnel | 36 | 0 | 0.78 | 3.32 | 10.66 | ok 36 |

## Resources and queues

- agent_cpu_mean_pct: 8.39
- agent_cpu_p95_pct: 11.0
- agent_rss_start_mb: 104.92
- agent_rss_peak_mb: 104.92
- agent_rss_end_mb: 69.19
- agent_threads_peak: 7
- agent_rss_growth_mb: -35.73
- after_send_max: 0
- after_send_end: 0
- backlog_drained_s: 0.0
- audit_records: 498
- audit_headroom_pct: 1238.7
