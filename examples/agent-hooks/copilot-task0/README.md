# Copilot hooks: task 0 capture rig

This rig reproduces the captures in `docs/specs/copilot-agent-hooks.md` §9.1.
It runs GitHub Copilot CLI against a scripted model on loopback: no GitHub
sign-in, no real model, and no Shield. Every hook event is logged, and the
hook answers in whatever way you choose, so you can see what Copilot does
with each answer.

| File | What it does |
|---|---|
| `model_stub.py` | An OpenAI-compatible model on `127.0.0.1:18765`. It plays the tool calls in `script.json`, then replies with what it saw last. Requests are logged to `requests.jsonl`. |
| `hook.sh <label>` | The capture hook. It logs each event to `calls.jsonl` and answers according to `mode.<label>` (allow, deny-top, deny-hso, exit2, exit1, bad-json, sleep, context, block-prompt, modified, post-block, ...). |
| `make_workspace.sh <dir> camel\|pascal\|both` | Builds a test repo whose `.github/hooks` registers `hook.sh` for every event. |
| `run.sh "<prompt>" [args]` | Runs one `copilot -p` in the workspace, offline, with a 120 s cap. |
| `mcp_stub.py` | A stdio MCP server, `shieldtest`, with one tool, `get_record`. |
| `http_hook_stub.py` | An HTTP hook endpoint on `127.0.0.1:18766`. It answers according to `http.mode`. Run Copilot with `COPILOT_HOOK_ALLOW_LOCALHOST=1`. |
| `summarize.py calls.jsonl` | Lists each label's payload keys, tool names and argument shapes. |

## Run

Requires Copilot CLI (`npm install -g @github/copilot`, tested on 1.0.117)
and python3. Run it from a copy of this folder, because the rig writes its
logs and its workspace next to the scripts.

```bash
cp -R examples/agent-hooks/copilot-task0 /tmp/task0 && cd /tmp/task0
```

```bash
python3 -I model_stub.py "$PWD" 18765 &
```

```bash
sh make_workspace.sh "$PWD/ws" both
```

```bash
echo '[{"tool":"bash","args":{"command":"touch ran.txt","description":"t"}}]' > script.json
```

```bash
echo deny-top > mode.preToolUse && sh run.sh go
```

```bash
python3 -I summarize.py calls.jsonl
```

To check whether the call ran, look for `ws/ran.txt`. To add the MCP tool,
pass `--additional-mcp-config @mcp.json`, where `mcp.json` contains:

```json
{"mcpServers":{"shieldtest":{"type":"local","command":"python3","args":["-I","<this folder>/mcp_stub.py"],"tools":["*"]}}}
```

Nothing here talks to Shield or uses a key. The fake values in the
workspace (`FAKE_TOKEN=task0-not-a-secret-0000`) are not secrets.
