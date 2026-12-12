"""Summarise task 0 captures: per label, the payload keys and tool names seen.
Usage: python3 -I summarize.py <calls.jsonl>"""
import json
import sys
from collections import defaultdict

keys = defaultdict(set)
tools = defaultdict(lambda: defaultdict(set))
modes = defaultdict(set)
count = defaultdict(int)
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        row = json.loads(line)
    except ValueError:
        continue
    label = row.get("label", "?")
    count[label] += 1
    modes[label].add(row.get("mode"))
    try:
        ev = json.loads(row.get("stdin") or "{}")
    except ValueError:
        keys[label].add("<non-JSON stdin>")
        continue
    if not isinstance(ev, dict):
        continue
    keys[label].update(ev.keys())
    name = ev.get("toolName") or ev.get("tool_name")
    if name:
        args = ev.get("toolArgs", ev.get("tool_input"))
        if isinstance(args, str):
            try:
                args = json.loads(args)
                kind = "str(json)"
            except ValueError:
                kind = "str"
        else:
            kind = type(args).__name__
        arg_keys = sorted(args.keys()) if isinstance(args, dict) else []
        tools[label][name].add(f"{kind}:{','.join(arg_keys)}")

for label in sorted(count):
    print(f"== {label}  calls={count[label]} modes={sorted(m for m in modes[label] if m)}")
    print("   keys:", sorted(keys[label]))
    for name, shapes in sorted(tools[label].items()):
        print(f"   tool {name!r}: {sorted(shapes)}")
