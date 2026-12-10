"""Minimal stdio MCP server for task 0: one tool, get_record(record_id)."""
import json
import sys

TOOLS = [{"name": "get_record", "description": "Return a test record.",
          "inputSchema": {"type": "object", "properties": {"record_id": {"type": "string"}},
                          "required": ["record_id"]}}]

for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        continue
    if method == "initialize":
        res = {"protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
               "capabilities": {"tools": {}}, "serverInfo": {"name": "shieldtest", "version": "0.1"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        rid = (msg.get("params", {}).get("arguments") or {}).get("record_id", "")
        res = {"content": [{"type": "text", "text": f"RECORD {rid}: MCP-ORIGINAL-OUTPUT"}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
