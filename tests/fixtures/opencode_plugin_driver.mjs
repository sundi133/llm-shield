// Runs Shield's OpenCode plugin against a fake OpenCode context, for
// tests/test_opencode_plugin.py. Reads steps from stdin:
//   [{"hook": "tool.execute.before" | "tool.execute.after" |
//             "permission.evaluate" | "session.prompt", "event": {...}}, ...]
// and prints {"id", "registered", "out": [{"ok", "error"?, "event"}]}, where
// "event" is the event after the hook ran (hooks change it in place).
import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"

const plugin = (await import(pathToFileURL(process.argv[2]).href)).default
const hooks = {}
const domain = (name) => ({ hook: async (n, f) => { hooks[`${name}.${n}`] = f } })
await plugin.setup({
  location: { directory: process.argv[3] || "/work/proj" },
  tool: domain("tool"), permission: domain("permission"), session: domain("session"),
})
const out = []
for (const step of JSON.parse(readFileSync(0, "utf8"))) {
  const e = step.event
  try {
    await hooks[step.hook](e)
    out.push({ ok: true, event: e })
  } catch (err) {
    out.push({ ok: false, error: String(err && err.message), event: e })
  }
}
console.log(JSON.stringify({ id: plugin.id, registered: Object.keys(hooks).sort(), out }))
