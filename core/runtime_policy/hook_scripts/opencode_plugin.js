// Votal Shield plugin for OpenCode 2 (docs/specs/opencode-agent-hooks.md).
//
// Written by the Votal device agent into OpenCode's system plugin folder, so
// it loads for every user. Before each tool call, after each completed call
// and on each prompt it asks the device agent on 127.0.0.1 (with the agent's
// local secret), which asks Shield with the device key. Answers are Copilot's
// top-level fields (section 4.3):
//
//   before a call   permissionDecision "deny"  -> throw: the call fails and
//                                                  the model sees the reason
//   after a call    modifiedResult             -> the model sees only that text
//                   decision "block"           -> the model sees only the reason
//   on a prompt     decision "block"           -> the prompt is replaced by a
//                                                  notice (a throw fails the
//                                                  whole request, task 0 V3)
//                   additionalContext          -> appended to the prompt
//
// fetch() inside Code Mode reaches no tool hook; it is checked through the
// permission hook, as a webfetch (task 0 V8).
//
// Reads hook.conf and the local secret on every call, so a fleet's
// on_unreachable change needs no rewrite. Sends nothing anywhere but the
// loopback address in hook.conf.

import { readFileSync } from "node:fs"

const CONF = "__VOTAL_HOOK_CONF__"
const PREFIX = "Blocked by Votal Shield: "
const LOOPBACK = /^http:\/\/(127\.0\.0\.1|\[::1\]|localhost):[0-9]{1,5}$/
const MAX_TRACKED = 1000

function readConf(path) {
  let text
  try {
    text = readFileSync(path, "utf8")
  } catch {
    return null
  }
  const conf = {}
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/.exec(line)
    if (m) conf[m[1]] = m[2]
  }
  const url = (conf.SHIELD_URL || "").replace(/\/+$/, "")
  if (!LOOPBACK.test(url) || !conf.SHIELD_LOCAL_SECRET_FILE) return null
  let secret = ""
  try {
    secret = readFileSync(conf.SHIELD_LOCAL_SECRET_FILE, "utf8").trim()
  } catch {
    return null
  }
  if (!secret) return null
  const seconds = Number(conf.SHIELD_TIMEOUT)
  return {
    url,
    secret,
    deny: (conf.ON_UNREACHABLE || "deny") !== "allow",
    timeoutMs: (Number.isFinite(seconds) && seconds > 0 ? Math.min(seconds, 120) : 25) * 1000,
  }
}

function reasonOf(text, fallback) {
  const r = typeof text === "string" && text.trim() ? text.trim() : fallback
  return r.startsWith(PREFIX) || r.startsWith("[") ? r : PREFIX + r
}

// The text the model would see from a completed call.
function resultText(result) {
  if (!result || typeof result !== "object") return ""
  const c = result.content
  if (typeof c === "string") return c
  if (Array.isArray(c)) {
    const parts = c.filter((p) => p && p.type === "text" && typeof p.text === "string")
    if (parts.length) return parts.map((p) => p.text).join("\n")
  }
  try {
    return JSON.stringify(result.output ?? c ?? "")
  } catch {
    return ""
  }
}

// One question to the device agent. {answer} or {unreachable: conf-or-null}.
async function ask(event, body, conf = readConf(CONF)) {
  if (!conf) return { unreachable: null }
  try {
    const res = await fetch(`${conf.url}/v1/local/opencode/hook?event=${event}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Votal-Local-Secret": conf.secret },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(conf.timeoutMs),
    })
    if (res.status !== 200) return { unreachable: conf }
    const answer = await res.json()
    if (!answer || typeof answer !== "object" || Array.isArray(answer)) return { unreachable: conf }
    return { answer }
  } catch {
    return { unreachable: conf }
  }
}

function remember(set, id) {
  if (set.size >= MAX_TRACKED) set.clear()
  set.add(id)
}

export default {
  id: "votal.shield",
  setup: async (ctx) => {
    const cwd = () => {
      const d = ctx && ctx.location && ctx.location.directory
      return typeof d === "string" ? d : process.cwd()
    }
    const codeModeCalls = new Set()      // ids of running `execute` calls

    async function before(tool, args, meta) {
      const { answer, unreachable } = await ask("preToolUse", {
        sessionId: meta.sessionID || "", cwd: cwd(), toolName: tool, toolArgs: args ?? {},
        toolCallId: meta.id || "", agent: meta.agent || "", codemode: !!meta.codemode,
      })
      if (answer) {
        return answer.permissionDecision === "deny"
          ? reasonOf(answer.permissionDecisionReason, "this action is not allowed")
          : ""
      }
      if (unreachable === null) {
        return PREFIX + "its settings on this laptop could not be read, so this action is not allowed"
      }
      return unreachable.deny
        ? PREFIX + "Shield could not be reached, so this action is not allowed"
        : ""
    }

    await ctx.tool.hook("execute.before", async (e) => {
      if (e.tool === "execute" && !e.codemode && e.id) remember(codeModeCalls, e.id)
      const denied = await before(e.tool, e.input, e)
      if (denied) throw new Error(denied)
    })

    await ctx.tool.hook("execute.after", async (e) => {
      if (e.tool === "execute") codeModeCalls.delete(e.id)
      if (e.status !== "completed" || !e.result) return
      const { answer, unreachable } = await ask("postToolUse", {
        sessionId: e.sessionID || "", cwd: cwd(), toolName: e.tool, toolArgs: e.input ?? {},
        toolCallId: e.id || "", agent: e.agent || "", codemode: !!e.codemode,
        toolResult: { resultType: "success", textResultForLlm: resultText(e.result) },
      })
      let text = null
      if (answer) {
        const m = answer.modifiedResult
        if (m && typeof m.textResultForLlm === "string") text = m.textResultForLlm
        else if (answer.decision === "block") text = reasonOf(answer.reason, "[Shield withheld this result]")
      } else if (unreachable && unreachable.deny) {
        text = "[Shield withheld this result: Shield could not be reached]"
      }
      // The original output and metadata go: only the checked text remains.
      if (text !== null) e.result = { content: text, metadata: {} }
    })

    await ctx.permission.hook("evaluate", async (e) => {
      // Only fetch() inside a Code Mode program: a webfetch tool call was
      // already checked before it ran.
      const src = e.source || {}
      if (e.action !== "webfetch" || !codeModeCalls.has(src.id)) return
      const urls = Array.isArray(e.resources) ? e.resources.filter((r) => typeof r === "string") : []
      for (const url of urls.length ? urls : [""]) {
        const denied = await before("webfetch", { url }, {
          sessionID: e.sessionID, id: src.id, agent: e.agent, codemode: true,
        })
        if (denied) {
          e.effect = "deny"
          e.message = denied
          return
        }
      }
    })

    await ctx.session.hook("prompt", async (e) => {
      const p = e.prompt
      if (!p || typeof p.text !== "string" || !p.text.trim()) return
      const { answer, unreachable } = await ask("userPromptSubmitted", {
        sessionId: e.sessionID || "", cwd: cwd(), prompt: p.text,
      })
      let reason = null
      if (answer && answer.decision === "block") {
        reason = reasonOf(answer.reason, "this request is not allowed")
      } else if (!answer && unreachable && unreachable.deny) {
        reason = PREFIX + "Shield could not be reached, so this request is not allowed"
      }
      if (reason !== null) {
        p.text = "[The user's message was blocked by Votal Shield and removed before you " +
          "could see it. Tell the user it was blocked, with this reason, and do nothing " +
          "else: " + reason + "]"
        for (const k of ["files", "agents", "skills"]) if (Array.isArray(p[k])) p[k] = []
      } else if (answer && typeof answer.additionalContext === "string" && answer.additionalContext) {
        p.text = p.text + "\n\n" + answer.additionalContext
      }
    })
  },
}
