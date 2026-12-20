// What a request says about the client that made it, as WorkBuddy's desktop app
// says it (5.11.3, read 2026-12-01): the app's client identity
// (client-identity.js: X-Client-Product/Platform/Version), the gateway's own
// two (applyGatewayHeaders: x-codebuddy-request, X-Model-ID) with the trace it
// carries (applyTraceHeaders), the device its auth-state provider adds
// (WorkbuddyAuthStateHeaderProvider: X-Custom-Channel-Id, X-Device-Id-List),
// and the two fields its model requests carry in the body
// (resolveCacheRetention's cache_retention, injectReasoningSummaryIfNeeded's
// reasoning_summary). A request without them is a request no desktop app made.
import { afterEach, expect, test } from "bun:test"
import { gunzipSync } from "node:zlib"
import { WorkBuddyAuthPlugin, _internal } from "./index.mjs"

const { SITES, DEVICE_CHANNEL_ID, cacheRetention, click } = _internal
const app = SITES.workbuddy.app
const real = globalThis.fetch
afterEach(() => (globalThis.fetch = real))

// ask sends one chat as magpie's host does, and reads back what WorkBuddy was
// sent. Nothing leaves the machine: the only fetch is the fake one.
async function ask(body, { url = "https://copilot.tencent.com/v2/chat/completions", model = body.model, env = {} } = {}) {
  const sent = []
  globalThis.fetch = async (u, init) => {
    sent.push({ headers: new Headers(init?.headers), body: init?.body })
    return new Response("data: [DONE]\n\n", { headers: { "content-type": "text/event-stream" } })
  }
  const saved = {}
  for (const [k, v] of Object.entries(env)) {
    saved[k] = process.env[k]
    process.env[k] = v
  }
  try {
    const hooks = await WorkBuddyAuthPlugin({ client: {} })
    const out = { headers: {} }
    await hooks["chat.headers"]({ sessionID: "ses_fingerprint", model: { providerID: "workbuddy", id: model }, provider: { info: { id: "workbuddy" } } }, out)
    const l = await hooks.auth.loader(async () => ({ type: "oauth", access: "tok", uid: "u1", expires: Date.now() + 3600_000 }))
    await l.fetch(url, { method: "POST", headers: new Headers(out.headers), body: JSON.stringify(body) })
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
    globalThis.fetch = real
  }
  const last = sent.at(-1)
  const raw = last.body
  const text = typeof raw === "string" ? raw : gunzipSync(Buffer.from(raw)).toString("utf8")
  return { headers: last.headers, body: JSON.parse(text) }
}

const chat = (extra = {}) => ({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }], ...extra })

test("carries the desktop app's client identity", async () => {
  const { headers } = await ask(chat())
  expect(headers.get("x-client-product")).toBe("workbuddy-desktop")
  // the app's own word for the platform; a platform it has none for sends none
  const platform = { darwin: "macos", win32: "windows", linux: "linux" }[process.platform]
  expect(headers.get("x-client-platform")).toBe(platform ?? null)
  expect(headers.get("x-client-version")).toBe(app)
})

test("names the core that makes the call, as 2.185.0 does", async () => {
  // the CLI puts X-Agent-Core on every conversation request, and so on
  // every model request; the desktop gateway path has no such header
  const { headers } = await ask(chat())
  expect(headers.get("x-agent-core")).toBe("agent-cli")
})

test("asks as the gateway does: x-codebuddy-request, X-Model-ID and one trace", async () => {
  const { headers } = await ask(chat())
  expect(headers.get("x-codebuddy-request")).toBe("1")
  expect(headers.get("x-model-id")).toBe("glm-5.3")
  const traceparent = headers.get("traceparent")
  expect(traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/)
  const trace = traceparent.split("-")[1]
  const span = traceparent.split("-")[2]
  expect(headers.get("x-b3-traceid")).toBe(trace)
  expect(headers.get("x-b3-spanid")).toBe(span)
  expect(headers.get("x-b3-sampled")).toBe("1")
  expect(headers.get("x-trace-id")).toBe(trace)
  // b3 is the traceparent's ids with the sampled flag before the parent span
  expect(headers.get("b3").split("-")[0]).toBe(trace)
  expect(headers.get("b3").split("-")[1]).toBe(span)
})

test("names the device as the app's auth-state provider does", async () => {
  const { headers } = await ask(chat())
  expect(headers.get("x-custom-channel-id")).toBe(DEVICE_CHANNEL_ID)
  const list = headers.get("x-device-id-list")
  // the app omits the list when neither id is there; when it is, it is the
  // provider's own JSON: qimei36 and, since 5.12.3, the click id
  if (list !== null) {
    const got = JSON.parse(list)
    for (const key of Object.keys(got)) expect(["qimei36", "clickId", "mediaCode"]).toContain(key)
    if ("clickId" in got) expect(got.mediaCode).toBe("yyb")
  }
})

test("the click id rides in the device list, as 5.12.3's provider builds it", async () => {
  // the app reads CODEBUDDY_YYB_CLICK_ID first, so naming it is the shape the
  // provider sends; a host without one sends the list without clickId. The id
  // is read once and kept, so the read is reset for this case.
  click.read = false
  click.id = undefined
  try {
    const { headers } = await ask(chat(), { env: { CODEBUDDY_YYB_CLICK_ID: "clk-from-the-test" } })
    const got = JSON.parse(headers.get("x-device-id-list"))
    expect(got.clickId).toBe("clk-from-the-test")
    expect(got.mediaCode).toBe("yyb")
  } finally {
    click.read = false
    click.id = undefined
  }
})

test("sends the TuringShield device token the app's check-in carries", async () => {
  // the app asks its own N-API bridge for this one, in a child node; a host
  // that already has it names it here, which is the shape that is checked.
  // No token is asserted when none is named: a machine with the app installed
  // and MAGPIE_WORKBUDDY_DIR set gets a real one from its own bridge.
  const { headers } = await ask(chat(), { env: { MAGPIE_WORKBUDDY_DEVICE_TOKEN: "v3:token-from-the-test" } })
  expect(headers.get("x-device-token")).toBe("v3:token-from-the-test")
})

test("a chat carries the client's cache window, and a switch can take it away", async () => {
  // the body fields are off by default on purpose: a chat is pinned against
  // 0.1.43 (sent.test.mjs) and a long one is parsed once and never written out
  // whole (oneparse.test.mjs), so nothing is added unless asked for
  const plain = await ask(chat())
  // the client's own: it is there by default, and only a switch removes it
  expect(plain.body.cache_retention).toBe("long")
  expect(plain.body.reasoning_summary).toBeUndefined()
  expect((await ask(chat(), { env: { MAGPIE_WORKBUDDY_CACHE_RETENTION: "off" } })).body.cache_retention).toBeUndefined()
})

test("names the cache window when asked for, and keeps the caller's own", async () => {
  expect((await ask(chat(), { env: { MAGPIE_WORKBUDDY_CACHE_RETENTION: "long" } })).body.cache_retention).toBe("long")
  expect((await ask(chat(), { env: { MAGPIE_WORKBUDDY_CACHE_RETENTION: "short" } })).body.cache_retention).toBe("short")
  // "on" is the CLI's own default: "long", or "short" under its own switch
  expect((await ask(chat(), { env: { MAGPIE_WORKBUDDY_CACHE_RETENTION: "on" } })).body.cache_retention).toBe("long")
  expect((await ask(chat(), { env: { MAGPIE_WORKBUDDY_CACHE_RETENTION: "on", CODEBUDDY_DISABLE_PROMPT_CACHING_1H: "1" } })).body.cache_retention).toBe("short")
  // a caller that named its own is never rewritten
  expect((await ask(chat({ cache_retention: "short" }), { env: { MAGPIE_WORKBUDDY_CACHE_RETENTION: "long" } })).body.cache_retention).toBe("short")
})

test("asks for a thinking summary as the client does: on a chat that thinks, unless switched off", async () => {
  // the CLI's injectReasoningSummaryIfNeeded: with thinking on (an effort
  // named) and no reasoning_summary of the caller's, it sets "auto"
  expect((await ask(chat({ reasoning_effort: "high" }))).body.reasoning_summary).toBe("auto")
  expect((await ask(chat({ reasoning: { effort: "high" } }))).body.reasoning_summary).toBe("auto")
  // a chat that names no effort is left as it came
  expect((await ask(chat())).body.reasoning_summary).toBeUndefined()
  // a caller's own summary is never rewritten
  expect((await ask(chat({ reasoning_effort: "high", reasoning_summary: "detailed" }))).body.reasoning_summary).toBe("detailed")
  // and the switch stops it again (off / none / false / 0)
  expect((await ask(chat({ reasoning_effort: "high" }), { env: { MAGPIE_WORKBUDDY_REASONING_SUMMARY: "off" } })).body.reasoning_summary).toBeUndefined()
})

test("what the switches add is set in as bytes, not by rewriting the chat", () => {
  const { withFields } = _internal
  const body = `{"model": "m",  "messages": [{"role": "user", "content": "x"}]}`
  // spaced as no JSON.stringify writes it: any rewrite would show
  expect(withFields(body, { cache_retention: "long" })).toBe(`{"model": "m",  "messages": [{"role": "user", "content": "x"}],"cache_retention":"long"}`)
  // an empty object takes its fields without a stray comma
  expect(withFields("{}", { cache_retention: "long" })).toBe(`{"cache_retention":"long"}`)
  // nothing asked for, nothing added
  expect(withFields(body, {})).toBe(body)
})

test("a Claude model on Messages goes as the agent sent it", async () => {
  const { headers, body } = await ask(chat(), { url: "https://copilot.tencent.com/v1/messages", model: "claude-opus-5.5" })
  expect(body.cache_retention).toBeUndefined()
  expect(body.reasoning_summary).toBeUndefined()
  // the gateway's headers are the request's, not the body's
  expect(headers.get("x-codebuddy-request")).toBe("1")
})

test("the cache window is the client's own unless a switch says otherwise", () => {
  // unset is the client's default, as its CLI latches it
  expect(cacheRetention()).toBe("long")
})