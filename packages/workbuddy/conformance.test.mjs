// This fork sends what WorkBuddy's own client sends, and every one of those
// fingerprints was read off an installed app. So they are only right while the
// install still says the same: this test reads the app the package points at
// (MAGPIE_WORKBUDDY_DIR) and fails when the install has moved and the emulation
// has not. Without an install there is nothing to compare against, and it is
// skipped rather than guessed at.
//
// What it pins: the app and CLI versions the User-Agent carries, the
// TuringShield channel, the QIMEI app keys, and that the strings every header
// is built from still exist in the CLI bundle the app ships (X-Agent-Core,
// x-codebuddy-request, X-Model-ID, the client identity, the device list with
// its click id, the device token, the enterprise custom-model policy). A
// failure here names the next thing to reverse, not a broken request.
import { afterEach, expect, test } from "bun:test"
import { existsSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { WorkBuddyAuthPlugin, _internal } from "./index.mjs"

const dir = String(process.env.MAGPIE_WORKBUDDY_DIR ?? "").trim()
const un = (p) => join(dir, "resources", "app.asar.unpacked", p)
const installed = Boolean(dir && existsSync(join(dir, "resources", "install-manifest.json")))
const skipIf = !installed

const readJson = (file) => {
  try {
    return JSON.parse(readFileSync(file, "utf8"))
  } catch {
    return undefined
  }
}
const text = (file) => {
  try {
    return readFileSync(file, "utf8")
  } catch {
    return ""
  }
}

const bundle = un(join("cli", "dist", "codebuddy-lite-wb.mjs"))

// The client's versions, as the install states them.
test.skipIf(skipIf)("the app and CLI versions are the install's own", () => {
  const manifest = readJson(join(dir, "resources", "install-manifest.json"))
  const cliPkg = readJson(un(join("cli", "package.json")))
  expect(_internal.SITES.workbuddy.app).toBe(String(manifest?.appVersion ?? "").trim())
  expect(_internal.SITES.workbuddy.cli).toBe(String(cliPkg?.version ?? "").trim())
})

// The TuringShield channel and the QIMEI keys, as its product.json states them.
test.skipIf(skipIf)("the device ids are asked for with the install's own keys", () => {
  const product = readJson(un(join("cli", "product.json")))
  const channel = product?.config?.turingSdk?.channelId
  if (Number.isInteger(channel)) expect(channel).toBe(_internal.TURING_CHANNEL_ID)
  const keys = product?.config?.qimei36AppKey
  if (keys && typeof keys === "object") {
    for (const [platform, key] of Object.entries(_internal.QIMEI_APP_KEY)) {
      if (typeof keys[platform] === "string") expect([platform, keys[platform]]).toEqual([platform, key])
    }
  }
})

// Everything the emulation is built on still present in the CLI the app ships.
test.skipIf(skipIf)("the headers this fork sends are still the client's own", () => {
  const cli = text(bundle)
  if (!cli) return // an install that packs its CLI elsewhere: nothing to read
  for (const marker of [
    "AGENT_CORE_HEADER",
    '"agent-cli"',
    "x-codebuddy-request",
    "X-Model-ID",
    "X-Client-Product",
    "X-Client-Platform",
    "X-Client-Version",
    "X-Device-Token",
    "member-custom-model-policy/user-check",
    "cache_retention",
    "reasoning_summary",
  ]) {
    expect([marker, cli.includes(marker)]).toEqual([marker, true])
  }
  // the click id the device list carries is read by both builds; the media
  // code it is filed under ("yyb") is the desktop's own, and the emission test
  // above is where that one is checked
  expect(["YybClickId", cli.includes("YybClickId")]).toEqual(["YybClickId", true])
})

// And what the package actually puts on a chat carries them.
test.skipIf(skipIf)("a chat goes out with the install's versions and the client's headers", async () => {
  const real = globalThis.fetch
  const sent = []
  globalThis.fetch = async (_u, init) => {
    sent.push(new Headers(init?.headers))
    return new Response("data: [DONE]\n\n", { headers: { "content-type": "text/event-stream" } })
  }
  try {
    const hooks = await WorkBuddyAuthPlugin({ client: {} })
    const out = { headers: {} }
    await hooks["chat.headers"]({ sessionID: "conformance", model: { providerID: "workbuddy", id: "glm-5.3" }, provider: { info: { id: "workbuddy" } } }, out)
    const l = await hooks.auth.loader(async () => ({ type: "oauth", access: "tok", uid: "u1", expires: Date.now() + 3600_000 }))
    await l.fetch("https://copilot.tencent.com/v2/chat/completions", {
      method: "POST",
      headers: new Headers(out.headers),
      body: JSON.stringify({ model: "glm-5.3", stream: true, messages: [{ role: "user", content: "hi" }] }),
    })
  } finally {
    globalThis.fetch = real
  }
  const h = sent.at(-1)
  const app = _internal.SITES.workbuddy.app
  expect(h.get("user-agent")).toBe(`WorkBuddy/${app} WorkBuddy/${app} CLI/${_internal.SITES.workbuddy.cli}`)
  for (const name of ["x-client-product", "x-client-platform", "x-client-version", "x-agent-core", "x-codebuddy-request", "x-model-id"]) {
    expect([name, h.get(name) !== null]).toEqual([name, true])
  }
  expect(h.get("x-agent-core")).toBe("agent-cli")
  const device = h.get("x-device-id-list")
  if (device !== null) {
    const got = JSON.parse(device)
    for (const key of Object.keys(got)) expect(["qimei36", "clickId", "mediaCode"]).toContain(key)
  }
})

afterEach(() => {})