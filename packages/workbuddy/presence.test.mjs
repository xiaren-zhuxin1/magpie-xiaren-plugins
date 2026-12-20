// The desktop's SessionPresenceService (main/connector-harness-marketplace.js,
// WorkBuddy 5.13.2): after a sign-in, POST /v2/plugin/auth/sessions/report
// once per device and account (no body, with the device-report headers), then
// POST /v2/plugin/auth/sessions/heartbeat on the interval the answer names
// (next_heartbeat_seconds, 30 s by default, 10-3600 s), backing off to five
// minutes on failure and retrying every 30 minutes on a 404/501. The reported
// marker is the desktop's own file under ~/.workbuddy/auth.
import { afterEach, beforeEach, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { hostname, tmpdir } from "node:os"
import { join } from "node:path"
import { _internal } from "./index.mjs"

const SITE = _internal.SITES.workbuddy
const ACCOUNT = { access: "tok-1", uid: "u-1", domain: "www.workbuddy.cn" }
const DEVICE_ID = "aa845256-1234-4abc-9def-0123456789ab"
const KEYS = ["WORKBUDDY_CONFIG_DIR", "WORKBUDDY_DEVICE_ID", "MAGPIE_WORKBUDDY_DEVICE_TOKEN", "MAGPIE_WORKBUDDY_PRESENCE", "MAGPIE_WORKBUDDY_DEVICE_ID", "MAGPIE_WORKBUDDY_DIR"]
const SAVED = {}
let dir
const real = globalThis.fetch
let sent = []

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "wb-presence-"))
  for (const k of KEYS) SAVED[k] = process.env[k]
  process.env.WORKBUDDY_CONFIG_DIR = dir
  process.env.WORKBUDDY_DEVICE_ID = DEVICE_ID
  process.env.MAGPIE_WORKBUDDY_DEVICE_TOKEN = "v3:tok-from-the-test"
  process.env.MAGPIE_WORKBUDDY_PRESENCE = "on"
  delete process.env.MAGPIE_WORKBUDDY_DEVICE_ID
  delete process.env.MAGPIE_WORKBUDDY_DIR
  sent = []
  globalThis.fetch = async (url, init) => {
    sent.push({ url: String(url), method: init?.method, headers: new Headers(init?.headers), body: init?.body })
    return new Response(JSON.stringify({ code: 0, data: { next_heartbeat_seconds: 10 } }), { headers: { "content-type": "application/json" } })
  }
})

afterEach(() => {
  _internal.presenceStop()
  globalThis.fetch = real
  for (const k of KEYS) {
    if (SAVED[k] === undefined) delete process.env[k]
    else process.env[k] = SAVED[k]
  }
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch {}
})

// observe starts the service with its 500 ms timer; drive the tick by hand
function observed(account = ACCOUNT) {
  _internal.presenceObserve(SITE, account)
  const p = _internal.presence
  const gen = p.gen
  clearTimeout(p.timer)
  p.timer = null
  return gen
}
const pathOf = (u) => new URL(u).pathname

test("the first tick reports the device once, then heartbeats on the answer's interval", async () => {
  const gen = observed()
  const next = await _internal.presenceTick(SITE, gen)
  expect(next).toBe(10000)
  expect(sent.map((s) => pathOf(s.url))).toEqual(["/v2/plugin/auth/sessions/report", "/v2/plugin/auth/sessions/heartbeat"])
  const [report, beat] = sent
  for (const s of sent) {
    expect(s.method).toBe("POST")
    expect(s.body).toBeUndefined()
    expect(s.headers.get("authorization")).toBe("Bearer tok-1")
    expect(s.headers.get("x-domain")).toBe("www.workbuddy.cn")
    expect(s.headers.get("x-client-product")).toBe("workbuddy-desktop")
    expect(s.headers.get("x-custom-channel-id")).toBe("unknown")
    expect(s.headers.get("x-device-token")).toBe("v3:tok-from-the-test")
  }
  // the report carries the device-report headers, the heartbeat does not
  expect(report.headers.get("x-device-id")).toBe(DEVICE_ID)
  expect(report.headers.get("x-channel-device-id")).toBe(DEVICE_ID)
  expect(report.headers.get("x-device-name")).toBe(encodeURIComponent(hostname().trim().replace(/\.local$/i, "").slice(0, 64)))
  expect(beat.headers.get("x-device-id")).toBeNull()
  // the desktop's own marker, written with the fingerprint the app uses
  const marker = _internal.presenceMarkerFile(SITE)
  expect(marker).toBe(join(dir, "auth", "workbuddy-desktop.device-report"))
  expect(readFileSync(marker, "utf8")).toBe(_internal.presenceFingerprint(ACCOUNT) + "\n")
  expect(_internal.presenceFingerprint(ACCOUNT)).toBe([DEVICE_ID, hostname().trim().replace(/\.local$/i, ""), "u-1", ""].join("\u001f"))
})

test("a second tick only heartbeats: the marker says the device was reported", async () => {
  const gen = observed()
  await _internal.presenceTick(SITE, gen)
  clearTimeout(_internal.presence.timer)
  _internal.presence.timer = null
  sent = []
  const next = await _internal.presenceTick(SITE, gen)
  expect(next).toBe(10000)
  expect(sent.map((s) => pathOf(s.url))).toEqual(["/v2/plugin/auth/sessions/heartbeat"])
})

test("a marker the desktop wrote for the same device and account skips the report", async () => {
  mkdirSync(join(dir, "auth"), { recursive: true })
  writeFileSync(join(dir, "auth", "workbuddy-desktop.device-report"), _internal.presenceFingerprint(ACCOUNT) + "\n")
  const gen = observed()
  await _internal.presenceTick(SITE, gen)
  expect(sent.map((s) => pathOf(s.url))).toEqual(["/v2/plugin/auth/sessions/heartbeat"])
})

test("the heartbeat interval is clamped to 10-3600 s, 30 s when unnamed", () => {
  expect(_internal.presenceNextMs(10)).toBe(10000)
  expect(_internal.presenceNextMs(5)).toBe(10000)
  expect(_internal.presenceNextMs(99999)).toBe(3600000)
  expect(_internal.presenceNextMs(undefined)).toBe(30000)
})

test("a failing heartbeat backs off 30 s, 60 s, ... to 5 minutes; a 404 waits 30 minutes", async () => {
  const gen = observed()
  const p = _internal.presence
  globalThis.fetch = async (url, init) => {
    sent.push({ url: String(url), method: init?.method, headers: new Headers(init?.headers) })
    if (pathOf(String(url)).endsWith("/report")) return new Response(JSON.stringify({ code: 0 }), { headers: { "content-type": "application/json" } })
    if (p.failures === 0) return new Response("{}", { status: 500 })
    if (p.failures === 1) return new Response("{}", { status: 500 })
    return new Response("{}", { status: 404 })
  }
  const first = await _internal.presenceTick(SITE, gen)
  expect(first).toBe(30000)
  clearTimeout(p.timer); p.timer = null
  const second = await _internal.presenceTick(SITE, gen)
  expect(second).toBe(60000)
  clearTimeout(p.timer); p.timer = null
  const third = await _internal.presenceTick(SITE, gen)
  expect(third).toBe(1800000)
})

test("an API key has no session to keep present", () => {
  _internal.presenceObserve(SITE, { source: "key", access: "ck_x", uid: "u" })
  expect(_internal.presence.key).toBe("")
  expect(_internal.presence.timer).toBeNull()
})

test("a different account restarts the service; the same one only takes the new token", () => {
  observed(ACCOUNT)
  const gen1 = _internal.presence.gen
  _internal.presenceObserve(SITE, { ...ACCOUNT, access: "tok-2" })
  expect(_internal.presence.gen).toBe(gen1)
  expect(_internal.presence.access).toBe("tok-2")
  _internal.presenceObserve(SITE, { ...ACCOUNT, uid: "u-2" })
  expect(_internal.presence.gen).toBe(gen1 + 1)
  expect(_internal.presence.access).toBe("tok-1")
})