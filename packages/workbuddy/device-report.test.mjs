// WorkBuddy 5.13.2 (read 2026-12-20, main/server.js device-report source and
// connector-harness-marketplace.js getFriendlyDeviceName / getStableDeviceId)
// puts three headers on the requests that carry a sign-in's state or a device
// report: X-Device-Id and X-Channel-Device-Id, the same id, the app's own
// ~/.workbuddy/device-id (WORKBUDDY_DEVICE_ID overrides it the way the app
// takes one: 8-64 of a-z, 0-9 and -); and X-Device-Name, the computer's name
// with ".local" dropped, at most 64 characters, URI-encoded. The sign-in
// state request is the one this package makes; here it is checked to carry
// them, and to leave them out when no device id is known.
import { afterEach, expect, test } from "bun:test"
import { hostname } from "node:os"
import { _internal } from "./index.mjs"

const real = globalThis.fetch
const SAVED = {}
for (const k of ["WORKBUDDY_DEVICE_ID", "WORKBUDDY_CONFIG_DIR"]) SAVED[k] = process.env[k]
afterEach(() => {
  globalThis.fetch = real
  for (const k of Object.keys(SAVED)) {
    if (SAVED[k] === undefined) delete process.env[k]
    else process.env[k] = SAVED[k]
  }
})

const DEVICE_ID = "aa845256-1234-4abc-9def-0123456789ab"

// serve answers the sign-in state request and records what was sent
function serve() {
  const seen = []
  globalThis.fetch = async (url, init) => {
    seen.push({ url: String(url), headers: new Headers(init?.headers) })
    return new Response(JSON.stringify({ code: 0, data: { state: "s", authUrl: "https://www.workbuddy.cn/login?platform=workbuddy" } }))
  }
  return seen
}

test("the sign-in state request carries the device-report headers, as 5.13.2 sends them", async () => {
  process.env.WORKBUDDY_DEVICE_ID = DEVICE_ID
  const seen = serve()
  await _internal.browserSignIn(_internal.SITES.workbuddy)
  const state = seen.find((s) => s.url.includes("/v2/plugin/auth/state"))
  expect(state).toBeDefined()
  expect(state.headers.get("x-device-id")).toBe(DEVICE_ID)
  expect(state.headers.get("x-channel-device-id")).toBe(DEVICE_ID)
  const name = state.headers.get("x-device-name")
  // the computer's own name, ".local" dropped, URI-encoded
  expect(name).not.toBeNull()
  expect(decodeURIComponent(name)).toBe(Array.from(hostname().trim().replace(/\.local$/i, "")).slice(0, 64).join(""))
})

test("no device id known leaves the device-report headers out", async () => {
  delete process.env.WORKBUDDY_DEVICE_ID
  process.env.WORKBUDDY_CONFIG_DIR = "/nonexistent-workbuddy-config-dir"
  expect(_internal.deviceReportHeaders()).toEqual({})
})

test("the device id is the app's own file, lowercased, and an override must look like the app's", () => {
  // WORKBUDDY_DEVICE_ID is taken only when it matches the app's rule
  process.env.WORKBUDDY_DEVICE_ID = "Not A Device Id!"
  expect(_internal.deviceReportId()).toBe("")
  process.env.WORKBUDDY_DEVICE_ID = "AA845256-1234-4ABC-9DEF-0123456789AB"
  expect(_internal.deviceReportId()).toBe("aa845256-1234-4abc-9def-0123456789ab")
})

test("the device name is cut at 64 characters before it is URI-encoded", () => {
  // the desktop does Array.from(name).slice(0, 64).join("") then
  // encodeURIComponent; a name with a space or non-ASCII is encoded
  expect(_internal.deviceReportName()).toBe(encodeURIComponent(Array.from(hostname().trim().replace(/\.local$/i, "")).slice(0, 64).join("")))
})