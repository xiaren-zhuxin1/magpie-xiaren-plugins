// The desktop's outbound header sources (main/outbound-headers.js,
// device-token.js, client-identity.js, auth-state provider, read 5.13.2) work
// by origin: every request the app makes to its own API carries its client
// identity and its device headers, not only the model requests sign() signs.
// The sign-in's state request (POST /v2/plugin/auth/state, through call()) is
// the one this package makes without sign(), so it is where the origin's
// headers are checked here.
import { afterEach, expect, test } from "bun:test"
import { _internal } from "./index.mjs"

const real = globalThis.fetch
const SAVED = {}
for (const k of ["MAGPIE_WORKBUDDY_DEVICE_ID", "MAGPIE_WORKBUDDY_DEVICE_TOKEN", "MAGPIE_WORKBUDDY_DIR", "WORKBUDDY_DEVICE_ID"]) SAVED[k] = process.env[k]
afterEach(() => {
  globalThis.fetch = real
  for (const k of Object.keys(SAVED)) {
    if (SAVED[k] === undefined) delete process.env[k]
    else process.env[k] = SAVED[k]
  }
})

test("the sign-in state request carries the origin's client identity and device headers", async () => {
  process.env.MAGPIE_WORKBUDDY_DEVICE_ID = "0efd78ed77a034efe7b171ff30001f719c05"
  process.env.MAGPIE_WORKBUDDY_DEVICE_TOKEN = "v3:token-from-the-test"
  process.env.WORKBUDDY_DEVICE_ID = "aa845256-1234-4abc-9def-0123456789ab"
  // the qimei id is read once per process; make this test read the env one
  _internal.device.started = false
  _internal.device.id = undefined
  delete process.env.MAGPIE_WORKBUDDY_DIR
  const seen = []
  globalThis.fetch = async (url, init) => {
    seen.push({ url: String(url), init, headers: new Headers(init?.headers) })
    return new Response(JSON.stringify({ code: 0, data: { state: "s", authUrl: "https://www.workbuddy.cn/login?platform=workbuddy" } }), { headers: { "content-type": "application/json" } })
  }
  await _internal.browserSignIn(_internal.SITES.workbuddy)
  const state = seen.find((s) => s.url.includes("/v2/plugin/auth/state"))
  expect(state).toBeDefined()
  const h = state.headers
  // the client's own identity, as client-identity.js puts it on every request
  expect(h.get("x-client-product")).toBe("workbuddy-desktop")
  expect(h.get("x-client-platform")).not.toBeNull()
  expect(h.get("x-client-version")).toBe(_internal.SITES.workbuddy.app)
  // the auth-state provider's device list, and the TuringShield token when one is known
  expect(h.get("x-custom-channel-id")).toBe("unknown")
  expect(JSON.parse(h.get("x-device-id-list"))).toEqual({ qimei36: "0efd78ed77a034efe7b171ff30001f719c05" })
  expect(h.get("x-device-token")).toBe("v3:token-from-the-test")
  // and the device-report headers the 5.13.2 sign-in path adds
  expect(h.get("x-device-id")).toBe("aa845256-1234-4abc-9def-0123456789ab")
  expect(h.get("x-channel-device-id")).toBe("aa845256-1234-4abc-9def-0123456789ab")
  expect(h.get("x-device-name")).not.toBeNull()
})