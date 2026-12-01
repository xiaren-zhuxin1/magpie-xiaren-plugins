// An enterprise can forbid its members the enterprise's own models, the
// "custom:<name>|<name>" ones a list carries after the plan's. WorkBuddy's CLI
// asks GET /v2/enterprises/<id>/member-custom-model-policy/user-check (1.5s
// timeout, five-minute cache, fail-open for thirty seconds, 401 as allowed,
// and only while productFeatures.EnableEnterpriseCustomModelPolicy is on) and
// takes those models out of its list when the answer says no — with reason
// "INVALID_MODE" a no whatever `allowed` says. This is that, in a list.
import { afterEach, beforeEach, expect, test } from "bun:test"
import { _internal } from "./index.mjs"

const site = _internal.SITES.workbuddy
const real = globalThis.fetch
const { liveModels, policies, POLICY_TTL_MS, POLICY_FAIL_OPEN_MS } = _internal

beforeEach(() => policies.clear())
afterEach(() => (globalThis.fetch = real))

const CUSTOM = "custom:kg|kg"
const config = (features) =>
  JSON.stringify({
    code: 0,
    data: {
      ...(features === undefined ? {} : { productFeatures: { EnableEnterpriseCustomModelPolicy: features } }),
      agents: [{ name: "cli", models: ["m"] }],
      models: [{ id: "m", name: "M" }, { id: CUSTOM, name: "Enterprise KG" }],
    },
  })

// serve answers /v3/config with `cfg` and the user-check with `answer`, which
// is a Response, and records what was asked
function serve(cfg, answer) {
  const asked = []
  globalThis.fetch = async (url, init) => {
    const u = new URL(String(url))
    asked.push({ path: u.pathname, headers: new Headers(init?.headers) })
    if (u.pathname.endsWith("/v3/config")) return new Response(cfg())
    if (u.pathname.endsWith("/member-custom-model-policy/user-check")) return answer()
    return new Response("{}", { status: 404 })
  }
  return asked
}

const ok = (body) => () => new Response(JSON.stringify({ code: 0, data: body }))
const ids = (models) => models.map((m) => m.id)
const enterprise = { access: "a", uid: "u", enterpriseId: "ent-1" }

test("a personal account keeps the config's models and is never asked", async () => {
  const asked = serve(() => config(true), ok({ allowed: false }))
  const list = await liveModels(site, { access: "a", uid: "u" })
  expect(ids(list)).toContain(CUSTOM)
  expect(asked.some((a) => a.path.includes("user-check"))).toBe(false)
})

test("an enterprise with the feature off is not asked either", async () => {
  const asked = serve(() => config(undefined), ok({ allowed: false }))
  expect(ids(await liveModels(site, enterprise))).toContain(CUSTOM)
  expect(asked.some((a) => a.path.includes("user-check"))).toBe(false)
})

test("an allowed enterprise lists its own models, asked as the enterprise", async () => {
  const asked = serve(() => config(true), ok({ allowed: true }))
  expect(ids(await liveModels(site, enterprise))).toContain(CUSTOM)
  const check = asked.find((a) => a.path.includes("user-check"))
  expect(check.path).toBe("/v2/enterprises/ent-1/member-custom-model-policy/user-check")
  expect(check.headers.get("X-Enterprise-Id")).toBe("ent-1")
})

test("a policy that says no drops the enterprise's models, and keeps the plan's", async () => {
  serve(() => config(true), ok({ allowed: false, mode: "none" }))
  const list = ids(await liveModels(site, enterprise))
  expect(list).not.toContain(CUSTOM)
  expect(list).toContain("m")
})

test("reason INVALID_MODE is a no whatever allowed says", async () => {
  serve(() => config(true), ok({ allowed: true, reason: "INVALID_MODE" }))
  expect(ids(await liveModels(site, enterprise))).not.toContain(CUSTOM)
})

test("an ask that fails keeps the models, and is not asked again at once", async () => {
  const asked = serve(() => config(true), () => new Response("nope", { status: 500 }))
  expect(ids(await liveModels(site, enterprise))).toContain(CUSTOM)
  expect(ids(await liveModels(site, enterprise))).toContain(CUSTOM)
  expect(asked.filter((a) => a.path.includes("user-check"))).toHaveLength(1)
})

test("a 401 reads as allowed", async () => {
  serve(() => config(true), () => new Response("{}", { status: 401 }))
  expect(ids(await liveModels(site, enterprise))).toContain(CUSTOM)
})

test("an answer is cached for five minutes, a failed one for thirty seconds", async () => {
  const asked = serve(() => config(true), ok({ allowed: true }))
  await liveModels(site, enterprise)
  await liveModels(site, enterprise)
  expect(asked.filter((a) => a.path.includes("user-check"))).toHaveLength(1)
  const hit = policies.get("workbuddy|ent-1|u")
  expect(hit.allowed).toBe(true)
  expect(POLICY_TTL_MS).toBe(300000)
  expect(POLICY_FAIL_OPEN_MS).toBe(30000)
})