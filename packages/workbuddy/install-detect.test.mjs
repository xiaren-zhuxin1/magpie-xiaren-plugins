// The device work (QIMEI SDK, product.json, TuringShield bridge) needs the
// installed WorkBuddy payload. MAGPIE_WORKBUDDY_DIR names it when given; when
// not, it is found: the installer keeps versions/<x.y.z>/ beside its launcher
// (D:\WorkBuddy\WorkBuddy.exe is the old 5.12.3 launcher, the app lives in
// versions\5.13.2), and the registry's uninstall entry names that launcher.
// The newest versioned payload wins; a launcher directory that still holds an
// older payload is only the fallback. Tests (NODE_ENV=test) never look.
import { afterEach, expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { _internal } from "./index.mjs"

const roots = []
afterEach(() => {
  for (const r of roots.splice(0)) rmSync(r, { recursive: true, force: true })
})

function fakePayload(dir) {
  const d = join(dir, "resources", "app.asar.unpacked", "native", "turing-sdk")
  mkdirSync(d, { recursive: true })
  writeFileSync(join(d, "index.cjs"), "module.exports = {}\n")
}
function fakeRoot(versions = []) {
  const root = mkdtempSync(join(tmpdir(), "wb-install-"))
  roots.push(root)
  for (const v of versions) fakePayload(join(root, "versions", v))
  return root
}

test("the newest versioned payload wins over an older payload in the launcher directory", () => {
  const root = fakeRoot(["5.12.3", "5.13.2", ".5.14.0.stub"])
  fakePayload(root)
  expect(_internal.detectWorkbuddyDir([root])).toBe(join(root, "versions", "5.13.2"))
})

test("a directory that is itself the payload (or has no versions) is used as it is", () => {
  const root = fakeRoot([])
  fakePayload(root)
  expect(_internal.detectWorkbuddyDir([root])).toBe(root)
})

test("a directory with no payload at all finds nothing, and the first root with one wins", () => {
  const empty = fakeRoot([])
  expect(_internal.detectWorkbuddyDir([empty])).toBe("")
  const good = fakeRoot(["5.13.2"])
  expect(_internal.detectWorkbuddyDir([empty, good])).toBe(join(good, "versions", "5.13.2"))
})

test("in a test run workbuddyDir() does not go looking on its own", () => {
  if (process.env.MAGPIE_WORKBUDDY_DIR) return // an explicit one always wins
  expect(_internal.workbuddyDir()).toBe("")
})
