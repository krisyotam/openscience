import { expect, test } from "bun:test"
import { normalizeServerUrl } from "./server-url"

test("remote servers default to HTTPS and reject explicit plaintext", () => {
  expect(normalizeServerUrl(" example.test:4096/ ")).toBe("https://example.test:4096")
  expect(normalizeServerUrl("https://example.test/api/")).toBe("https://example.test/api")
  for (const host of ["example.test", "localhost.example.test", "127.0.0.2", "127.1"])
    expect(() => normalizeServerUrl(`http://${host}:4096`)).toThrow("require HTTPS")
})

test("exact loopback hosts retain HTTP and empty input stays empty", () => {
  for (const host of ["localhost", "127.0.0.1", "[::1]"]) {
    expect(normalizeServerUrl(`${host}:4096/`)).toBe(`http://${host}:4096`)
    expect(normalizeServerUrl(`${host}:443/`)).toBe(`http://${host}:443`)
    expect(normalizeServerUrl(`http://${host}:4096/`)).toBe(`http://${host}:4096`)
    expect(normalizeServerUrl(`https://${host}:4096/`)).toBe(`https://${host}:4096`)
  }
  expect(normalizeServerUrl(" ")).toBeUndefined()
  expect(() => normalizeServerUrl("ftp://example.test/")).toThrow("require HTTPS")
})
