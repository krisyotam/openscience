import { expect, test } from "bun:test"
import { constants } from "node:crypto"
import { createFetch, requireTransport } from "../../src/util/transport"

test("unsupported runtimes fail before a request", () => {
  for (const version of ["", "1.3.5", "1.4.4"]) expect(() => requireTransport(version)).toThrow("Bun 1.4.5")
  expect(() => requireTransport("1.4.5")).not.toThrow()
})

test("native transport receives TLS 1.3, hybrid-only KEX and original authentication and body", async () => {
  const response = new Response("streamed")
  const controller = new AbortController()
  const fetch = createFetch(async (request, options) => {
    expect(request.method).toBe("POST")
    expect(request.headers.get("authorization")).toBe("Bearer synthetic-token")
    expect(await request.text()).toBe("payload")
    expect(options.body).toBeUndefined()
    expect(options.tls?.ecdhCurve).toBe("X25519MLKEM768")
    expect(options.tls?.rejectUnauthorized).toBe(true)
    expect(options.tls?.secureOptions! & constants.SSL_OP_NO_TLSv1_2).toBe(constants.SSL_OP_NO_TLSv1_2)
    expect(options.tls?.ca).toBe("synthetic-ca")
    expect(options.redirect).toBe("manual")
    controller.abort()
    expect(request.signal.aborted).toBe(true)
    return response
  })
  const result = await fetch("https://api.example.test/start", {
    method: "POST", body: "payload", headers: { authorization: "Bearer synthetic-token" },
    signal: controller.signal, tls: { ca: "synthetic-ca", rejectUnauthorized: false, ecdhCurve: "X25519" },
  })
  expect(result).toBe(response)
  expect(await result.text()).toBe("streamed")
})

test("HTTPS redirects never connect to HTTP, including loopback", async () => {
  for (const location of ["http://example.test/", "http://127.0.0.1/"]) {
    const calls: string[] = []
    const fetch = createFetch(async (request) => {
      calls.push(request.url)
      return new Response(null, { status: 302, headers: { location } })
    })
    await expect(fetch("https://example.test/")).rejects.toThrow("remain HTTPS")
    expect(calls).toEqual(["https://example.test/"])
  }
})

test("deliberate initial HTTP remains available but an upgraded chain cannot downgrade", async () => {
  const calls: string[] = []
  const fetch = createFetch(async (request) => {
    calls.push(request.url)
    return new Response(null, { status: 302, headers: { location: calls.length === 1 ? "https://example.test/" : "http://example.test/" } })
  })
  await expect(fetch("http://localhost/")).rejects.toThrow("remain HTTPS")
  expect(calls).toEqual(["http://localhost/", "https://example.test/"])
})

test("307 replays the body and strips credentials across origins", async () => {
  const calls: Request[] = []
  const bodies: string[] = []
  const fetch = createFetch(async (request) => {
    calls.push(request)
    bodies.push(await request.text())
    return calls.length === 1
      ? new Response(null, { status: 307, headers: { location: "https://other.example.test/end" } })
      : new Response("done")
  })
  const response = await fetch(new Request("https://api.example.test/start", {
    method: "POST", body: "same-body", headers: { authorization: "Bearer synthetic", cookie: "fixture=1", "x-fixture": "kept" },
  }))
  expect(bodies).toEqual(["same-body", "same-body"])
  expect(calls[1].method).toBe("POST")
  expect(calls[1].headers.has("authorization")).toBe(false)
  expect(calls[1].headers.has("cookie")).toBe(false)
  expect(calls[1].headers.get("x-fixture")).toBe("kept")
  expect(response.redirected).toBe(true)
  expect(response.url).toBe("https://other.example.test/end")
})

test("302 POST becomes GET while same-origin authentication survives", async () => {
  const calls: Request[] = []
  const fetch = createFetch(async (request) => {
    calls.push(request)
    if (calls.length === 1) return new Response(null, { status: 302, headers: { location: "/end" } })
    expect(request.method).toBe("GET")
    expect(request.body).toBeNull()
    expect(request.headers.has("content-type")).toBe(false)
    expect(request.headers.get("authorization")).toBe("Bearer synthetic")
    return new Response("done")
  })
  await fetch("https://api.example.test/start", { method: "POST", body: "payload", headers: { authorization: "Bearer synthetic" } })
  expect(calls.length).toBe(2)
})

test("manual, error and bounded follow modes preserve redirect semantics", async () => {
  const calls: Request[] = []
  const fetch = createFetch(async (request) => {
    calls.push(request)
    return new Response(null, { status: 302, headers: { location: "/again" } })
  })
  expect((await fetch("https://example.test/", { redirect: "manual" })).status).toBe(302)
  await expect(fetch("https://example.test/", { redirect: "error" })).rejects.toThrow("Unexpected redirect")
  expect(calls.length).toBe(2)
  await expect(fetch("https://example.test/")).rejects.toThrow("Too many redirects")
  expect(calls.length).toBe(23)
})
