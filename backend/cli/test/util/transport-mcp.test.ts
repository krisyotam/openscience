import { expect, test } from "bun:test"
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js"
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js"
import {
  discoverOAuthProtectedResourceMetadata,
  discoverAuthorizationServerMetadata,
  refreshAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js"
import { createFetch } from "../../src/util/transport"

test("pinned MCP StreamableHTTP uses the policy for the actual JSON-RPC request", async () => {
  const received: unknown[] = []
  const fetch = createFetch(async (request, options) => {
    expect(options.tls?.ecdhCurve).toBe("X25519MLKEM768")
    expect(request.headers.get("x-fixture")).toBe("synthetic")
    expect(await request.json()).toEqual({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })
    return Response.json({ jsonrpc: "2.0", id: 1, result: {} })
  })
  // No provider or ambient credential source: the in-memory fetch is installed
  // before the transport exists.
  const transport = new StreamableHTTPClientTransport(new URL("https://mcp.example.test/rpc"), {
    fetch, requestInit: { headers: { "x-fixture": "synthetic" } },
  })
  transport.onmessage = (message) => received.push(message)
  await transport.start()
  await transport.send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })
  expect(received).toEqual([{ jsonrpc: "2.0", id: 1, result: {} }])
  await transport.close()
})

test("pinned MCP SSE uses the policy for both the event stream and POST endpoint", async () => {
  const calls: string[] = []
  const fetch = createFetch(async (request, options) => {
    calls.push(request.url)
    expect(options.tls?.ecdhCurve).toBe("X25519MLKEM768")
    if (request.method === "POST") {
      expect(await request.json()).toEqual({ jsonrpc: "2.0", method: "notifications/initialized" })
      return new Response(null, { status: 202 })
    }
    return new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("event: endpoint\ndata: /messages\n\n"))
        request.signal.addEventListener("abort", () => controller.close(), { once: true })
      },
    }), { headers: { "content-type": "text/event-stream" } })
  })
  const transport = new SSEClientTransport(new URL("https://mcp.example.test/events"), { fetch })
  await transport.start()
  await transport.send({ jsonrpc: "2.0", method: "notifications/initialized" })
  await transport.close()
  expect(calls).toEqual(["https://mcp.example.test/events", "https://mcp.example.test/messages"])
})

test("pinned MCP OAuth discovery and refresh inject the policy with synthetic credentials", async () => {
  const calls: string[] = []
  const fetch = createFetch(async (request, options) => {
    calls.push(request.url)
    expect(options.tls?.ecdhCurve).toBe("X25519MLKEM768")
    if (request.url.endsWith("/token")) {
      const body = new URLSearchParams(await request.text())
      expect(body.get("refresh_token")).toBe("synthetic-refresh")
      expect(body.get("client_secret")).toBe("synthetic-secret")
      return Response.json({ access_token: "synthetic-access", token_type: "Bearer" })
    }
    if (request.url.includes("oauth-protected-resource"))
      return Response.json({ resource: "https://mcp.example.test/", authorization_servers: ["https://issuer.example.test"] })
    return Response.json({
      issuer: "https://issuer.example.test", authorization_endpoint: "https://issuer.example.test/authorize",
      token_endpoint: "https://issuer.example.test/token", response_types_supported: ["code"],
      token_endpoint_auth_methods_supported: ["client_secret_post"],
    })
  })
  const resource = await discoverOAuthProtectedResourceMetadata("https://mcp.example.test/", undefined, fetch)
  expect(resource.authorization_servers).toEqual(["https://issuer.example.test"])
  const metadata = await discoverAuthorizationServerMetadata("https://issuer.example.test", { fetchFn: fetch })
  const tokens = await refreshAuthorization("https://issuer.example.test", {
    fetchFn: fetch, metadata, clientInformation: { client_id: "synthetic-client", client_secret: "synthetic-secret" },
    refreshToken: "synthetic-refresh",
  })
  expect(tokens.access_token).toBe("synthetic-access")
  expect(calls).toHaveLength(3)
})
