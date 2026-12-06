import { constants } from "node:crypto"

// Bun 1.4.5 forwards secureOptions and ecdhCurve to its native TLS context.
// https://github.com/oven-sh/bun/blob/bun-v1.4.5/src/runtime/socket/SSLConfig.rs
// https://github.com/oven-sh/bun/blob/bun-v1.4.5/packages/bun-usockets/src/crypto/openssl.c
const protocols = constants.SSL_OP_NO_TLSv1 | constants.SSL_OP_NO_TLSv1_1 | constants.SSL_OP_NO_TLSv1_2

export function requireTransport(version = typeof Bun === "undefined" ? "" : Bun.version) {
  const parts = version.split(".").map(Number)
  if (parts.length >= 3 && (parts[0] > 1 || (parts[0] === 1 && (parts[1] > 4 || (parts[1] === 4 && parts[2] >= 5)))))
    return
  throw new Error("Post-quantum HTTPS requires Bun 1.4.5 or newer (TLS 1.3 and X25519MLKEM768)")
}

type Options = BunFetchRequestInit & { tls?: BunFetchRequestInit["tls"] & { ecdhCurve?: string } }

/** Keep each redirect visible before connecting, including redirects to HTTP.
 * The native response body stays streamed; request clones retain replayable
 * bodies across 307/308 and headers are stripped when crossing origins.
 */
export function createFetch(transport?: (input: Request, init: Options) => Promise<Response>) {
  return async function fetch(input: string | URL | Request, init?: Options): Promise<Response> {
    requireTransport()
    const request = new Request(input, init)
    const mode = init?.redirect ?? request.redirect
    const options = {
      ...init,
      redirect: "manual" as const,
      tls: {
        ...init?.tls,
        rejectUnauthorized: true,
        secureOptions: (init?.tls?.secureOptions ?? 0) | protocols,
        ecdhCurve: "X25519MLKEM768",
      },
    }
    delete options.method
    delete options.body
    delete options.headers
    delete options.signal

    async function send(request: Request, count: number, secure: boolean): Promise<Response> {
      const url = new URL(request.url)
      if (secure && url.protocol !== "https:") throw new TypeError("HTTPS redirects must remain HTTPS")
      const response = await (transport ?? globalThis.fetch)(request.clone(), options)
      const location = response.headers.get("location")
      if (![301, 302, 303, 307, 308].includes(response.status) || location === null || mode === "manual") {
        void request.body?.cancel().catch(() => {})
        if (count) Object.defineProperties(response, { redirected: { value: true }, url: { value: request.url } })
        return response
      }
      void response.body?.cancel().catch(() => {})
      if (mode === "error") throw new TypeError("Unexpected redirect")
      if (count >= 20) throw new TypeError("Too many redirects")
      const next = new URL(location, url)
      if (secure && next.protocol !== "https:") throw new TypeError("HTTPS redirects must remain HTTPS")
      if (!["http:", "https:"].includes(next.protocol) || next.username || next.password)
        throw new TypeError("Unsupported redirect URL")
      const headers = new Headers(request.headers)
      if (url.origin !== next.origin) {
        for (const name of ["authorization", "proxy-authorization", "cookie", "host"]) headers.delete(name)
      }
      const rewrite =
        ((response.status === 301 || response.status === 302) && request.method === "POST") ||
        (response.status === 303 && request.method !== "GET" && request.method !== "HEAD")
      if (rewrite) {
        for (const name of ["content-encoding", "content-language", "content-location", "content-type", "content-length"])
          headers.delete(name)
        void request.body?.cancel().catch(() => {})
      }
      // RequestInit fields must not override the redirected Request's method,
      // body or headers on the next native call.
      return send(
        new Request(next, {
          method: rewrite ? "GET" : request.method,
          headers,
          body: rewrite ? null : request.body,
          signal: request.signal,
          credentials: request.credentials,
          cache: request.cache,
          referrer: request.referrer,
          referrerPolicy: request.referrerPolicy,
          integrity: request.integrity,
        }),
        count + 1,
        secure || next.protocol === "https:",
      )
    }

    // Deliberately selected initial HTTP (including local IPC) is preserved.
    // Once a chain reaches HTTPS it cannot return to plaintext.
    return send(request, 0, request.url.startsWith("https:")).finally(() => {
      void request.body?.cancel().catch(() => {})
    })
  }
}

export const fetch = createFetch()
