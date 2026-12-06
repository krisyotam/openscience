export function normalizeServerUrl(input: string) {
  const trimmed = input.trim()
  if (!trimmed) return
  const explicit = /^[a-z][a-z\d+.-]*:\/\//i.test(trimmed)
  const authority = trimmed.replace(/^[a-z][a-z\d+.-]*:\/\//i, "").split(/[/?#]/)[0].split("@").at(-1) ?? ""
  const local = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(authority)
  const url = new URL(explicit ? trimmed : `${local ? "http" : "https"}://${trimmed}`)
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local))
    throw new Error("Remote servers require HTTPS; HTTP is available only for localhost, 127.0.0.1 and [::1]")
  return url.href.replace(/\/+$/, "")
}
