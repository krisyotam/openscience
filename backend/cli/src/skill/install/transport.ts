const hybrids = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]

/** Per-clone policy only. Never edit the user's Git or SSH configuration. */
export async function gitTransport(url: string, source = process.env): Promise<{ args: string[]; env: NodeJS.ProcessEnv }> {
  const env = { ...source, GIT_TERMINAL_PROMPT: "0", GCM_INTERACTIVE: "Never" }
  if (url.startsWith("/")) return { args: [] as string[], env: { ...env, GIT_ALLOW_PROTOCOL: "file" } }
  const ssh = /^(?:git\+)?ssh:\/\//.test(url) || /^[^/]+@[^:]+:/.test(url)
  if (ssh) {
    const config = Bun.spawn(["git", "config", "--get", "core.sshCommand"], { env, stdout: "pipe", stderr: "pipe" })
    const command = await new Response(config.stdout).text()
    const code = await config.exited
    if (code > 1) throw new Error("Cannot inspect the Git SSH command policy")
    if (source.GIT_SSH_COMMAND || source.GIT_SSH || command.trim())
      throw new Error("Cannot enforce hybrid KEX on a custom SSH command; use OpenSSH with identity/port/proxy settings in SSH config")
    const query = Bun.spawn(["ssh", "-Q", "kex"], { env, stdout: "pipe", stderr: "pipe" })
    const supported = (await new Response(query.stdout).text()).trim().split(/\s+/)
    const groups = hybrids.filter((group) => supported.includes(group))
    if ((await query.exited) !== 0 || !groups.length)
      throw new Error("Skill cloning requires OpenSSH with ML-KEM/X25519 or sntrup/X25519 hybrid KEX")
    return {
      args: [] as string[],
      env: { ...env, GIT_ALLOW_PROTOCOL: "ssh", GIT_SSH_VARIANT: "ssh", GIT_SSH_COMMAND: `ssh -o KexAlgorithms=${groups.join(",")}` },
    }
  }
  const protocol = new URL(url).protocol
  if (protocol !== "https:" && protocol !== "http:") throw new Error("Unsupported skill clone transport")
  const query = Bun.spawn(["git", "ls-remote", "--get-url", url], { env, stdout: "pipe", stderr: "pipe" })
  const resolved = (await new Response(query.stdout).text()).trim()
  if ((await query.exited) !== 0 || !resolved || new URL(resolved).protocol !== protocol)
    throw new Error("Git URL rewriting changes the transport; use the canonical HTTPS or SSH URL")
  return {
    // Git exposes no TLS groups selector. TLS 1.3 alone is not PQ.
    // No redirect is safer than following an HTTPS-to-HTTP downgrade through
    // libcurl's redirect path, for which Git has no protocol allowlist API.
    // A URL-specific value is required: user URL-scoped settings outrank a
    // generic http.followRedirects even when the generic value is passed -c.
    args: ["-c", "http.sslVerify=true", "-c", `http.${resolved}.followRedirects=false`],
    env: {
      ...env,
      GIT_ALLOW_PROTOCOL: protocol.slice(0, -1),
      GIT_SSL_VERSION: "tlsv1.3",
      GIT_SSL_NO_VERIFY: "false",
    },
  }
}
