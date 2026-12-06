import { expect, test } from "bun:test"
import { gitTransport } from "../../../src/skill/install/transport"

const env = {
  PATH: process.env.PATH,
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_SYSTEM: "/dev/null",
  GIT_CONFIG_COUNT: "0",
}

test("HTTPS clones require authenticated TLS 1.3 and cannot follow plaintext redirects", async () => {
  const policy = await gitTransport("https://git.example.test/skills.git", env)
  expect(policy.env.GIT_SSL_VERSION).toBe("tlsv1.3")
  expect(policy.env.GIT_SSL_NO_VERIFY).toBe("false")
  expect(policy.env.GIT_ALLOW_PROTOCOL).toBe("https")
  expect(policy.args).toEqual(["-c", "http.sslVerify=true", "-c", "http.https://git.example.test/skills.git.followRedirects=false"])
})

test("URL rewrites and scoped Git settings cannot re-enable redirects", async () => {
  const fixture = {
    ...env, GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: "http.https://git.example.test/.followRedirects", GIT_CONFIG_VALUE_0: "true",
    GIT_CONFIG_KEY_1: "url.https://git.example.test/.insteadOf", GIT_CONFIG_VALUE_1: "https://alias.example.test/",
  }
  const policy = await gitTransport("https://alias.example.test/skills.git", fixture)
  const query = Bun.spawn(["git", ...policy.args, "config", "--get-urlmatch", "http.followRedirects", "https://git.example.test/skills.git"], {
    env: policy.env, stdout: "pipe", stderr: "pipe",
  })
  expect((await new Response(query.stdout).text()).trim()).toBe("false")
  expect(await query.exited).toBe(0)
})

test("local clones and deliberately selected initial HTTP retain their transport", async () => {
  expect((await gitTransport("/synthetic/skills", env)).args).toEqual([])
  expect((await gitTransport("/synthetic/skills", env)).env.GIT_ALLOW_PROTOCOL).toBe("file")
  expect((await gitTransport("http://localhost/skills", env)).env.GIT_ALLOW_PROTOCOL).toBe("http")
})

test("local clone URL rewrites cannot escape into an unguarded network transport", async () => {
  const policy = await gitTransport("/synthetic/skills", {
    ...env, GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "url.ssh://git@git.example.test/.insteadOf",
    GIT_CONFIG_VALUE_0: "/synthetic/", GIT_SSH_COMMAND: "false",
  })
  const query = Bun.spawn(["git", "ls-remote", "/synthetic/skills"], { env: policy.env, stdout: "pipe", stderr: "pipe" })
  expect(await new Response(query.stderr).text()).toContain("transport 'ssh' not allowed")
  expect(await query.exited).not.toBe(0)
})

test("standard SSH clones offer only locally supported hybrid KEX", async () => {
  const policy = await gitTransport("ssh://git@git.example.test/skills.git", env)
  expect(policy.env.GIT_ALLOW_PROTOCOL).toBe("ssh")
  expect(policy.env.GIT_SSH_VARIANT).toBe("ssh")
  expect(policy.env.GIT_SSH_COMMAND).toMatch(/^ssh -o KexAlgorithms=(?:mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh.com)?)(?:,(?:mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh.com)?))*$/)
})

test("arbitrary SSH commands cannot silently bypass KEX enforcement", async () => {
  await expect(gitTransport("ssh://git@git.example.test/skills", { ...env, GIT_SSH_COMMAND: "synthetic-custom-ssh" }))
    .rejects.toThrow("custom SSH command")
  await expect(gitTransport("ssh://git@git.example.test/skills", {
    ...env, GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "core.sshCommand", GIT_CONFIG_VALUE_0: "synthetic-custom-ssh",
  })).rejects.toThrow("custom SSH command")
})
