import { expect, test } from "bun:test"
import { downloadInstaller } from "../bin/transport.mjs"

test("installer bootstrap verifies the curl backend and enforces every download and redirect", () => {
  const calls: string[][] = []
  const fixture = Buffer.from("synthetic installer bytes")
  const result = downloadInstaller((file: string, args: string[]) => {
    expect(file).toBe("curl")
    calls.push(args)
    if (calls.length === 1) return Buffer.from("curl 8.23.0 libcurl/8.23.0 OpenSSL/4.1.1")
    return fixture
  })
  expect(result).toBe(fixture)
  expect(calls).toEqual([
    ["--disable", "--version"],
    ["--disable", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.3", "--tls-max", "1.3", "--curves", "X25519MLKEM768", "-fsSL", "https://openscience.sh/install"],
  ])
})

test("unsupported curl backends fail before downloading or executing an installer", () => {
  for (const version of ["curl 8.0 Schannel", "curl 8.0 OpenSSL/3.4.0"]) {
    const calls: string[][] = []
    expect(() => downloadInstaller((_file: string, args: string[]) => {
      calls.push(args)
      return Buffer.from(version)
    })).toThrow("OpenSSL 3.5+")
    expect(calls).toEqual([["--disable", "--version"]])
  }
})
