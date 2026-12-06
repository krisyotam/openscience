import { execFileSync } from "node:child_process"

/** @param {(file: string, args: string[], options: {stdio: "pipe"}) => Buffer} [run] */
export function downloadInstaller(run = execFileSync) {
  const version = String(run("curl", ["--disable", "--version"], { stdio: "pipe" }))
  const backend = /OpenSSL\/(\d+)\.(\d+)/.exec(version)
  if (!backend || Number(backend[1]) < 3 || (Number(backend[1]) === 3 && Number(backend[2]) < 5))
    throw new Error("OpenScience requires curl with OpenSSL 3.5+ and X25519MLKEM768 support")
  return run("curl", [
    "--disable", "--proto", "=https", "--proto-redir", "=https",
    "--tlsv1.3", "--tls-max", "1.3", "--curves", "X25519MLKEM768",
    "-fsSL", "https://openscience.sh/install",
  ], { stdio: "pipe" })
}
