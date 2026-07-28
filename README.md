# hace-uni-actor-adapter

**Host Ractor Envoy** — Encapsulates OS tools (git, ps, wsl, cmd) behind capability-bound ABI.

## Overview

WASM Artifacts (Cactor/Mactor) never call raw OS binaries directly. Instead, they call typed capability APIs through the HostRactorEnvoy trait. This crate provides NativeHostEnvoy — the native implementation that:

1. **Validates capability tokens** (PEG — Policy Enforcement Gate)
2. **Resolves tool binaries** (platform-aware: git.exe/git, powershell.exe/pwsh, wsl.exe, cmd.exe)
3. **Sanitizes arguments** (RAC — Reality Access Control, blocks command injection)
4. **Executes in sandbox** (restricted subprocess with scoped cwd/env)
5. **Seals evidence** (BLAKE3 hash of entire execution context)

## Architecture

`	ext
WASM Cactor/Mactor
  | (ABI Import: host_exec)
  v
NativeHostEnvoy (HostRactorEnvoy trait)
  |
  v
Capability Gate (PEG) → validate token, scope, expiry, quota
  |
  v
Tool Registry → resolve binary path (platform-aware)
  |
  v
Arg Sanitizer (RAC) → block ;, &&, ||, |, $, <, >, ..
  |
  v
Sandbox Execution (std::process::Command)
  |
  v
Evidence Layer (BLAKE3 seal)
  |
  v
HostExecResult { ok, exit_code, stdout, stderr, evidence_hash, policy_decision }
`

## Key Types

| Type | Description |
|---|---|
| ToolId | Git, PowerShell, Wsl, Cmd |
| ActionId | GitStatus, GitDiff, PsRunScript, WslExec, CmdRun, ... |
| CapabilityToken | Signed by Hacetime, scopes tool/action/quota/TTL |
| HostExecRequest | request_id, tool_id, action, args, capability, cwd_alias |
| HostExecResult | ok, exit_code, stdout, stderr, evidence_hash, policy_decision |
| PegPolicyCode | Allow, CapInvalid, CapExpired, ToolDenied, ArgInvalid, ... |
| HostRactorEnvoy | Trait: validate_capability, resolve_tool, sanitize_args, execute_enveloped |

## Security Model

- **Deny by default** — unsigned/expired/out-of-scope capabilities rejected
- **Typed commands only** — no raw shell strings, no command separators
- **Path traversal blocked** — .., ~, %USERPROFILE% rejected
- **Evidence-first** — BLAKE3 hash of {tool, action, args, cwd, stdout, stderr, exit_code, policy, duration}

## Build

`ash
cd t:/hace/engine/hace/uni
cargo check -p hace-uni-actor-adapter --target x86_64-pc-windows-msvc
cargo build -p hace-uni-actor-adapter --target x86_64-pc-windows-msvc
cargo test -p hace-uni-actor-adapter --target x86_64-pc-windows-msvc
`

## Tests

6 unit tests covering: tool_id mapping, action_id mapping, arg sanitization (injection blocked + clean allowed), policy decision (allow + deny).

## License

BUSL-1.1
