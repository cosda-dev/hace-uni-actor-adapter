#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;
use alloc::string::ToString;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolId {
    Git,
    PowerShell,
    Wsl,
    Cmd,
}

impl ToolId {
    pub fn as_str(&self) -> &'static str {
        match self {
            ToolId::Git => "git",
            ToolId::PowerShell => "ps",
            ToolId::Wsl => "wsl",
            ToolId::Cmd => "cmd",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionId {
    GitStatus,
    GitDiff,
    GitLog,
    GitShow,
    GitCheckout,
    GitCommit,
    GitPush,
    GitPull,
    PsRunScript,
    PsInvokeCommand,
    PsReadEnv,
    WslExec,
    WslMountRead,
    WslDistroStatus,
    CmdRun,
}

impl ActionId {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActionId::GitStatus => "GitStatus",
            ActionId::GitDiff => "GitDiff",
            ActionId::GitLog => "GitLog",
            ActionId::GitShow => "GitShow",
            ActionId::GitCheckout => "GitCheckout",
            ActionId::GitCommit => "GitCommit",
            ActionId::GitPush => "GitPush",
            ActionId::GitPull => "GitPull",
            ActionId::PsRunScript => "PsRunScript",
            ActionId::PsInvokeCommand => "PsInvokeCommand",
            ActionId::PsReadEnv => "PsReadEnv",
            ActionId::WslExec => "WslExec",
            ActionId::WslMountRead => "WslMountRead",
            ActionId::WslDistroStatus => "WslDistroStatus",
            ActionId::CmdRun => "CmdRun",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolArgs {
    pub values: Vec<String>,
}

impl ToolArgs {
    pub fn new() -> Self {
        ToolArgs { values: Vec::new() }
    }
    pub fn push(&mut self, val: String) {
        self.values.push(val);
    }
}

impl Default for ToolArgs {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub cap_id: String,
    pub subject: String,
    pub tool_scope: Vec<String>,
    pub action_scope: Vec<String>,
    pub expires_at_unix: u64,
    pub quota_calls: u32,
    pub quota_cpu_ms: u64,
    pub quota_io_bytes: u64,
    pub env_scope: Vec<String>,
    pub cwd_scope: Vec<String>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PegPolicyCode {
    Allow,
    CapInvalid,
    CapExpired,
    ToolDenied,
    ActionDenied,
    QuotaExceeded,
    CwdDenied,
    EnvDenied,
    ArgInvalid,
    BinaryNotFound,
    ExecutionFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub code: PegPolicyCode,
    pub reason: String,
}

impl PolicyDecision {
    pub fn allow() -> Self {
        PolicyDecision { code: PegPolicyCode::Allow, reason: String::from("allowed") }
    }
    pub fn deny(code: PegPolicyCode, reason: String) -> Self {
        PolicyDecision { code, reason }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedTool {
    pub binary_path: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostExecRequest {
    pub request_id: String,
    pub tool_id: ToolId,
    pub action: ActionId,
    pub args: ToolArgs,
    pub capability: CapabilityToken,
    pub cwd_alias: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostExecResult {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub evidence_hash: [u8; 32],
    pub policy_decision: PolicyDecision,
    pub policy_code: PegPolicyCode,
    pub duration_ms: u64,
}

pub trait HostRactorEnvoy {
    fn validate_capability(cap: &CapabilityToken, tool: ToolId, action: ActionId) -> PolicyDecision;
    fn resolve_tool(tool: ToolId) -> Result<ResolvedTool, PegPolicyCode>;
    fn sanitize_args(args: &ToolArgs) -> Result<ToolArgs, PegPolicyCode>;
    fn execute_enveloped(req: HostExecRequest) -> Result<HostExecResult, PegPolicyCode>;
}

pub fn seal_evidence(tool_id: ToolId, action: ActionId, args: &ToolArgs, stdout: &[u8], stderr: &[u8], exit_code: Option<i32>, policy: &PolicyDecision, duration_ms: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tool_id.as_str().as_bytes());
    hasher.update(action.as_str().as_bytes());
    for arg in &args.values {
        hasher.update(arg.as_bytes());
    }
    hasher.update(stdout);
    hasher.update(stderr);
    if let Some(code) = exit_code {
        hasher.update(&code.to_le_bytes());
    }
    hasher.update(policy.reason.as_bytes());
    hasher.update(&duration_ms.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub struct NativeHostEnvoy;

impl HostRactorEnvoy for NativeHostEnvoy {
    fn validate_capability(cap: &CapabilityToken, tool: ToolId, action: ActionId) -> PolicyDecision {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > cap.expires_at_unix {
            return PolicyDecision::deny(PegPolicyCode::CapExpired, String::from("capability expired"));
        }
        let tool_str = tool.as_str().to_string();
        if !cap.tool_scope.iter().any(|t| t == &tool_str) {
            return PolicyDecision::deny(PegPolicyCode::ToolDenied, format!("tool {} not in scope", tool_str));
        }
        let action_str = action.as_str().to_string();
        if !cap.action_scope.iter().any(|a| a == &action_str) {
            return PolicyDecision::deny(PegPolicyCode::ActionDenied, format!("action {} not in scope", action_str));
        }
        PolicyDecision::allow()
    }

    fn resolve_tool(tool: ToolId) -> Result<ResolvedTool, PegPolicyCode> {
        let (binary, version) = match tool {
            ToolId::Git => ("git", "2.0"),
            ToolId::PowerShell => ("powershell", "7.0"),
            ToolId::Wsl => ("wsl", "1.0"),
            ToolId::Cmd => ("cmd", "10.0"),
        };
        Ok(ResolvedTool { binary_path: binary.to_string(), version: version.to_string() })
    }

    fn sanitize_args(args: &ToolArgs) -> Result<ToolArgs, PegPolicyCode> {
        let blocked: &[&str] = &[";", "&&", "||", "|", "$", "<", ">"];
        let mut sanitized = ToolArgs::new();
        for arg in &args.values {
            for b in blocked {
                if arg.contains(b) {
                    return Err(PegPolicyCode::ArgInvalid);
                }
            }
            if arg.contains("..") {
                return Err(PegPolicyCode::ArgInvalid);
            }
            sanitized.push(arg.clone());
        }
        Ok(sanitized)
    }

    fn execute_enveloped(req: HostExecRequest) -> Result<HostExecResult, PegPolicyCode> {
        let policy = Self::validate_capability(&req.capability, req.tool_id, req.action);
        if policy.code != PegPolicyCode::Allow {
            return Ok(HostExecResult {
                ok: false,
                exit_code: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                evidence_hash: [0u8; 32],
                policy_decision: policy,
                policy_code: PegPolicyCode::CapInvalid,
                duration_ms: 0,
            });
        }
        let resolved = Self::resolve_tool(req.tool_id)?;
        let sanitized = Self::sanitize_args(&req.args)?;
        let start = std::time::Instant::now();
        let output = std::process::Command::new(&resolved.binary_path)
            .args(&sanitized.values)
            .output();
        let duration = start.elapsed().as_millis() as u64;
        match output {
            Ok(out) => {
                let exit_code = out.status.code();
                let evidence = seal_evidence(req.tool_id, req.action, &sanitized, &out.stdout, &out.stderr, exit_code, &policy, duration);
                Ok(HostExecResult {
                    ok: out.status.success(),
                    exit_code,
                    stdout: out.stdout,
                    stderr: out.stderr,
                    evidence_hash: evidence,
                    policy_decision: policy,
                    policy_code: PegPolicyCode::Allow,
                    duration_ms: duration,
                })
            }
            Err(_) => Err(PegPolicyCode::ExecutionFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tool_id_as_str() {
        assert_eq!(ToolId::Git.as_str(), "git");
        assert_eq!(ToolId::PowerShell.as_str(), "ps");
        assert_eq!(ToolId::Wsl.as_str(), "wsl");
        assert_eq!(ToolId::Cmd.as_str(), "cmd");
    }

    #[test]
    fn test_action_id_as_str() {
        assert_eq!(ActionId::GitStatus.as_str(), "GitStatus");
        assert_eq!(ActionId::PsRunScript.as_str(), "PsRunScript");
        assert_eq!(ActionId::WslExec.as_str(), "WslExec");
        assert_eq!(ActionId::CmdRun.as_str(), "CmdRun");
    }

    #[test]
    fn test_sanitize_args_blocks_injection() {
        let mut args = ToolArgs::new();
        args.push(String::from("status"));
        args.push(String::from("&& rm -rf /"));
        let result = NativeHostEnvoy::sanitize_args(&args);
        assert_eq!(result.unwrap_err(), PegPolicyCode::ArgInvalid);
    }

    #[test]
    fn test_sanitize_args_allows_clean() {
        let mut args = ToolArgs::new();
        args.push(String::from("status"));
        args.push(String::from("--porcelain"));
        let result = NativeHostEnvoy::sanitize_args(&args);
        assert!(result.is_ok());
    }

    #[test]
    fn test_policy_decision_allow() {
        let p = PolicyDecision::allow();
        assert_eq!(p.code, PegPolicyCode::Allow);
    }

    #[test]
    fn test_policy_decision_deny() {
        let p = PolicyDecision::deny(PegPolicyCode::ToolDenied, String::from("denied"));
        assert_eq!(p.code, PegPolicyCode::ToolDenied);
    }
}
