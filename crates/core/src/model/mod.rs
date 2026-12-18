pub mod catalog_vi;
pub mod classifier;
pub mod fingerprint;
pub mod orphan;
pub mod token_tax;
pub mod tool_guard;

pub use crate::model::classifier::{classify_safety_class, SafetyClass};

use serde::{Deserialize, Serialize};

use crate::config::ClientId;
use crate::model::catalog_vi::ServerDescriptionVi;
use crate::model::orphan::OrphanVerdict;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredServer {
    pub client: ClientId,
    pub server_name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub enabled: bool,
    pub project_level: bool,
    pub expected_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    Stdio,
    HttpOrSse,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum McpStatus {
    Active,
    Idle,
    Duplicate,
    Orphan,
    SuspectedOrphan,
    Indexing,
    Protected,
    HostManaged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedProcess {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub uid: u32,
    pub start_abstime: u64,
    pub comm: String,
    pub exe_path: String,
    pub args: Vec<String>,
    pub self_phys_footprint_bytes: u64,
    pub resident_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpGroup {
    pub server_name: String,
    pub client: Option<ClientId>,
    pub real_host: String,
    pub description_vi: ServerDescriptionVi,
    pub fingerprint: String,
    pub logical_fingerprint: String,
    pub logical_duplicate_count: usize,
    pub stale_cwd: bool,
    pub status: McpStatus,
    pub is_shared_daemon: bool,
    pub root_pid: u32,
    pub start_abstime: u64,
    pub self_phys_footprint_bytes: u64,
    pub tree_upper_bound_bytes: u64,
    pub children: Vec<ClassifiedProcess>,
    pub cwd: Option<String>,
    pub transport: McpTransport,
    pub orphan_verdict: OrphanVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiHostGroup {
    pub name: String,
    pub protected: bool,
    pub root_pid: u32,
    pub start_abstime: u64,
    pub self_phys_footprint_bytes: u64,
    pub tree_upper_bound_bytes: u64,
    pub processes: Vec<ClassifiedProcess>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAppGroup {
    pub app_name: String,
    pub bundle_path: Option<String>,
    pub self_phys_footprint_bytes: u64,
    pub tree_upper_bound_bytes: u64,
    pub processes: Vec<ClassifiedProcess>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedSnapshot {
    pub mcps: Vec<McpGroup>,
    pub ai_hosts: Vec<AiHostGroup>,
    pub user_apps: Vec<UserAppGroup>,
    pub hidden_system_count: usize,
    pub system_processes: Vec<ClassifiedProcess>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ClassifyOptions {
    pub salt: [u8; 32],
    pub include_system: bool,
}
