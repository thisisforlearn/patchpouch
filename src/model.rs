//! On-disk and in-archive data structures.
//!
//! Everything that crosses the wire between a contributor and a developer is
//! described here, with `schema` fields so old packages keep working.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Current schema version for every serialized structure.
pub const SCHEMA: u32 = 1;

/// Name of the per-project metadata directory.
pub const META_DIR: &str = ".patchpouch";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Owns the canonical project and applies packages.
    Dev,
    /// Edits a copy and sends packages back.
    Contributor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub schema: u32,
    pub project_id: String,
    pub project_name: String,
    /// Stable id for this machine / copy, useful in reports.
    pub peer_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    pub role: Role,
    pub created_at: DateTime<Utc>,
    /// Where packages for this project should be sent (the developer's
    /// address rides inside share files created here). Digits-only
    /// international format for WhatsApp, e.g. `919876543210`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_whatsapp: Option<String>,
    /// Direct-send SMTP settings. The password never lives here; it is
    /// kept in the OS keyring under this username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp: Option<SmtpSettings>,
}

impl Config {
    pub fn new(project_name: impl Into<String>, role: Role) -> Self {
        Self {
            schema: SCHEMA,
            project_id: uuid::Uuid::new_v4().to_string(),
            project_name: project_name.into(),
            peer_id: uuid::Uuid::new_v4().simple().to_string(),
            peer_name: None,
            role,
            created_at: Utc::now(),
            contact_email: None,
            contact_whatsapp: None,
            smtp: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub hash: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// The shared snapshot both sides agree on. A contributor diffs their folder
/// against this to build a package; a developer uses it to know what was sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default)]
    pub files: BTreeMap<String, FileStamp>,
}

impl Default for Baseline {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            updated_at: None,
            source: None,
            files: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_hash: Option<String>,
    /// Size of the new content (0 for deletions).
    #[serde(default)]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_size: Option<u64>,
    /// Whether `base/<path>` is present in the archive.
    #[serde(default)]
    pub base_included: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default)]
    pub binary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageProject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackageStats {
    pub entries: usize,
    pub new_bytes: u64,
    pub base_bytes: u64,
    pub deleted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub path: String,
    pub size: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageManifest {
    pub schema: u32,
    pub tool: String,
    pub tool_version: String,
    pub package_id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub project: PackageProject,
    #[serde(default)]
    pub stats: PackageStats,
    #[serde(default)]
    pub skipped: Vec<SkippedEntry>,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

/// One reversible action recorded after a merge, so `patchpouch undo` can put
/// the project back exactly as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalActionKind {
    Created,
    Replaced,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalAction {
    pub path: String,
    pub kind: JournalActionKind,
    /// Backup path relative to `.patchpouch/backups/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    /// Hash the path had right after the merge (None = it was deleted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Journal {
    pub schema: u32,
    pub id: String,
    pub package_id: String,
    pub created_at: DateTime<Utc>,
    pub actions: Vec<JournalAction>,
    #[serde(default)]
    pub undone: bool,
}
