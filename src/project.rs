//! Project metadata: `.patchpouch/config.json` and `.patchpouch/baseline.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use indicatif::ProgressBar;

use crate::changes::{diff_files, Change};
use crate::model::{Baseline, Config, FileStamp, Journal, Role, META_DIR, SCHEMA};
use crate::scan::{scan_and_hash, ScanOptions, SkippedFile};
use crate::store::Store;
use crate::util::{atomic_write, now_rfc3339};

pub fn meta_dir(root: &Path) -> PathBuf {
    root.join(META_DIR)
}

pub fn config_path(root: &Path) -> PathBuf {
    meta_dir(root).join("config.json")
}

pub fn baseline_path(root: &Path) -> PathBuf {
    meta_dir(root).join("baseline.json")
}

pub fn backups_dir(root: &Path) -> PathBuf {
    meta_dir(root).join("backups")
}

pub fn journal_dir(root: &Path) -> PathBuf {
    meta_dir(root).join("journal")
}

pub fn review_dir(root: &Path) -> PathBuf {
    meta_dir(root).join("review")
}

pub fn load_config(root: &Path) -> Result<Option<Config>> {
    let path = config_path(root);
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let config: Config = serde_json::from_str(&text)
        .with_context(|| format!("{} is not valid PatchPouch config", path.display()))?;
    if config.schema > SCHEMA {
        bail!(
            "{} was written by a newer PatchPouch (schema {})",
            path.display(),
            config.schema
        );
    }
    Ok(Some(config))
}

pub fn save_config(root: &Path, config: &Config) -> Result<()> {
    let text = serde_json::to_vec_pretty(config)?;
    atomic_write(&config_path(root), &text)
}

pub fn load_baseline(root: &Path) -> Result<Option<Baseline>> {
    let path = baseline_path(root);
    if !path.is_file() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("could not read {}", path.display()))?;
    let baseline: Baseline = serde_json::from_str(&text)
        .with_context(|| format!("{} is not a valid baseline", path.display()))?;
    if baseline.schema > SCHEMA {
        bail!(
            "{} was written by a newer PatchPouch (schema {})",
            path.display(),
            baseline.schema
        );
    }
    Ok(Some(baseline))
}

pub fn save_baseline(root: &Path, baseline: &Baseline) -> Result<()> {
    let text = serde_json::to_vec_pretty(baseline)?;
    atomic_write(&baseline_path(root), &text)
}

pub fn project_name(root: &Path) -> String {
    root.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "project".to_string())
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub role: Role,
    pub name: Option<String>,
    pub force: bool,
    /// Copy every file into the content store (developer side).
    pub store_files: bool,
    pub scan: ScanOptions,
}

impl Default for InitOptions {
    fn default() -> Self {
        Self {
            role: Role::Dev,
            name: None,
            force: false,
            store_files: true,
            scan: ScanOptions::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InitReport {
    pub config: Config,
    pub files: usize,
    pub bytes: u64,
    pub skipped: Vec<SkippedFile>,
    pub stored: usize,
}

/// Create (or refresh) the metadata folder and take a baseline snapshot.
pub fn init_project(
    root: &Path,
    opts: &InitOptions,
    bar: Option<&ProgressBar>,
) -> Result<InitReport> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not open {}", root.display()))?;
    let _lock = ProjectLock::acquire(&root)?;

    let existing_config = load_config(&root)?;
    if existing_config.is_some() && !opts.force {
        bail!(
            "{} is already set up (use --force to re-initialize)",
            meta_dir(&root).display()
        );
    }

    let scan = scan_and_hash(&root, &opts.scan, bar)?;

    let mut config = existing_config.unwrap_or_else(|| Config::new(project_name(&root), opts.role));
    if let Some(name) = &opts.name {
        config.project_name = name.clone();
    } else if config.project_name.is_empty() {
        config.project_name = project_name(&root);
    }
    if opts.force {
        config.role = opts.role;
    }

    let files: BTreeMap<String, FileStamp> = scan
        .files
        .iter()
        .map(|f| {
            (
                f.rel.clone(),
                FileStamp {
                    hash: f.hash.clone(),
                    size: f.size,
                    mode: f.mode,
                },
            )
        })
        .collect();

    let baseline = Baseline {
        schema: SCHEMA,
        updated_at: Some(Utc::now()),
        source: Some(if opts.role == Role::Dev {
            "init:dev".to_string()
        } else {
            "init:contributor".to_string()
        }),
        files,
    };

    save_config(&root, &config)?;
    save_baseline(&root, &baseline)?;

    let mut stored = 0;
    if opts.store_files && opts.role == Role::Dev {
        let store = Store::open(&root);
        for file in &scan.files {
            if store.put_path(&file.abs, &file.hash)? {
                stored += 1;
            }
        }
    }

    Ok(InitReport {
        config,
        files: scan.files.len(),
        bytes: scan.total_bytes(),
        skipped: scan.skipped,
        stored,
    })
}

#[derive(Debug, Clone)]
pub struct StatusReport {
    pub config: Option<Config>,
    pub baseline_present: bool,
    pub changes: Vec<Change>,
    pub total_files: usize,
    pub total_bytes: u64,
    pub skipped: Vec<SkippedFile>,
}

pub fn status(
    root: &Path,
    scan_opts: &ScanOptions,
    bar: Option<&ProgressBar>,
) -> Result<StatusReport> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not open {}", root.display()))?;
    let config = load_config(&root)?;
    let scan = scan_and_hash(&root, scan_opts, bar)?;
    let current: BTreeMap<String, FileStamp> = scan
        .files
        .iter()
        .map(|f| {
            (
                f.rel.clone(),
                FileStamp {
                    hash: f.hash.clone(),
                    size: f.size,
                    mode: f.mode,
                },
            )
        })
        .collect();
    let baseline = load_baseline(&root)?;
    let baseline_present = baseline.is_some();
    let base_files = baseline.map(|b| b.files).unwrap_or_default();
    let changes = diff_files(&current, &base_files);
    let (changes, left_alone) = crate::changes::drop_false_deletions(&root, changes);
    let total_files = scan.files.len();
    let total_bytes = scan.total_bytes();
    let mut skipped = scan.skipped;
    for path in left_alone {
        skipped.push(SkippedFile {
            path,
            size: 0,
            reason: "ignored or unreadable; left untouched".into(),
        });
    }
    Ok(StatusReport {
        config,
        baseline_present,
        changes,
        total_files,
        total_bytes,
        skipped,
    })
}

/// Ensure a folder can receive a package. If it has never been set up, take a
/// baseline of what is there now and store it, so future merges stay reversible.
pub fn ensure_project(
    root: &Path,
    package_project: Option<&crate::model::PackageProject>,
    scan_opts: &ScanOptions,
    bar: Option<&ProgressBar>,
) -> Result<(Config, bool)> {
    if let Some(config) = load_config(root)? {
        if load_baseline(root)?.is_none() {
            let scan = scan_and_hash(root, scan_opts, bar)?;
            let files = scan
                .files
                .iter()
                .map(|f| {
                    (
                        f.rel.clone(),
                        FileStamp {
                            hash: f.hash.clone(),
                            size: f.size,
                            mode: f.mode,
                        },
                    )
                })
                .collect();
            save_baseline(
                root,
                &Baseline {
                    schema: SCHEMA,
                    updated_at: Some(Utc::now()),
                    source: Some("auto:merge".into()),
                    files,
                },
            )?;
            let store = Store::open(root);
            for file in &scan.files {
                store.put_path(&file.abs, &file.hash)?;
            }
        }
        return Ok((config, false));
    }

    let scan = scan_and_hash(root, scan_opts, bar)?;
    let mut config = Config::new(project_name(root), Role::Dev);
    if let Some(project) = package_project {
        if let Some(id) = &project.id {
            config.project_id = id.clone();
        }
        if let Some(name) = &project.name {
            config.project_name = name.clone();
        }
    }
    config.peer_name = os_username();
    save_config(root, &config)?;

    let files = scan
        .files
        .iter()
        .map(|f| {
            (
                f.rel.clone(),
                FileStamp {
                    hash: f.hash.clone(),
                    size: f.size,
                    mode: f.mode,
                },
            )
        })
        .collect();
    save_baseline(
        root,
        &Baseline {
            schema: SCHEMA,
            updated_at: Some(Utc::now()),
            source: Some("auto:merge".into()),
            files,
        },
    )?;

    let store = Store::open(root);
    for file in &scan.files {
        store.put_path(&file.abs, &file.hash)?;
    }
    Ok((config, true))
}

pub fn os_username() -> Option<String> {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .or_else(|_| std::env::var("LOGNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Exclusive lock for operations that modify a project (merge, undo, gc).
/// A stale lock after a crash is safe to delete by hand.
pub struct ProjectLock {
    path: PathBuf,
}

impl ProjectLock {
    pub fn acquire(root: &Path) -> Result<Self> {
        let dir = meta_dir(root);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("could not create {}", dir.display()))?;
        let path = dir.join("operation.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                use std::io::Write;
                writeln!(file, "pid={} at {}", std::process::id(), now_rfc3339())?;
                Ok(Self { path })
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                "another PatchPouch command is already running in this folder (lock: {}).\n\
                 If no other command is running, delete that file and try again.",
                path.display()
            ),
            Err(err) => {
                Err(err).with_context(|| format!("could not create the lock {}", path.display()))
            }
        }
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_file(&self.path) {
            eprintln!(
                "warning: could not remove the lock {}: {err}",
                self.path.display()
            );
        }
    }
}

fn is_safe_journal_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Delete old journals and the backup folders that belong to them.
/// The newest `keep` journals are always preserved.
pub fn prune_history(root: &Path, days: u64, keep: usize) -> Result<(usize, usize)> {
    let dir = journal_dir(root);
    if !dir.is_dir() {
        return Ok((0, 0));
    }
    let mut journals: Vec<(PathBuf, Journal)> = Vec::new();
    for entry in std::fs::read_dir(&dir)?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        // Only journals whose id is safe and matches their filename are
        // ever pruned; anything else is left exactly as it is.
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_safe_journal_id(stem) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(journal) = serde_json::from_str::<Journal>(&text) else {
            continue;
        };
        if journal.id != stem {
            continue;
        }
        journals.push((path, journal));
    }
    journals.sort_by_key(|(_, journal)| journal.created_at);
    let cutoff = Utc::now() - chrono::Duration::days(days.min(i64::MAX as u64) as i64);
    let total = journals.len();
    let mut removed_journals = 0;
    let mut removed_backups = 0;
    for (index, (path, journal)) in journals.into_iter().enumerate() {
        if index + keep >= total {
            break;
        }
        if journal.created_at >= cutoff {
            continue;
        }
        let journal_removed = std::fs::remove_file(&path).is_ok();
        if journal_removed {
            removed_journals += 1;
            // journal.id was validated above (safe chars, matches the
            // filename), so this join cannot escape the backups folder.
            let backup = backups_dir(root).join(&journal.id);
            if backup.parent() == Some(backups_dir(root).as_path()) && backup.is_dir() {
                match std::fs::remove_dir_all(&backup) {
                    Ok(()) => removed_backups += 1,
                    Err(err) => {
                        eprintln!(
                            "warning: could not remove old backups {}: {err}",
                            backup.display()
                        );
                    }
                }
            }
        }
    }
    Ok((removed_journals, removed_backups))
}
