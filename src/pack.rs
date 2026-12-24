//! Building packages (contributor side) and share snapshots (developer side).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::changes::{diff_files, drop_false_deletions};
use crate::model::{
    Baseline, Entry, EntryKind, FileStamp, PackageManifest, PackageProject, PackageStats,
    SkippedEntry, META_DIR, SCHEMA,
};
use crate::project::{
    baseline_path, config_path, load_baseline, load_config, project_name, save_baseline,
    save_config,
};
use crate::scan::{scan_and_hash, ScanOptions};
use crate::store::Store;
use crate::util::{hash_bytes, human_bytes, is_binary, progress_bar, short_id, timestamp_compact};

pub const MANIFEST_NAME: &str = "manifest.json";
pub const FILES_DIR: &str = "files/";
pub const BASE_DIR: &str = "base/";
const HOWTO_NAME: &str = "HOW-TO-SEND.txt";

const HOWTO_TEXT: &str = "\
This file was created with PatchPouch.

Send this .zip file to the developer exactly as it is.
Do not rename, unzip or edit anything inside it.

The developer will check it and merge your changes safely.
";

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub root: PathBuf,
    pub out: Option<PathBuf>,
    pub sender: Option<String>,
    pub message: Option<String>,
    /// Include the base version of modified files when it is available.
    pub include_base: bool,
    pub scan: ScanOptions,
    pub no_progress: bool,
    /// Warn when the finished archive is bigger than this.
    pub warn_above: u64,
    /// Allow packing a folder that has no baseline (sends every file).
    pub allow_no_baseline: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            out: None,
            sender: None,
            message: None,
            include_base: true,
            scan: ScanOptions::default(),
            no_progress: false,
            warn_above: 50 * 1024 * 1024,
            allow_no_baseline: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackReport {
    pub out: Option<PathBuf>,
    pub entries: usize,
    pub archive_bytes: u64,
    pub new_bytes: u64,
    pub base_bytes: u64,
    pub skipped: Vec<SkippedEntry>,
    pub largest: Vec<(String, u64)>,
    /// Paths that look like keys or credentials.
    pub sensitive: Vec<String>,
}

fn options_for(mode: Option<u32>) -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(9))
        .unix_permissions(mode.unwrap_or(0o644))
}

/// Whole-project archives care more about speed than the last few percent.
fn snapshot_options(mode: Option<u32>) -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(6))
        .unix_permissions(mode.unwrap_or(0o644))
}

fn sanitize_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(['.', '-', '_']).to_string();
    if trimmed.is_empty() {
        "patch".to_string()
    } else {
        trimmed
    }
}

/// Removes a half-written archive when packing fails.
struct OutputGuard {
    path: PathBuf,
    keep: bool,
}

impl OutputGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, keep: false }
    }

    fn keep(mut self) {
        self.keep = true;
    }
}

impl Drop for OutputGuard {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        if let Err(err) = std::fs::remove_file(&self.path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warning: could not remove the partial package {}: {err}",
                    self.path.display()
                );
            }
        }
    }
}

/// Restores the previous baseline if a snapshot fails after replacing it.
struct BaselineGuard {
    path: PathBuf,
    old: Option<Vec<u8>>,
    committed: bool,
}

impl Drop for BaselineGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let result = match &self.old {
            Some(bytes) => crate::util::atomic_write(&self.path, bytes),
            None => match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(err.into()),
            },
        };
        if let Err(err) = result {
            eprintln!(
                "warning: could not restore the previous baseline {}: {err:#}",
                self.path.display()
            );
        }
    }
}

fn default_out(root: &Path, name: &str, suffix: &str) -> PathBuf {
    root.join(format!(
        "{}-{}-{}-{}.patchpouch.zip",
        sanitize_name(name),
        suffix,
        timestamp_compact(),
        short_id()
    ))
}

/// Build a package of changed files. Returns no output path when nothing changed.
pub fn pack(opts: &PackOptions) -> Result<PackReport> {
    let root = opts
        .root
        .canonicalize()
        .with_context(|| format!("could not open {}", opts.root.display()))?;

    let config = load_config(&root)?;
    let baseline = load_baseline(&root)?;
    let project_name = config
        .as_ref()
        .map(|c| c.project_name.clone())
        .unwrap_or_else(|| project_name(&root));

    let out_path = opts
        .out
        .clone()
        .unwrap_or_else(|| default_out(&root, &project_name, "patch"));
    let mut scan_opts = opts.scan.clone();
    scan_opts.exclude.push(if out_path.is_absolute() {
        out_path.clone()
    } else {
        std::env::current_dir()?.join(&out_path)
    });

    let bar = progress_bar(0, "Scanning project", !opts.no_progress);
    let scan = scan_and_hash(&root, &scan_opts, Some(&bar))?;
    bar.finish_and_clear();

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
    let by_path: BTreeMap<&str, &crate::scan::ScannedFile> =
        scan.files.iter().map(|f| (f.rel.as_str(), f)).collect();

    let empty_files = BTreeMap::new();
    let baseline_files = baseline.as_ref().map(|b| &b.files).unwrap_or(&empty_files);
    if baseline.is_none() {
        if !opts.allow_no_baseline {
            anyhow::bail!(
                "no baseline in this folder, so every file would be sent.\n\
                 If the developer gave you this project, ask for a PatchPouch share file.\n\
                 Use --no-baseline to send every file anyway."
            );
        }
        eprintln!(
            "warning: no baseline in this folder. Every file will be sent.\n\
             If the developer gave you this project, ask for a PatchPouch share file instead."
        );
    }

    let changes = diff_files(&current, baseline_files);
    let (changes, left_alone) = drop_false_deletions(&root, changes);
    let mut skipped_entries: Vec<SkippedEntry> = scan
        .skipped
        .iter()
        .map(|s| SkippedEntry {
            path: s.path.clone(),
            size: s.size,
            reason: s.reason.clone(),
        })
        .collect();
    for path in &left_alone {
        skipped_entries.push(SkippedEntry {
            path: path.clone(),
            size: 0,
            reason: "ignored or unreadable; left untouched, not sent as a deletion".into(),
        });
    }
    if !left_alone.is_empty() {
        eprintln!(
            "note: {} file(s) are in the baseline but were not scanned (ignored or unreadable); \
             they will be left alone, not sent as deletions:",
            left_alone.len()
        );
        for path in left_alone.iter().take(10) {
            eprintln!("  {path}");
        }
    }
    if changes.is_empty() {
        return Ok(PackReport {
            out: None,
            entries: 0,
            archive_bytes: 0,
            new_bytes: 0,
            base_bytes: 0,
            skipped: skipped_entries,
            largest: Vec::new(),
            sensitive: Vec::new(),
        });
    }

    let store = Store::open(&root);
    let write_bar = progress_bar(changes.len() as u64, "Building package", !opts.no_progress);

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = File::create(&out_path)
        .with_context(|| format!("could not create {}", out_path.display()))?;
    let output_guard = OutputGuard::new(out_path.clone());
    let mut zw = ZipWriter::new(file);

    let mut entries: Vec<Entry> = Vec::with_capacity(changes.len());
    let mut stats = PackageStats::default();

    for change in &changes {
        write_bar.set_message(crate::util::shorten(&change.path, 120));
        match change.kind {
            EntryKind::Added | EntryKind::Modified => {
                let file = by_path
                    .get(change.path.as_str())
                    .with_context(|| format!("{} vanished while packing", change.path))?;
                let bytes = std::fs::read(&file.abs)
                    .with_context(|| format!("could not read {}", file.abs.display()))?;
                let actual = hash_bytes(&bytes);
                if actual != file.hash {
                    bail!(
                        "{} changed while the package was being built; please run it again",
                        change.path
                    );
                }
                // Trust the bytes we actually read, not an older stat().
                let size = bytes.len() as u64;
                let binary = is_binary(&bytes);

                let mut base_hash = None;
                let mut base_size = None;
                let mut base_included = false;
                if change.kind == EntryKind::Modified {
                    if let Some(old) = &change.old {
                        base_hash = Some(old.hash.clone());
                        base_size = Some(old.size);
                        if opts.include_base
                            && old.size <= opts.scan.max_file_size
                            && store.contains(&old.hash)
                        {
                            base_included = true;
                        }
                    }
                }

                zw.start_file(
                    format!("{FILES_DIR}{}", change.path),
                    options_for(file.mode),
                )?;
                zw.write_all(&bytes)?;
                if base_included {
                    if let Some(hash) = base_hash.as_deref() {
                        let blob = store.blob_path(hash)?;
                        let mut base_file = File::open(&blob).with_context(|| {
                            format!("could not read the stored base {}", blob.display())
                        })?;
                        zw.start_file(
                            format!("{BASE_DIR}{}", change.path),
                            options_for(Some(0o644)),
                        )?;
                        let mut hasher = blake3::Hasher::new();
                        let mut buf = [0u8; 64 * 1024];
                        let mut copied: u64 = 0;
                        loop {
                            let n = base_file.read(&mut buf).with_context(|| {
                                format!("could not read the stored base {}", blob.display())
                            })?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                            zw.write_all(&buf[..n])?;
                            copied += n as u64;
                        }
                        if hasher.finalize().to_hex().to_string() != hash {
                            bail!(
                                "the stored base version of '{}' is corrupted; \
                                 run 'patchpouch init --force' to rebuild the store",
                                change.path
                            );
                        }
                        let base_len = copied;
                        base_size = Some(base_len);
                        stats.base_bytes += base_len;
                    }
                }

                entries.push(Entry {
                    path: change.path.clone(),
                    kind: change.kind,
                    base_hash,
                    new_hash: Some(file.hash.clone()),
                    size,
                    base_size,
                    base_included,
                    mode: file.mode,
                    binary,
                });
                stats.new_bytes += size;
            }
            EntryKind::Deleted => {
                let old = change.old.clone().with_context(|| {
                    format!("deleted file '{}' has no baseline entry", change.path)
                })?;
                entries.push(Entry {
                    path: change.path.clone(),
                    kind: EntryKind::Deleted,
                    base_hash: Some(old.hash),
                    new_hash: None,
                    size: 0,
                    base_size: Some(old.size),
                    base_included: false,
                    mode: old.mode,
                    binary: false,
                });
                stats.deleted += 1;
            }
        }
        write_bar.inc(1);
    }
    write_bar.finish_and_clear();

    stats.entries = entries.len();

    let manifest = PackageManifest {
        schema: SCHEMA,
        tool: crate::TOOL_NAME.to_string(),
        tool_version: crate::VERSION.to_string(),
        package_id: format!("{}-{}", timestamp_compact(), short_id()),
        created_at: Utc::now(),
        sender: opts
            .sender
            .clone()
            .or_else(|| config.as_ref().and_then(|c| c.peer_name.clone())),
        message: opts.message.clone(),
        project: PackageProject {
            id: config.as_ref().map(|c| c.project_id.clone()),
            name: Some(project_name.clone()),
        },
        stats,
        skipped: skipped_entries,
        entries,
    };

    let manifest_json = serde_json::to_vec(&manifest)?;
    zw.start_file(MANIFEST_NAME, options_for(Some(0o644)))?;
    zw.write_all(&manifest_json)?;

    zw.start_file(HOWTO_NAME, options_for(Some(0o644)))?;
    zw.write_all(HOWTO_TEXT.as_bytes())?;

    zw.finish()?;

    let archive_bytes = std::fs::metadata(&out_path)?.len();
    let mut largest: Vec<(String, u64)> = manifest
        .entries
        .iter()
        .filter(|e| e.size > 0)
        .map(|e| (e.path.clone(), e.size))
        .collect();
    largest.sort_by_key(|a| std::cmp::Reverse(a.1));
    largest.truncate(5);
    let sensitive = manifest
        .entries
        .iter()
        .map(|e| e.path.clone())
        .filter(|p| crate::util::looks_sensitive(p))
        .collect();

    output_guard.keep();
    Ok(PackReport {
        out: Some(out_path),
        entries: manifest.entries.len(),
        archive_bytes,
        new_bytes: manifest.stats.new_bytes,
        base_bytes: manifest.stats.base_bytes,
        skipped: manifest.skipped,
        largest,
        sensitive,
    })
}

#[derive(Debug, Clone)]
pub struct SnapshotOptions {
    pub root: PathBuf,
    pub out: Option<PathBuf>,
    pub scan: ScanOptions,
    pub no_progress: bool,
    pub warn_above: u64,
    /// Contact details embedded in the share so the contributor can reply
    /// without typing anything. Also saved into this project's config.
    pub contact_email: Option<String>,
    pub contact_whatsapp: Option<String>,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            out: None,
            scan: ScanOptions::default(),
            no_progress: false,
            warn_above: 100 * 1024 * 1024,
            contact_email: None,
            contact_whatsapp: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SnapshotReport {
    pub out: PathBuf,
    pub files: usize,
    pub archive_bytes: u64,
}

/// Zip the whole project together with `.patchpouch/config.json` and a fresh
/// baseline, so the person receiving it can later send back a small diff.
pub fn snapshot(opts: &SnapshotOptions) -> Result<SnapshotReport> {
    let root = opts
        .root
        .canonicalize()
        .with_context(|| format!("could not open {}", opts.root.display()))?;
    let _lock = crate::project::ProjectLock::acquire(&root)?;

    let mut config = match load_config(&root)? {
        Some(c) => c,
        None => {
            let c = crate::model::Config::new(project_name(&root), crate::model::Role::Dev);
            save_config(&root, &c)?;
            c
        }
    };
    if config.peer_name.is_none() {
        config.peer_name = crate::project::os_username();
        save_config(&root, &config)?;
    }
    if let Some(email) = &opts.contact_email {
        config.contact_email = Some(crate::send::validate_email(email)?);
        save_config(&root, &config)?;
    }
    if let Some(phone) = &opts.contact_whatsapp {
        config.contact_whatsapp = Some(crate::send::normalize_phone(phone)?);
        save_config(&root, &config)?;
    }

    let out_path = opts
        .out
        .clone()
        .unwrap_or_else(|| default_out(&root, &config.project_name, "share"));
    let mut scan_opts = opts.scan.clone();
    scan_opts.exclude.push(if out_path.is_absolute() {
        out_path.clone()
    } else {
        std::env::current_dir()?.join(&out_path)
    });

    let bar = progress_bar(0, "Scanning project", !opts.no_progress);
    let scan = scan_and_hash(&root, &scan_opts, Some(&bar))?;
    bar.finish_and_clear();

    let sensitive: Vec<&str> = scan
        .files
        .iter()
        .map(|f| f.rel.as_str())
        .filter(|p| crate::util::looks_sensitive(p))
        .collect();
    if !sensitive.is_empty() {
        eprintln!(
            "warning: {} file(s) look like keys or credentials and will be in the share file:",
            sensitive.len()
        );
        for path in sensitive.iter().take(10) {
            eprintln!("  {path}");
        }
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
        source: Some("snapshot".into()),
        files,
    };
    let old_baseline = match std::fs::read(baseline_path(&root)) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "could not read the existing baseline {}",
                    baseline_path(&root).display()
                )
            })
        }
    };
    let had_baseline = old_baseline.is_some();
    save_baseline(&root, &baseline)?;
    let mut baseline_guard = BaselineGuard {
        path: baseline_path(&root),
        old: old_baseline,
        committed: false,
    };
    if had_baseline {
        eprintln!("note: the previous baseline in this folder was replaced.");
    }

    // Make sure the developer keeps the content around for future merges.
    let store = Store::open(&root);
    for file in &scan.files {
        store.put_path(&file.abs, &file.hash)?;
    }

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = File::create(&out_path)
        .with_context(|| format!("could not create {}", out_path.display()))?;
    let output_guard = OutputGuard::new(out_path.clone());
    let mut zw = ZipWriter::new(file);

    let write_bar = progress_bar(
        scan.files.len() as u64,
        "Writing share file",
        !opts.no_progress,
    );
    for entry in &scan.files {
        write_bar.set_message(crate::util::shorten(&entry.rel, 120));
        zw.start_file(&entry.rel, snapshot_options(entry.mode))?;
        let mut input = File::open(&entry.abs)
            .with_context(|| format!("could not read {}", entry.abs.display()))?;
        // Stream, verifying the bytes against the scan as we go.
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = input
                .read(&mut buf)
                .with_context(|| format!("could not read {}", entry.abs.display()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            zw.write_all(&buf[..n])?;
        }
        if hasher.finalize().to_hex().to_string() != entry.hash {
            bail!(
                "{} changed while the share file was being written; please run it again",
                entry.rel
            );
        }
        write_bar.inc(1);
    }

    // Metadata is stored under its real name so the receiver gets a baseline.
    for (name, path) in [
        ("config.json", config_path(&root)),
        ("baseline.json", baseline_path(&root)),
    ] {
        let mut input =
            File::open(&path).with_context(|| format!("could not read {}", path.display()))?;
        let mut bytes = Vec::new();
        input.read_to_end(&mut bytes)?;
        zw.start_file(format!("{META_DIR}/{name}"), options_for(Some(0o644)))?;
        zw.write_all(&bytes)?;
    }
    write_bar.finish_and_clear();
    zw.finish()?;

    let archive_bytes = std::fs::metadata(&out_path)?.len();
    if archive_bytes > opts.warn_above {
        eprintln!(
            "warning: the share file is {} (larger than {}).",
            human_bytes(archive_bytes),
            human_bytes(opts.warn_above)
        );
    }
    baseline_guard.committed = true;
    output_guard.keep();
    Ok(SnapshotReport {
        out: out_path,
        files: scan.files.len(),
        archive_bytes,
    })
}

/// Print a package summary in a consistent way for CLI and wizard.
pub fn print_pack_report(report: &PackReport, warn_above: u64) {
    let Some(out) = &report.out else {
        println!("Nothing to send: no files changed since the last baseline.");
        print_skipped(report);
        return;
    };
    println!("Package ready: {}", out.display());
    println!(
        "  {} changed file(s), {} of new content, {} of base content",
        report.entries,
        human_bytes(report.new_bytes),
        human_bytes(report.base_bytes)
    );
    println!("  archive size: {}", human_bytes(report.archive_bytes));
    if !report.largest.is_empty() {
        println!("  largest entries:");
        for (path, size) in &report.largest {
            println!("    {:<50} {}", path, human_bytes(*size));
        }
    }
    print_skipped(report);
    if !report.sensitive.is_empty() {
        println!(
            "  warning: {} file(s) look like keys or credentials:",
            report.sensitive.len()
        );
        for path in report.sensitive.iter().take(10) {
            println!("    {path}");
        }
        println!("  Check the package before sending it.");
    }
    if report.archive_bytes > warn_above {
        println!(
            "  warning: the archive is larger than {}. Check the largest entries above.",
            human_bytes(warn_above)
        );
    }
    println!("\nSend this file to your developer. They will check and merge it.");
}

fn print_skipped(report: &PackReport) {
    if report.skipped.is_empty() {
        return;
    }
    println!("  skipped {} file(s):", report.skipped.len());
    for s in report.skipped.iter().take(10) {
        println!("    {} ({}) - {}", s.path, human_bytes(s.size), s.reason);
    }
    if report.skipped.len() > 10 {
        println!("    ... and {} more", report.skipped.len() - 10);
    }
}
