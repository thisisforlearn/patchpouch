//! Rebase: bring an already-edited contributor copy up to date when the
//! developer sends a *new* share zip.
//!
//! The developer's new share is turned back into a package of just the
//! developer's own changes (old baseline to new baseline) and applied with
//! the normal merge engine on top of the contributor's current files:
//!
//! - files only the developer changed are taken over,
//! - files only the contributor changed are left alone,
//! - files both sides changed differently become conflicts (review copies),
//!   never silent overwrites.
//!
//! After a successful apply the project baseline is replaced with the new
//! share's baseline (the old one is backed up first) and the new baseline
//! files are stored locally, so future packs and merges have their bases.
//! Undo works through the merge journals as usual.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use indicatif::ProgressBar;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::changes::diff_files;
use crate::merge::{merge, ConflictMode, MergeOptions};
use crate::model::{
    Baseline, Config, Entry, EntryKind, PackageManifest, PackageProject, PackageStats, SCHEMA,
};
use crate::pack::{PackOptions, FILES_DIR};
use crate::project::{backups_dir, baseline_path, load_baseline, load_config, save_baseline};
use crate::scan::{scan_and_hash, ScanOptions};
use crate::store::Store;
use crate::util::{
    atomic_write, is_binary, join_rel, progress_bar, short_id, shorten, timestamp_compact,
    validate_rel_path,
};

const META_CONFIG: &str = ".patchpouch/config.json";
const META_BASELINE: &str = ".patchpouch/baseline.json";
const MAX_SHARE_ENTRIES: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebaseMode {
    /// Merge the developer's changes under the contributor's edits (default).
    Merge,
    /// Start from the new share, then force the contributor's edits back on top.
    Replace,
}

impl std::str::FromStr for RebaseMode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "merge" => Ok(Self::Merge),
            "replace" => Ok(Self::Replace),
            other => Err(format!(
                "unknown rebase mode '{other}' (use merge or replace)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RebaseOptions {
    /// The new share zip sent by the developer.
    pub share: PathBuf,
    pub into: PathBuf,
    pub mode: RebaseMode,
    pub on_conflict: ConflictMode,
    pub yes: bool,
    pub dry_run: bool,
    pub force: bool,
    pub scan: ScanOptions,
    pub no_progress: bool,
    pub max_file_size: u64,
}

impl Default for RebaseOptions {
    fn default() -> Self {
        Self {
            share: PathBuf::new(),
            into: PathBuf::from("."),
            mode: RebaseMode::Merge,
            on_conflict: ConflictMode::Review,
            yes: false,
            dry_run: false,
            force: false,
            scan: ScanOptions::default(),
            no_progress: false,
            max_file_size: crate::scan::DEFAULT_MAX_FILE_SIZE,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RebaseReport {
    pub mode: RebaseMode,
    pub dev_changes: usize,
    pub applied: usize,
    pub conflicts: usize,
    pub aborted: bool,
    pub dry_run: bool,
    pub baseline_updated: bool,
    pub review_dir: Option<PathBuf>,
}

struct ShareData {
    config: Config,
    baseline: Baseline,
}

/// Extract a share zip into `staging`, verifying it against its own baseline.
fn extract_share(
    share_zip: &Path,
    staging: &Path,
    max_file_size: u64,
    bar: Option<&ProgressBar>,
) -> Result<ShareData> {
    let file = File::open(share_zip)
        .with_context(|| format!("could not open share file {}", share_zip.display()))?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("{} is not a valid zip file", share_zip.display()))?;
    if archive.len() > MAX_SHARE_ENTRIES {
        bail!("share file has too many entries");
    }
    let mut seen = HashSet::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().to_string();
        if !seen.insert(name.clone()) {
            bail!(
                "share file contains '{}' more than once",
                shorten(&name, 200)
            );
        }
        if entry.is_dir() {
            continue;
        }
        if name.split('/').any(|seg| seg == ".." || seg == ".") {
            bail!(
                "share file contains an unsafe path '{}'",
                shorten(&name, 200)
            );
        }
        if entry.size() > max_file_size {
            bail!(
                "share file entry '{}' is larger than the {} limit",
                shorten(&name, 200),
                crate::util::human_bytes(max_file_size)
            );
        }
        let target = if name == META_CONFIG || name == META_BASELINE {
            let (dir, file_name) = if name == META_CONFIG {
                (".patchpouch", "config.json")
            } else {
                (".patchpouch", "baseline.json")
            };
            staging.join(dir).join(file_name)
        } else {
            validate_rel_path(&name).with_context(|| {
                format!(
                    "share file contains an unsafe path '{}'",
                    shorten(&name, 200)
                )
            })?;
            join_rel(staging, &name)?
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = File::create(&target)
            .with_context(|| format!("could not write {}", target.display()))?;
        let mut copied: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.by_ref().read(&mut buf).with_context(|| {
                format!("could not read '{}' in the share file", shorten(&name, 200))
            })?;
            if n == 0 {
                break;
            }
            copied = copied.saturating_add(n as u64);
            if copied > max_file_size {
                bail!(
                    "share file entry '{}' is larger than the {} limit",
                    shorten(&name, 200),
                    crate::util::human_bytes(max_file_size)
                );
            }
            out.write_all(&buf[..n])?;
        }
        if let Some(bar) = bar {
            bar.inc(1);
        }
    }

    let config_bytes = std::fs::read(staging.join(".patchpouch").join("config.json"))
        .context("share file has no .patchpouch/config.json (ask for a fresh share file)")?;
    let config: Config =
        serde_json::from_slice(&config_bytes).context("share config.json is invalid")?;
    let baseline_bytes = std::fs::read(staging.join(".patchpouch").join("baseline.json"))
        .context("share file has no .patchpouch/baseline.json (ask for a fresh share file)")?;
    let baseline: Baseline =
        serde_json::from_slice(&baseline_bytes).context("share baseline.json is invalid")?;
    if config.schema > SCHEMA || baseline.schema > SCHEMA {
        bail!("this share file was made by a newer PatchPouch");
    }

    // The extracted files must match the hashes in the share's baseline.
    let scan = scan_and_hash(staging, &ScanOptions::default(), None)?;
    let by_path: std::collections::BTreeMap<&str, &crate::scan::ScannedFile> =
        scan.files.iter().map(|f| (f.rel.as_str(), f)).collect();
    for (path, stamp) in &baseline.files {
        match by_path.get(path.as_str()) {
            Some(found) if found.hash == stamp.hash => {}
            Some(_) => bail!(
                "share file '{}' does not match its baseline (contents changed)",
                path
            ),
            None => bail!("share file is missing '{}' from its baseline", path),
        }
    }
    for found in &scan.files {
        if !baseline.files.contains_key(&found.rel) {
            bail!(
                "share file contains '{}' which is not in its baseline",
                found.rel
            );
        }
    }
    Ok(ShareData { config, baseline })
}

fn entry_options(mode: Option<u32>) -> SimpleFileOptions {
    SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(9))
        .unix_permissions(mode.unwrap_or(0o644))
}

/// Build a normal package containing only the developer's changes
/// (old baseline to new share baseline), ready for the merge engine.
fn build_dev_package(
    staging: &Path,
    share: &ShareData,
    old_baseline: &Baseline,
    share_zip: &Path,
    out_path: &Path,
    bar: Option<&ProgressBar>,
) -> Result<usize> {
    let changes = diff_files(&share.baseline.files, &old_baseline.files);
    let file = File::create(out_path)
        .with_context(|| format!("could not create {}", out_path.display()))?;
    let mut zw = ZipWriter::new(file);
    let mut entries: Vec<Entry> = Vec::with_capacity(changes.len());
    let mut stats = PackageStats::default();

    for change in &changes {
        if let Some(bar) = bar {
            bar.set_message(shorten(&change.path, 120));
        }
        match change.kind {
            EntryKind::Added | EntryKind::Modified => {
                let stamp = change
                    .new
                    .as_ref()
                    .context("changed file has no new stamp")?;
                let source = join_rel(staging, &change.path)?;
                let mut input = File::open(&source)
                    .with_context(|| format!("could not read {}", source.display()))?;
                let mut probe = [0u8; 8192];
                let probe_len = input.read(&mut probe)?;
                let binary = is_binary(&probe[..probe_len.min(8192)]);
                drop(input);

                let mut input = File::open(&source)
                    .with_context(|| format!("could not read {}", source.display()))?;
                zw.start_file(
                    format!("{FILES_DIR}{}", change.path),
                    entry_options(stamp.mode),
                )?;
                std::io::copy(&mut input, &mut zw)?;
                stats.new_bytes += stamp.size;

                entries.push(Entry {
                    path: change.path.clone(),
                    kind: change.kind,
                    base_hash: change.old.as_ref().map(|o| o.hash.clone()),
                    new_hash: Some(stamp.hash.clone()),
                    size: stamp.size,
                    base_size: change.old.as_ref().map(|o| o.size),
                    base_included: false,
                    mode: stamp.mode,
                    binary,
                });
            }
            EntryKind::Deleted => {
                let old = change
                    .old
                    .clone()
                    .context("deleted file has no baseline entry")?;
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
        if let Some(bar) = bar {
            bar.inc(1);
        }
    }
    stats.entries = entries.len();

    let share_name = share_zip
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "new share".to_string());
    let manifest = PackageManifest {
        schema: SCHEMA,
        tool: crate::TOOL_NAME.to_string(),
        tool_version: crate::VERSION.to_string(),
        package_id: format!("rebase-{}-{}", timestamp_compact(), short_id()),
        created_at: Utc::now(),
        sender: Some("developer (new share)".to_string()),
        message: Some(format!("developer changes in {share_name}")),
        project: PackageProject {
            id: Some(share.config.project_id.clone()),
            name: Some(share.config.project_name.clone()),
        },
        stats,
        skipped: Vec::new(),
        entries,
    };
    zw.start_file(crate::pack::MANIFEST_NAME, entry_options(Some(0o644)))?;
    zw.write_all(&serde_json::to_vec(&manifest)?)?;
    zw.finish()?;
    Ok(changes.len())
}

#[allow(clippy::too_many_arguments)]
fn apply_package(
    package: &Path,
    root: &Path,
    opts: &RebaseOptions,
    force: bool,
    on_conflict: ConflictMode,
) -> Result<crate::merge::MergeReport> {
    merge(&MergeOptions {
        package: package.to_path_buf(),
        into: root.to_path_buf(),
        yes: opts.yes,
        dry_run: opts.dry_run,
        on_conflict,
        force,
        run_test: None,
        scan: opts.scan.clone(),
        no_progress: opts.no_progress,
        auto_init: false,
        max_file_size: opts.max_file_size,
        max_total_bytes: MergeOptions::default().max_total_bytes,
    })
}

/// Bring an already-edited copy up to date from a new share zip.
pub fn rebase(opts: &RebaseOptions) -> Result<RebaseReport> {
    let root = opts
        .into
        .canonicalize()
        .with_context(|| format!("could not open project folder {}", opts.into.display()))?;
    if !root.is_dir() {
        bail!("{} is not a folder", root.display());
    }
    if !opts.share.is_file() {
        bail!("share file {} does not exist", opts.share.display());
    }
    let config = load_config(&root)
        .context("this folder is not set up yet; run patchpouch init first")?
        .context("this folder has no PatchPouch setup; ask the developer for a share file and unzip it first")?;
    let old_baseline = load_baseline(&root)?.context(
        "this folder has no baseline; ask the developer for a share file and unzip it first",
    )?;

    let tmp = tempfile::tempdir().context("could not create a temporary folder")?;
    let staging = tmp.path().join("share");
    std::fs::create_dir_all(&staging)?;

    let extract_bar = progress_bar(0, "Reading new share", !opts.no_progress);
    let share = extract_share(
        &opts.share,
        &staging,
        opts.max_file_size,
        Some(&extract_bar),
    )?;
    extract_bar.finish_and_clear();

    if share.config.project_id != config.project_id && !opts.force {
        bail!(
            "this share file belongs to project '{}' ({}), but this folder is '{}' ({}).\n\
             Use --force only if you are sure it is the same project.",
            shorten(&share.config.project_name, 120),
            shorten(&share.config.project_id, 120),
            shorten(&config.project_name, 120),
            shorten(&config.project_id, 120)
        );
    }

    // In replace mode, capture the contributor's edits before anything moves.
    let contributor_pack: Option<PathBuf> = if opts.mode == RebaseMode::Replace && !opts.dry_run {
        let out = tmp.path().join("contributor.patchpouch.zip");
        let report = crate::pack::pack(&PackOptions {
            root: root.clone(),
            out: Some(out.clone()),
            include_base: true,
            scan: opts.scan.clone(),
            no_progress: opts.no_progress,
            allow_no_baseline: false,
            ..Default::default()
        })?;
        println!(
            "Saved your current changes first ({} file(s) to restore afterwards).",
            report.entries
        );
        report.out
    } else {
        None
    };

    let dev_package = tmp.path().join("dev.patchpouch.zip");
    let build_bar = progress_bar(0, "Preparing developer changes", !opts.no_progress);
    let dev_changes = build_dev_package(
        &staging,
        &share,
        &old_baseline,
        &opts.share,
        &dev_package,
        Some(&build_bar),
    )?;
    build_bar.finish_and_clear();
    println!("The new share changes {dev_changes} file(s) compared to your starting point.");

    let first = apply_package(&dev_package, &root, opts, false, opts.on_conflict)?;
    let mut applied = first.applied;
    let mut conflicts = first.conflicts;
    let mut review_dir = first.review_dir.clone();

    if opts.dry_run || first.aborted {
        return Ok(RebaseReport {
            mode: opts.mode,
            dev_changes,
            applied,
            conflicts,
            aborted: first.aborted,
            dry_run: opts.dry_run,
            baseline_updated: false,
            review_dir,
        });
    }

    if opts.mode == RebaseMode::Replace {
        if let Some(contrib) = &contributor_pack {
            let second = apply_package(contrib, &root, opts, true, ConflictMode::Review)?;
            applied += second.applied;
            conflicts += second.conflicts;
            if review_dir.is_none() {
                review_dir = second.review_dir.clone();
            }
            if second.aborted {
                bail!("restoring your changes was aborted; your baseline was not updated");
            }
        }
    }

    // Remember the new baseline files locally, then switch the baseline.
    let store = Store::open(&root);
    for (path, stamp) in &share.baseline.files {
        let source = join_rel(&staging, path)?;
        store
            .put_path(&source, &stamp.hash)
            .with_context(|| format!("could not store the shared version of '{path}'"))?;
    }
    let old_bytes = std::fs::read(baseline_path(&root))
        .context("could not read the current baseline before replacing it")?;
    let backup_name = format!("{}-pre-rebase-baseline.json", timestamp_compact());
    atomic_write(&backups_dir(&root).join(&backup_name), &old_bytes)?;

    let mut new_baseline = share.baseline.clone();
    new_baseline.updated_at = Some(Utc::now());
    let share_name = opts
        .share
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "new share".to_string());
    new_baseline.source = Some(format!("rebase:{share_name}"));
    save_baseline(&root, &new_baseline)?;

    println!(
        "\nRebase done: {applied} change(s) applied, {conflicts} conflict(s). Your baseline is now the new share."
    );
    if let Some(dir) = &review_dir {
        println!("Conflict copies to look at: {}", dir.display());
    }
    println!("Send your changes back any time with: patchpouch pack");
    if opts.mode == RebaseMode::Replace {
        println!("Note: undo reverts one merge at a time; run patchpouch undo twice to fully revert a replace rebase.");
    }

    Ok(RebaseReport {
        mode: opts.mode,
        dev_changes,
        applied,
        conflicts,
        aborted: false,
        dry_run: false,
        baseline_updated: true,
        review_dir,
    })
}
