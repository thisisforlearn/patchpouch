//! Applying a package to a developer's project.
//!
//! The rule is simple: never guess. Every file is checked against the base it
//! was edited from, a real 3-way merge is attempted for text, and anything
//! ambiguous becomes a conflict instead of an overwrite.

use std::fs::File;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use chrono::Utc;
use dialoguer::Confirm;
use zip::ZipArchive;

use crate::model::{
    Entry, EntryKind, Journal, JournalAction, JournalActionKind, PackageManifest, SCHEMA,
};
use crate::pack::{BASE_DIR, FILES_DIR, MANIFEST_NAME};
use crate::project::{backups_dir, journal_dir, load_config, review_dir};
use crate::scan::ScanOptions;
use crate::store::Store;
use crate::util::{
    atomic_copy, atomic_write, collision_key, hash_bytes, human_bytes, is_binary, is_valid_hash,
    join_rel, pretty_path, progress_bar, set_mode, short_id, shorten, timestamp_compact,
    validate_rel_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictMode {
    /// Apply nothing at all when there is any conflict (default).
    Abort,
    /// Apply clean files, leave conflicts untouched.
    Skip,
    /// Apply clean files and write conflict copies for review.
    Review,
}

impl std::str::FromStr for ConflictMode {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "abort" => Ok(Self::Abort),
            "skip" => Ok(Self::Skip),
            "review" => Ok(Self::Review),
            other => Err(format!(
                "unknown conflict mode '{other}' (use abort, skip or review)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MergeOptions {
    pub package: PathBuf,
    pub into: PathBuf,
    pub yes: bool,
    pub dry_run: bool,
    pub on_conflict: ConflictMode,
    /// Take the incoming version even when both sides changed.
    pub force: bool,
    /// Run this command after applying; roll back if it fails.
    pub run_test: Option<String>,
    pub scan: ScanOptions,
    pub no_progress: bool,
    pub auto_init: bool,
    pub max_file_size: u64,
    /// Hard cap on the bytes held in memory while planning a merge.
    pub max_total_bytes: u64,
}

impl Default for MergeOptions {
    fn default() -> Self {
        Self {
            package: PathBuf::new(),
            into: PathBuf::from("."),
            yes: false,
            dry_run: false,
            on_conflict: ConflictMode::Abort,
            force: false,
            run_test: None,
            scan: ScanOptions::default(),
            no_progress: false,
            auto_init: true,
            max_file_size: crate::scan::DEFAULT_MAX_FILE_SIZE,
            max_total_bytes: 512 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyHow {
    Added,
    Replaced,
    Merged,
}

#[derive(Debug, Clone)]
pub struct ConflictInfo {
    pub path: String,
    pub reason: String,
    ours: Option<Vec<u8>>,
    base: Option<Vec<u8>>,
    theirs: Option<Vec<u8>>,
    marked: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
enum Action {
    Apply {
        content: Vec<u8>,
        mode: Option<u32>,
        how: ApplyHow,
        base: Option<Vec<u8>>,
    },
    Delete,
    Skip {
        reason: String,
    },
    Conflict(ConflictInfo),
}

#[derive(Debug, Clone)]
struct PlanItem {
    entry: Entry,
    action: Action,
    /// Hash the target had when the plan was made (None = did not exist).
    /// Re-checked right before writing to close the plan/apply race.
    expected_current: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MergeReport {
    pub package_id: String,
    pub sender: Option<String>,
    pub message: Option<String>,
    pub project_name: Option<String>,
    pub entries: usize,
    pub applied: usize,
    pub skipped: usize,
    pub conflicts: usize,
    pub aborted: bool,
    pub dry_run: bool,
    pub test_failed: bool,
    pub review_dir: Option<PathBuf>,
    pub journal: Option<PathBuf>,
    pub auto_initialized: bool,
    pub items: Vec<(String, String, String)>,
}

impl MergeReport {
    pub fn has_conflicts(&self) -> bool {
        self.conflicts > 0
    }
}

const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 200_000;

fn read_zip_entry(
    archive: &mut ZipArchive<File>,
    name: &str,
    limit: u64,
) -> Result<Option<Vec<u8>>> {
    let mut entry = match archive.by_name(name) {
        Ok(e) => e,
        Err(zip::result::ZipError::FileNotFound) => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("could not read '{name}'")),
    };
    if entry.size() > limit {
        bail!(
            "'{name}' is {} which is larger than the {} limit",
            human_bytes(entry.size()),
            human_bytes(limit)
        );
    }
    let mut buf = Vec::new();
    entry
        .by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        bail!("'{name}' is larger than the {} limit", human_bytes(limit));
    }
    Ok(Some(buf))
}

fn reject_duplicate_entries(archive: &mut ZipArchive<File>) -> Result<()> {
    if archive.len() > MAX_ENTRIES * 2 {
        bail!(
            "package has {} archive entries, more than supported",
            archive.len()
        );
    }
    let mut seen = std::collections::HashSet::new();
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if !seen.insert(name.clone()) {
            bail!(
                "package contains the archive entry '{}' more than once",
                shorten(&name, 200)
            );
        }
    }
    Ok(())
}

fn manifest_from_archive(archive: &mut ZipArchive<File>) -> Result<PackageManifest> {
    let bytes = read_zip_entry(archive, MANIFEST_NAME, MAX_MANIFEST_BYTES)?
        .with_context(|| format!("package has no {MANIFEST_NAME}"))?;
    let manifest: PackageManifest =
        serde_json::from_slice(&bytes).context("package has an invalid manifest")?;
    if manifest.schema > SCHEMA {
        bail!(
            "this package was made by a newer PatchPouch (schema {})",
            manifest.schema
        );
    }
    if manifest.entries.len() > MAX_ENTRIES {
        bail!(
            "package lists {} entries, more than the {MAX_ENTRIES} supported",
            manifest.entries.len()
        );
    }
    Ok(manifest)
}

pub fn read_manifest(package: &Path) -> Result<PackageManifest> {
    let file = File::open(package)
        .with_context(|| format!("could not open package {}", package.display()))?;
    let mut archive = ZipArchive::new(file)
        .with_context(|| format!("{} is not a valid zip package", package.display()))?;
    let manifest = manifest_from_archive(&mut archive)
        .with_context(|| format!("could not read {}", package.display()))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_manifest(manifest: &PackageManifest) -> Result<()> {
    if manifest.tool != crate::TOOL_NAME {
        bail!(
            "'{}' does not look like a PatchPouch package",
            manifest.tool
        );
    }
    let mut seen = std::collections::HashSet::new();
    for entry in &manifest.entries {
        validate_rel_path(&entry.path)
            .with_context(|| format!("package contains an unsafe path '{}'", entry.path))?;
        if !seen.insert(collision_key(&entry.path)) {
            bail!("package contains '{}' more than once", entry.path);
        }
        for hash in [entry.base_hash.as_deref(), entry.new_hash.as_deref()]
            .into_iter()
            .flatten()
        {
            if !is_valid_hash(hash) {
                bail!("package has an invalid hash for '{}'", entry.path);
            }
        }
        match entry.kind {
            EntryKind::Added if entry.base_hash.is_some() || entry.base_included => {
                bail!("added file '{}' also has a base version", entry.path)
            }
            EntryKind::Deleted if entry.new_hash.is_some() || entry.base_included => {
                bail!("deleted file '{}' also has new content", entry.path)
            }
            EntryKind::Added if entry.new_hash.is_none() => {
                bail!("added file '{}' has no content hash", entry.path)
            }
            EntryKind::Modified if entry.new_hash.is_none() || entry.base_hash.is_none() => {
                bail!("modified file '{}' is missing a hash", entry.path)
            }
            EntryKind::Deleted if entry.base_hash.is_none() => {
                bail!("deleted file '{}' has no base hash", entry.path)
            }
            _ => {}
        }
        if entry.base_included && entry.base_hash.is_none() {
            bail!(
                "file '{}' claims to include its base version but has no base hash",
                entry.path
            );
        }
    }

    // A package cannot contain both "a" and "a/b": one would have to be a file
    // and a folder at the same time. Check every ancestor, not just neighbours.
    let keys: std::collections::BTreeSet<String> = manifest
        .entries
        .iter()
        .map(|e| collision_key(&e.path))
        .collect();
    for key in &keys {
        let mut end = key.len();
        while let Some(pos) = key[..end].rfind('/') {
            if keys.contains(&key[..pos]) {
                bail!(
                    "package contains a file/folder conflict: '{}' and '{}'",
                    &key[..pos],
                    key
                );
            }
            end = pos;
        }
    }
    Ok(())
}

fn merge_text(
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
) -> Option<std::result::Result<String, String>> {
    let base = std::str::from_utf8(base).ok()?;
    let ours = std::str::from_utf8(ours).ok()?;
    let theirs = std::str::from_utf8(theirs).ok()?;

    let crlf = ours.contains("\r\n");
    let norm = |s: &str| s.replace("\r\n", "\n");
    let (base_n, ours_n, theirs_n) = (norm(base), norm(ours), norm(theirs));
    let restore = |s: String| {
        if crlf {
            s.replace('\n', "\r\n")
        } else {
            s
        }
    };

    Some(match merge3(&base_n, &ours_n, &theirs_n) {
        Ok(merged) => Ok(restore(merged)),
        Err(marked) => Err(restore(marked)),
    })
}

#[derive(Debug)]
struct MergeHunk {
    /// Base line range [start, end).
    start: usize,
    end: usize,
    /// Replacement text from this side.
    text: String,
}

/// Group a side's diff into hunks over the base.
fn hunks(base: &str, side: &str) -> Vec<MergeHunk> {
    let diff = similar::TextDiff::from_lines(base, side);
    let mut out = Vec::new();
    let mut current: Option<MergeHunk> = None;
    let mut base_pos = 0usize;
    for change in diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Equal => {
                if let Some(hunk) = current.take() {
                    out.push(hunk);
                }
                base_pos += 1;
            }
            similar::ChangeTag::Delete => {
                let hunk = current.get_or_insert(MergeHunk {
                    start: base_pos,
                    end: base_pos,
                    text: String::new(),
                });
                base_pos += 1;
                hunk.end = base_pos;
            }
            similar::ChangeTag::Insert => {
                let hunk = current.get_or_insert(MergeHunk {
                    start: base_pos,
                    end: base_pos,
                    text: String::new(),
                });
                hunk.text.push_str(change.value());
            }
        }
    }
    if let Some(hunk) = current {
        out.push(hunk);
    }
    out
}

fn push_block(out: &mut String, text: &str) {
    out.push_str(text);
    if !text.is_empty() && !text.ends_with('\n') {
        out.push('\n');
    }
}

fn push_base_lines(out: &mut String, lines: &[&str]) {
    for line in lines {
        out.push_str(line);
    }
    if lines.last().map(|l| !l.ends_with('\n')).unwrap_or(false) {
        out.push('\n');
    }
}

/// What one side turned `base_lines[start..end]` into: its hunks substituted,
/// with the base lines between hunks kept. Comparing (and printing) this
/// rather than just the concatenated hunk texts is what stops two different
/// changes from being silently collapsed into one.
fn region_text(base_lines: &[&str], start: usize, end: usize, side_hunks: &[MergeHunk]) -> String {
    let mut out = String::new();
    let mut pos = start;
    for hunk in side_hunks {
        for line in &base_lines[pos..hunk.start] {
            out.push_str(line);
        }
        out.push_str(&hunk.text);
        pos = hunk.end;
    }
    for line in &base_lines[pos..end] {
        out.push_str(line);
    }
    out
}

/// A diff3-style three-way merge.
///
/// Two changes at the same place are combined only when they are identical;
/// otherwise it is a conflict. Unlike a naive diff merge, it never emits the
/// same insertion twice, and merging an already-merged file is stable.
fn merge3(base: &str, ours: &str, theirs: &str) -> std::result::Result<String, String> {
    let base_lines: Vec<&str> = base.split_inclusive('\n').collect();
    let a = hunks(base, ours);
    let b = hunks(base, theirs);

    let mut out = String::new();
    let mut conflicted = false;
    let mut pos = 0usize;
    let (mut i, mut j) = (0usize, 0usize);

    loop {
        let a_start = a.get(i).map(|h| h.start).unwrap_or(base_lines.len());
        let b_start = b.get(j).map(|h| h.start).unwrap_or(base_lines.len());
        let next = a_start.min(b_start);
        if next > pos {
            for line in &base_lines[pos..next] {
                out.push_str(line);
            }
            pos = next;
        }
        if i >= a.len() && j >= b.len() {
            for line in &base_lines[pos..] {
                out.push_str(line);
            }
            break;
        }

        // Collect every hunk that touches this region from either side.
        let region_start = pos;
        let mut region_end = pos;
        let (a_from, b_from) = (i, j);
        let (mut a_any, mut b_any) = (false, false);
        loop {
            let mut grew = false;
            while i < a.len() && a[i].start <= region_end {
                region_end = region_end.max(a[i].end);
                a_any = true;
                i += 1;
                grew = true;
            }
            while j < b.len() && b[j].start <= region_end {
                region_end = region_end.max(b[j].end);
                b_any = true;
                j += 1;
                grew = true;
            }
            if !grew {
                break;
            }
        }

        if !a_any && !b_any {
            // Defensive: always make progress.
            if pos < base_lines.len() {
                out.push_str(base_lines[pos]);
                pos += 1;
            }
            continue;
        }
        let a_text = region_text(&base_lines, region_start, region_end, &a[a_from..i]);
        let b_text = region_text(&base_lines, region_start, region_end, &b[b_from..j]);
        if a_text == b_text || !b_any {
            out.push_str(&a_text);
        } else if !a_any {
            out.push_str(&b_text);
        } else {
            conflicted = true;
            out.push_str("<<<<<<< ours\n");
            push_block(&mut out, &a_text);
            out.push_str("||||||| base\n");
            push_base_lines(&mut out, &base_lines[region_start..region_end]);
            out.push_str("=======\n");
            push_block(&mut out, &b_text);
            out.push_str(">>>>>>> theirs\n");
        }
        pos = region_end;
    }

    if conflicted {
        Err(out)
    } else {
        Ok(out)
    }
}

fn read_current(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => bail!(
            "refusing to modify the symlink {} (replace it with a real file first)",
            path.display()
        ),
        Ok(meta) if meta.is_file() => {
            if meta.len() > limit {
                bail!(
                    "{} is larger than the {} limit",
                    path.display(),
                    human_bytes(limit)
                );
            }
            // Stream with a hard cap: the file may grow after the stat().
            let mut file = std::fs::File::open(path)
                .with_context(|| format!("could not open {}", path.display()))?;
            let mut bytes = Vec::new();
            file.by_ref()
                .take(limit.saturating_add(1))
                .read_to_end(&mut bytes)
                .with_context(|| format!("could not read {}", path.display()))?;
            if bytes.len() as u64 > limit {
                bail!(
                    "{} is larger than the {} limit",
                    path.display(),
                    human_bytes(limit)
                );
            }
            Ok(Some(bytes))
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("could not inspect {}", path.display())),
    }
}

#[allow(clippy::too_many_arguments)]
fn decide(
    entry: &Entry,
    current: Option<Vec<u8>>,
    current_hash: Option<String>,
    new_bytes: Option<Vec<u8>>,
    package_base: Option<Vec<u8>>,
    store: &Store,
    max_file_size: u64,
    force: bool,
) -> Result<Action> {
    let base_hash = entry.base_hash.as_deref();
    let new_hash = entry.new_hash.as_deref();

    match entry.kind {
        EntryKind::Added => {
            let new = new_bytes.context("added entry is missing its content")?;
            match (&current, &current_hash) {
                (None, _) => Ok(Action::Apply {
                    content: new,
                    mode: entry.mode,
                    how: ApplyHow::Added,
                    base: None,
                }),
                (Some(_), Some(h)) if Some(h.as_str()) == new_hash => Ok(Action::Skip {
                    reason: "already applied".into(),
                }),
                (Some(cur), _) => {
                    if force {
                        Ok(Action::Apply {
                            content: new,
                            mode: entry.mode,
                            how: ApplyHow::Replaced,
                            base: None,
                        })
                    } else {
                        Ok(Action::Conflict(ConflictInfo {
                            path: entry.path.clone(),
                            reason: "the file already exists with different content".into(),
                            ours: Some(cur.clone()),
                            base: None,
                            theirs: Some(new),
                            marked: None,
                        }))
                    }
                }
            }
        }
        EntryKind::Modified => {
            let new = new_bytes.context("modified entry is missing its content")?;
            match (&current, &current_hash) {
                (None, _) => {
                    if force {
                        Ok(Action::Apply {
                            content: new,
                            mode: entry.mode,
                            how: ApplyHow::Replaced,
                            base: None,
                        })
                    } else {
                        Ok(Action::Conflict(ConflictInfo {
                            path: entry.path.clone(),
                            reason: "the developer deleted this file".into(),
                            ours: None,
                            base: None,
                            theirs: Some(new),
                            marked: None,
                        }))
                    }
                }
                (Some(cur), Some(h)) if Some(h.as_str()) == new_hash => Ok(Action::Skip {
                    reason: "already applied".into(),
                }),
                (Some(cur), Some(h)) if Some(h.as_str()) == base_hash => Ok(Action::Apply {
                    content: new,
                    mode: entry.mode,
                    how: ApplyHow::Replaced,
                    // Keep the base around for later packages.
                    base: Some(cur.clone()),
                }),
                (Some(cur), _) => {
                    let base_from_store = package_base.is_none();
                    let base = match package_base {
                        Some(b) => Some(b),
                        None => {
                            let hash = base_hash.context("modified entry has no base hash")?;
                            store.read_limited(hash, max_file_size)?
                        }
                    };
                    let Some(base) = base else {
                        return Ok(if force {
                            Action::Apply {
                                content: new,
                                mode: entry.mode,
                                how: ApplyHow::Replaced,
                                base: None,
                            }
                        } else {
                            Action::Conflict(ConflictInfo {
                                path: entry.path.clone(),
                                reason: "no common base is available; merge this file by hand"
                                    .into(),
                                ours: Some(cur.clone()),
                                base: None,
                                theirs: Some(new),
                                marked: None,
                            })
                        });
                    };
                    if force {
                        return Ok(Action::Apply {
                            content: new,
                            mode: entry.mode,
                            how: ApplyHow::Replaced,
                            // A base that came from the store is already
                            // stored; only package bases need keeping.
                            base: if base_from_store { None } else { Some(base) },
                        });
                    }
                    if entry.binary || is_binary(cur) || is_binary(&base) || is_binary(&new) {
                        return Ok(Action::Conflict(ConflictInfo {
                            path: entry.path.clone(),
                            reason: "both sides changed a binary file".into(),
                            ours: Some(cur.clone()),
                            base: Some(base),
                            theirs: Some(new),
                            marked: None,
                        }));
                    }
                    match merge_text(&base, cur, &new) {
                        Some(Ok(merged)) => {
                            if merged.as_bytes() == cur.as_slice() {
                                Ok(Action::Skip {
                                    reason: "already applied".into(),
                                })
                            } else {
                                Ok(Action::Apply {
                                    content: merged.into_bytes(),
                                    mode: entry.mode,
                                    how: ApplyHow::Merged,
                                    base: if base_from_store { None } else { Some(base) },
                                })
                            }
                        }
                        Some(Err(marked)) => Ok(Action::Conflict(ConflictInfo {
                            path: entry.path.clone(),
                            reason: "both sides changed the same lines".into(),
                            ours: Some(cur.clone()),
                            base: Some(base),
                            theirs: Some(new),
                            marked: Some(marked.into_bytes()),
                        })),
                        None => Ok(Action::Conflict(ConflictInfo {
                            path: entry.path.clone(),
                            reason: "the file is not valid UTF-8 text".into(),
                            ours: Some(cur.clone()),
                            base: Some(base),
                            theirs: Some(new),
                            marked: None,
                        })),
                    }
                }
            }
        }
        EntryKind::Deleted => match (&current, &current_hash) {
            (None, _) => Ok(Action::Skip {
                reason: "already absent".into(),
            }),
            (Some(_), Some(h)) if Some(h.as_str()) == base_hash => Ok(Action::Delete),
            (Some(cur), _) => {
                if force {
                    return Ok(Action::Delete);
                }
                let base = match base_hash {
                    Some(h) => store.read_limited(h, max_file_size)?,
                    None => None,
                };
                Ok(Action::Conflict(ConflictInfo {
                    path: entry.path.clone(),
                    reason: "the developer changed this file after it was deleted".into(),
                    ours: Some(cur.clone()),
                    base,
                    theirs: None,
                    marked: None,
                }))
            }
        },
    }
}

/// Plan and (unless `dry_run`) apply a package.
pub fn merge(opts: &MergeOptions) -> Result<MergeReport> {
    let root = opts
        .into
        .canonicalize()
        .with_context(|| format!("could not open project folder {}", opts.into.display()))?;
    if !root.is_dir() {
        bail!("{} is not a folder", pretty_path(&root));
    }
    if !opts.package.is_file() {
        bail!("package {} does not exist", opts.package.display());
    }

    let _lock = if opts.dry_run {
        None
    } else {
        Some(crate::project::ProjectLock::acquire(&root)?)
    };

    let mut archive = ZipArchive::new(
        File::open(&opts.package)
            .with_context(|| format!("could not open package {}", opts.package.display()))?,
    )
    .with_context(|| format!("{} is not a valid zip package", opts.package.display()))?;
    reject_duplicate_entries(&mut archive)?;
    let manifest = manifest_from_archive(&mut archive)
        .with_context(|| format!("could not read {}", opts.package.display()))?;
    validate_manifest(&manifest)?;

    let mut auto_initialized = false;
    let mut config = load_config(&root)?;
    if config.is_none() && opts.auto_init && !opts.dry_run {
        let proceed = if opts.yes || !std::io::stdin().is_terminal() {
            true
        } else {
            Confirm::new()
                .with_prompt(format!(
                    "{} is not set up yet. Set it up now (baseline + stored versions)?",
                    pretty_path(&root)
                ))
                .default(true)
                .interact()?
        };
        if !proceed {
            bail!(
                "cancelled: run 'patchpouch init' in {} first",
                pretty_path(&root)
            );
        }
        let bar = progress_bar(0, "Setting up this folder", !opts.no_progress);
        let (cfg, created) =
            crate::project::ensure_project(&root, Some(&manifest.project), &opts.scan, Some(&bar))?;
        bar.finish_and_clear();
        auto_initialized = created;
        config = Some(cfg);
        if created {
            println!(
                "Set up {} for PatchPouch (a baseline of the current files was stored).",
                pretty_path(&root)
            );
        }
    }
    if manifest.project.id.is_none() {
        eprintln!(
            "warning: this package has no project id, so it cannot be checked against this folder."
        );
    }
    if config.is_none() && opts.dry_run {
        eprintln!(
            "note: this folder is not set up yet. A real merge sets it up first; \
             this dry run may report extra conflicts."
        );
    }
    if let Some(cfg) = &config {
        if let Some(pkg_id) = &manifest.project.id {
            if &cfg.project_id != pkg_id && !opts.force {
                bail!(
                    "this package belongs to project '{}' ({}), but this folder is '{}' ({}).\n\
                     Use --force if you are sure it is the right project.",
                    shorten(manifest.project.name.as_deref().unwrap_or("?"), 120),
                    shorten(pkg_id, 120),
                    shorten(&cfg.project_name, 120),
                    shorten(&cfg.project_id, 120)
                );
            }
        }
    }

    let store = Store::open(&root);

    let bar = progress_bar(
        manifest.entries.len() as u64,
        "Checking package",
        !opts.no_progress,
    );
    let mut plan: Vec<PlanItem> = Vec::with_capacity(manifest.entries.len());
    let mut total_read: u64 = 0;
    let total_limit = opts.max_total_bytes;

    for entry in &manifest.entries {
        bar.set_message(shorten(&entry.path, 120));
        let new_bytes = if entry.kind != EntryKind::Deleted {
            let name = format!("{FILES_DIR}{}", entry.path);
            let bytes = read_zip_entry(&mut archive, &name, opts.max_file_size)?
                .with_context(|| format!("package is missing '{name}'"))?;
            if bytes.len() as u64 != entry.size {
                bail!("'{}' has the wrong size in the package", entry.path);
            }
            if Some(hash_bytes(&bytes)) != entry.new_hash {
                bail!("'{}' is corrupted (content hash mismatch)", entry.path);
            }
            total_read = total_read.saturating_add(bytes.len() as u64);
            if total_read > total_limit {
                bail!("package is too large to process safely");
            }
            Some(bytes)
        } else {
            None
        };

        let base_too_large = entry.base_included
            && entry
                .base_size
                .map(|size| size > opts.max_file_size)
                .unwrap_or(false);
        if base_too_large {
            eprintln!(
                "note: the base version of '{}' is too large to load; merging it without the base",
                shorten(&entry.path, 120)
            );
        }
        let base_bytes = if entry.base_included && !base_too_large {
            let name = format!("{BASE_DIR}{}", entry.path);
            let bytes = read_zip_entry(&mut archive, &name, opts.max_file_size)?
                .with_context(|| format!("package is missing '{name}'"))?;
            if Some(hash_bytes(&bytes)) != entry.base_hash {
                bail!("'{}' has a corrupted base version", entry.path);
            }
            if let Some(expected) = entry.base_size {
                if bytes.len() as u64 != expected {
                    bail!("'{}' has the wrong base size", entry.path);
                }
            }
            total_read = total_read.saturating_add(bytes.len() as u64);
            if total_read > total_limit {
                bail!(
                    "this package would need more than {} of memory; raise --max-total-size or split it",
                    human_bytes(total_limit)
                );
            }
            Some(bytes)
        } else {
            None
        };

        let target = join_rel(&root, &entry.path)?;
        // An existing ancestor that is not a folder is a clash for this
        // entry only, not a reason to abort the whole merge.
        let mut ancestor_clash: Option<String> = None;
        {
            let parts: Vec<&str> = entry.path.split('/').collect();
            let mut ancestor = root.clone();
            for (idx, part) in parts.iter().enumerate() {
                ancestor.push(part);
                if idx + 1 < parts.len() {
                    match std::fs::symlink_metadata(&ancestor) {
                        Ok(meta) if !meta.is_dir() => {
                            ancestor_clash = Some(format!(
                                "{} exists and is not a folder",
                                pretty_path(&ancestor)
                            ));
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        let clash: Option<String> = match crate::util::check_path_containment(&root, &entry.path) {
            Ok(()) if target.is_dir() => Some(format!(
                "a folder with that name already exists at {}",
                pretty_path(&target)
            )),
            Ok(()) => ancestor_clash,
            Err(err) => ancestor_clash.or_else(|| Some(format!("{err:#}"))),
        };
        if let Some(reason) = clash {
            plan.push(PlanItem {
                entry: entry.clone(),
                action: Action::Conflict(ConflictInfo {
                    path: entry.path.clone(),
                    reason,
                    ours: None,
                    base: base_bytes,
                    theirs: new_bytes,
                    marked: None,
                }),
                expected_current: None,
            });
            bar.inc(1);
            continue;
        }
        let current = read_current(&target, opts.max_file_size)
            .with_context(|| format!("could not read {}", target.display()))?;
        total_read =
            total_read.saturating_add(current.as_ref().map(|c| c.len() as u64).unwrap_or(0));
        if total_read > total_limit {
            bail!(
                "this package would need more than {} of memory; raise --max-total-size or split it",
                human_bytes(total_limit)
            );
        }
        let current_hash = current.as_deref().map(hash_bytes);

        let base_from_package = base_bytes.is_some();
        let action = decide(
            entry,
            current,
            current_hash.clone(),
            new_bytes,
            base_bytes,
            &store,
            opts.max_file_size,
            opts.force,
        )?;
        // Bases loaded from the store are retained for conflict review
        // copies; count them against the memory cap too.
        if !base_from_package {
            if let Action::Conflict(conflict) = &action {
                total_read = total_read
                    .saturating_add(conflict.base.as_ref().map(|b| b.len() as u64).unwrap_or(0));
                if total_read > total_limit {
                    bail!(
                        "this package would need more than {} of memory; raise --max-total-size or split it",
                        human_bytes(total_limit)
                    );
                }
            }
        }
        plan.push(PlanItem {
            entry: entry.clone(),
            action,
            expected_current: current_hash,
        });
        bar.inc(1);
    }
    bar.finish_and_clear();

    let conflicts = plan
        .iter()
        .filter(|i| matches!(i.action, Action::Conflict(_)))
        .count();
    let skipped = plan
        .iter()
        .filter(|i| matches!(i.action, Action::Skip { .. }))
        .count();

    let mut report = MergeReport {
        package_id: manifest.package_id.clone(),
        sender: manifest.sender.clone(),
        message: manifest.message.clone(),
        project_name: manifest.project.name.clone(),
        entries: plan.len(),
        applied: 0,
        skipped,
        conflicts,
        aborted: false,
        dry_run: opts.dry_run,
        test_failed: false,
        review_dir: None,
        journal: None,
        auto_initialized,
        items: plan
            .iter()
            .map(|i| match &i.action {
                Action::Apply { how, .. } => (
                    i.entry.path.clone(),
                    match how {
                        ApplyHow::Added => "add",
                        ApplyHow::Replaced => "replace",
                        ApplyHow::Merged => "merge",
                    }
                    .to_string(),
                    String::new(),
                ),
                Action::Delete => (i.entry.path.clone(), "delete".into(), String::new()),
                Action::Skip { reason } => (i.entry.path.clone(), "skip".into(), reason.clone()),
                Action::Conflict(c) => (i.entry.path.clone(), "conflict".into(), c.reason.clone()),
            })
            .collect(),
    };

    print_report(&manifest, &report);

    if opts.dry_run {
        println!("\nDry run: nothing was changed.");
        return Ok(report);
    }

    if report.conflicts > 0 && opts.on_conflict == ConflictMode::Abort && !opts.force {
        report.aborted = true;
        println!(
            "\nAborted: {} conflict(s). No project files were changed.",
            report.conflicts
        );
        println!("Run with --on-conflict review to apply the clean files and save the conflicts.");
        return Ok(report);
    }

    let applicable = plan
        .iter()
        .filter(|i| matches!(i.action, Action::Apply { .. } | Action::Delete))
        .count();
    if applicable == 0 {
        if opts.on_conflict == ConflictMode::Review {
            if let Some(dir) = write_review(&root, &manifest, &plan)? {
                println!("Conflict copies: {}", pretty_path(&dir));
                report.review_dir = Some(dir);
            }
        }
        println!("\nNothing to apply.");
        return Ok(report);
    }

    if !opts.yes {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to change files without confirmation; re-run with --yes");
        }
        let ok = Confirm::new()
            .with_prompt(format!(
                "Apply {applicable} change(s) to {}",
                pretty_path(&root)
            ))
            .default(true)
            .interact()?;
        if !ok {
            println!("Cancelled.");
            return Ok(report);
        }
    }

    if opts.on_conflict == ConflictMode::Review {
        if let Some(dir) = write_review(&root, &manifest, &plan)? {
            report.review_dir = Some(dir);
        }
    }

    let journal_path = apply_plan(&root, &manifest, &plan, &store, opts)?;
    report.journal = Some(journal_path.clone());

    if let Some(cmd) = &opts.run_test {
        println!("\nRunning test: {cmd}");
        let outcome = run_command(&root, cmd);
        match outcome {
            Ok(true) => println!("Test passed."),
            Ok(false) => {
                report.test_failed = true;
                println!("Test failed. Rolling back...");
                rollback_journal(&root, &journal_path)?;
                bail!("test command failed; all changes were rolled back");
            }
            Err(err) => {
                report.test_failed = true;
                println!("The test command could not run. Rolling back...");
                rollback_journal(&root, &journal_path)?;
                return Err(err.context("test command could not run; all changes were rolled back"));
            }
        }
    }

    report.applied = plan
        .iter()
        .filter(|i| matches!(i.action, Action::Apply { .. } | Action::Delete))
        .count();
    println!(
        "\nDone: {} change(s) applied, {} skipped, {} conflict(s) untouched.",
        report.applied, report.skipped, report.conflicts
    );
    if let Some(dir) = &report.review_dir {
        println!("Conflict copies: {}", pretty_path(dir));
    }
    if let Some(j) = &report.journal {
        println!(
            "Undo any time with: patchpouch undo   (journal: {})",
            pretty_path(j)
        );
    }
    Ok(report)
}

fn print_report(manifest: &PackageManifest, report: &MergeReport) {
    println!(
        "PatchPouch package {}",
        crate::util::shorten(&report.package_id, 120)
    );
    if let Some(sender) = &report.sender {
        println!("  from: {}", crate::util::shorten(sender, 120));
    }
    if let Some(project) = &report.project_name {
        println!("  project: {}", crate::util::shorten(project, 120));
    }
    if let Some(msg) = &report.message {
        println!("  message: {}", crate::util::shorten(msg, 500));
    }
    println!(
        "  {} file(s): {} to apply, {} skipped, {} conflict(s)",
        report.entries,
        report
            .items
            .iter()
            .filter(|(_, s, _)| matches!(s.as_str(), "add" | "replace" | "merge" | "delete"))
            .count(),
        report.skipped,
        report.conflicts
    );
    if !manifest.skipped.is_empty() {
        println!(
            "  note: the sender's tool skipped {} file(s) (size or path issues)",
            manifest.skipped.len()
        );
    }
    println!();

    let mut shown = 0;
    const LIMIT: usize = 80;
    for (path, status, detail) in &report.items {
        let symbol = match status.as_str() {
            "add" => "+",
            "replace" => "~",
            "merge" => "m",
            "delete" => "-",
            "skip" => ".",
            "conflict" => "!",
            _ => "?",
        };
        if status != "conflict" && shown >= LIMIT {
            continue;
        }
        if status != "conflict" {
            shown += 1;
        }
        if detail.is_empty() {
            println!("  {symbol} {}", shorten(path, 200));
        } else {
            println!(
                "  {symbol} {}  ({})",
                shorten(path, 200),
                shorten(detail, 200)
            );
        }
    }
    if report
        .items
        .iter()
        .filter(|(_, s, _)| s != "conflict")
        .count()
        > LIMIT
    {
        println!("  ... and more (only the first {LIMIT} are shown)");
    }
}

fn write_review(
    root: &Path,
    manifest: &PackageManifest,
    plan: &[PlanItem],
) -> Result<Option<PathBuf>> {
    let conflicts: Vec<(&Entry, &ConflictInfo)> = plan
        .iter()
        .filter_map(|item| match &item.action {
            Action::Conflict(c) => Some((&item.entry, c)),
            _ => None,
        })
        .collect();
    if conflicts.is_empty() {
        return Ok(None);
    }
    let safe_id: String = manifest
        .package_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(80)
        .collect();
    let safe_id = if safe_id.is_empty() {
        "package".to_string()
    } else {
        safe_id
    };
    let dir = review_dir(root).join(safe_id);
    std::fs::create_dir_all(&dir)?;
    let dir = dir
        .canonicalize()
        .with_context(|| format!("could not resolve {}", dir.display()))?;
    if !dir.starts_with(root) {
        bail!("refusing to write conflict copies outside the project");
    }
    let mut report = String::new();
    report.push_str(&format!(
        "# Conflicts from package {}\n\n",
        crate::util::shorten(&manifest.package_id, 120)
    ));
    if let Some(sender) = &manifest.sender {
        report.push_str(&format!(
            "Sender: {}\n\n",
            crate::util::shorten(sender, 120)
        ));
    }
    report.push_str(
        "`.ours` is your current file, `.theirs` is the incoming one, `.base` is the version\n\
         both sides started from, and `.merged` contains conflict markers when a merge was attempted.\n\n",
    );

    for (entry, conflict) in conflicts {
        report.push_str(&format!(
            "## {}\n\n- reason: {}\n",
            crate::util::shorten(&entry.path, 300),
            crate::util::shorten(&conflict.reason, 300)
        ));
        let write_part = |suffix: &str, bytes: Option<&Vec<u8>>| -> Result<Option<String>> {
            let Some(bytes) = bytes else { return Ok(None) };
            let rel = format!("{}{}", entry.path, suffix);
            crate::util::check_path_containment(&dir, &rel)?;
            let target = join_rel(&dir, &rel)?;
            atomic_write(&target, bytes)?;
            Ok(Some(crate::util::sanitize_text(&rel)))
        };
        for (suffix, bytes) in [
            (".ours", conflict.ours.as_ref()),
            (".base", conflict.base.as_ref()),
            (".theirs", conflict.theirs.as_ref()),
            (".merged", conflict.marked.as_ref()),
        ] {
            if let Some(rel) = write_part(suffix, bytes)? {
                report.push_str(&format!("- `{rel}`\n"));
            }
        }
        report.push('\n');
    }
    atomic_write(&dir.join("REPORT.md"), report.as_bytes())?;
    Ok(Some(dir))
}

fn apply_plan(
    root: &Path,
    manifest: &PackageManifest,
    plan: &[PlanItem],
    store: &Store,
    opts: &MergeOptions,
) -> Result<PathBuf> {
    let journal_id = format!("{}-{}", timestamp_compact(), short_id());
    let mut actions: Vec<JournalAction> = Vec::new();

    // Back up every existing file first, so a crash can always be undone.
    for item in plan {
        let is_change = matches!(item.action, Action::Apply { .. } | Action::Delete);
        if !is_change {
            continue;
        }
        let target = join_rel(root, &item.entry.path)?;
        crate::util::check_path_containment(root, &item.entry.path)?;
        let now = read_current(&target, opts.max_file_size)?;
        let now_hash = now.as_deref().map(hash_bytes);
        if now_hash != item.expected_current {
            bail!(
                "'{}' changed on disk while the merge was being prepared. Nothing was written; re-run the merge.",
                item.entry.path
            );
        }
        let result_hash = match &item.action {
            Action::Apply { content, .. } => Some(hash_bytes(content)),
            _ => None,
        };
        let is_delete = matches!(item.action, Action::Delete);
        if !target.is_file() {
            if is_delete {
                // Nothing to delete; do not put it in the journal.
                continue;
            }
            actions.push(JournalAction {
                path: item.entry.path.clone(),
                kind: JournalActionKind::Created,
                backup: None,
                result_hash,
            });
            continue;
        }
        {
            let backup_rel = format!("{journal_id}/{}", item.entry.path);
            let backup_abs = backups_dir(root).join(&backup_rel);
            atomic_copy(&target, &backup_abs)?;
            actions.push(JournalAction {
                path: item.entry.path.clone(),
                kind: if is_delete {
                    JournalActionKind::Deleted
                } else {
                    JournalActionKind::Replaced
                },
                backup: Some(backup_rel),
                result_hash,
            });
        }
    }

    let mut journal = Journal {
        schema: SCHEMA,
        id: journal_id.clone(),
        package_id: manifest.package_id.clone(),
        created_at: Utc::now(),
        actions,
        undone: false,
    };
    let journal_path = journal_dir(root).join(format!("{journal_id}.json"));
    save_journal(root, &journal)?;

    let apply_result: Result<()> = (|| {
        for item in plan {
            match &item.action {
                Action::Apply {
                    content,
                    mode,
                    base,
                    ..
                } => {
                    let target = join_rel(root, &item.entry.path)?;
                    crate::util::check_path_containment(root, &item.entry.path)?;
                    let existing_mode = match std::fs::metadata(&target) {
                        Ok(meta) => crate::util::file_mode(&meta),
                        Err(_) => None,
                    };
                    atomic_write(&target, content)?;
                    // A package made on Windows has no mode; keep the file's
                    // old permissions, or use a sane default for new files.
                    set_mode(&target, mode.or(existing_mode).or(Some(0o644)))?;
                    store.put_bytes(content)?;
                    if let Some(base) = base {
                        store.put_bytes(base)?;
                    }
                }
                Action::Delete => {
                    let target = join_rel(root, &item.entry.path)?;
                    crate::util::check_path_containment(root, &item.entry.path)?;
                    if target.is_file() {
                        std::fs::remove_file(&target)
                            .with_context(|| format!("could not delete {}", target.display()))?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    })();

    if let Err(err) = apply_result {
        eprintln!("error while applying: {err:#}\nrolling back...");
        if let Err(rollback) = restore_journal_impl(root, &mut journal, false) {
            eprintln!("warning: the rollback also failed: {rollback:#}");
            eprintln!("the journal was kept at {}", pretty_path(&journal_path));
        }
        return Err(err);
    }

    Ok(journal_path)
}

fn is_valid_journal_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn save_journal(root: &Path, journal: &Journal) -> Result<()> {
    if !is_valid_journal_id(&journal.id) {
        bail!("invalid journal id '{}'", journal.id);
    }
    let path = journal_dir(root).join(format!("{}.json", journal.id));
    atomic_write(&path, &serde_json::to_vec_pretty(journal)?)
}

fn latest_journal(root: &Path) -> Result<Option<(PathBuf, Journal)>> {
    let dir = journal_dir(root);
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut best: Option<(PathBuf, Journal)> = None;
    for entry in
        std::fs::read_dir(&dir).with_context(|| format!("could not list {}", pretty_path(&dir)))?
    {
        let entry = entry.with_context(|| format!("could not list {}", pretty_path(&dir)))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = std::fs::read_to_string(&path).with_context(|| {
            format!(
                "journal {} could not be read; refusing to guess which merge to undo \
                 (inspect or delete that file in .patchpouch/journal)",
                pretty_path(&path)
            )
        })?;
        let journal = serde_json::from_str::<Journal>(&text).with_context(|| {
            format!(
                "journal {} is corrupt; refusing to guess which merge to undo \
                 (inspect or delete that file in .patchpouch/journal)",
                pretty_path(&path)
            )
        })?;
        if journal.undone {
            continue;
        }
        if journal.schema > SCHEMA {
            bail!(
                "journal {} was written by a newer PatchPouch (schema {}); \
                 refusing to undo an older merge out of order",
                pretty_path(&path),
                journal.schema
            );
        }
        if !is_valid_journal_id(&journal.id)
            || path.file_stem().and_then(|s| s.to_str()) != Some(journal.id.as_str())
        {
            bail!(
                "journal {} has an invalid or mismatched id; refusing to guess which merge to undo \
                 (inspect or delete that file in .patchpouch/journal)",
                pretty_path(&path)
            );
        }
        let newer = best
            .as_ref()
            .map(|(_, b)| journal.created_at > b.created_at)
            .unwrap_or(true);
        if newer {
            best = Some((path, journal));
        }
    }
    Ok(best)
}

/// Restore every action in a journal, newest action first, and mark it undone.
pub fn restore_journal(root: &Path, journal: &mut Journal) -> Result<()> {
    restore_journal_impl(root, journal, true)
}

fn restore_journal_impl(root: &Path, journal: &mut Journal, strict: bool) -> Result<()> {
    if !is_valid_journal_id(&journal.id) {
        bail!("invalid journal id '{}'", journal.id);
    }
    for action in journal.actions.iter().rev() {
        let target = join_rel(root, &action.path)?;
        crate::util::check_path_containment(root, &action.path)?;
        match action.kind {
            JournalActionKind::Created => {
                match std::fs::symlink_metadata(&target) {
                    Ok(meta) if meta.is_file() => {
                        if strict {
                            if action.result_hash.is_none() {
                                bail!(
                                    "journal entry for {} has no recorded result hash; \
                                     refusing to remove it blindly",
                                    action.path
                                );
                            }
                            verify_result_hash(&target, action)?;
                        }
                        std::fs::remove_file(&target)?;
                    }
                    Ok(_) => {
                        if strict {
                            bail!(
                                "{} exists but is not a regular file; move it away before undoing",
                                action.path
                            );
                        }
                    }
                    Err(_) => {}
                }
                prune_empty_parents(root, target.parent());
            }
            JournalActionKind::Replaced => {
                if strict {
                    match std::fs::symlink_metadata(&target) {
                        Ok(meta) if meta.is_file() => {
                            // Already restored by a previous, partially
                            // failed undo attempt: nothing left to do.
                            if already_restored(root, action, &target) {
                                continue;
                            }
                            if action.result_hash.is_none() {
                                bail!(
                                    "journal entry for {} has no recorded result hash; \
                                     refusing to overwrite it blindly",
                                    action.path
                                );
                            }
                            verify_result_hash(&target, action)?;
                        }
                        Ok(_) => bail!(
                            "{} is not a regular file any more; move it away before undoing",
                            action.path
                        ),
                        Err(_) => {
                            bail!("{} is missing; cannot undo that change safely", action.path)
                        }
                    }
                }
                restore_backup(root, action, &target)?;
            }
            JournalActionKind::Deleted => {
                if strict {
                    match std::fs::symlink_metadata(&target) {
                        Ok(meta) if meta.is_file() && already_restored(root, action, &target) => {
                            continue;
                        }
                        Ok(_) => bail!("{} exists again; move it away before undoing", action.path),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => {
                            return Err(err)
                                .with_context(|| format!("could not inspect {}", target.display()))
                        }
                    }
                }
                restore_backup(root, action, &target)?;
            }
        }
    }
    journal.undone = true;
    save_journal(root, journal)?;
    Ok(())
}

fn backup_path(root: &Path, action: &JournalAction) -> Result<PathBuf> {
    let backup_rel = action
        .backup
        .as_ref()
        .with_context(|| format!("journal entry for {} has no backup", action.path))?;
    validate_rel_path(backup_rel)?;
    Ok(backups_dir(root).join(backup_rel))
}

/// True when the target already holds the backed-up (pre-merge) content,
/// i.e. this action was already restored by an earlier undo attempt.
fn already_restored(root: &Path, action: &JournalAction, target: &Path) -> bool {
    let (Ok(backup), Ok(current_hash)) =
        (backup_path(root, action), crate::util::hash_path(target))
    else {
        return false;
    };
    backup.is_file()
        && crate::util::hash_path(&backup)
            .map(|backup_hash| backup_hash == current_hash)
            .unwrap_or(false)
}

fn restore_backup(root: &Path, action: &JournalAction, target: &Path) -> Result<()> {
    let backup_rel = action
        .backup
        .as_deref()
        .with_context(|| format!("journal entry for {} has no backup", action.path))?;
    let backup = backup_path(root, action)?;
    if !backup.is_file() {
        bail!("backup {} is missing", backup.display());
    }
    crate::util::check_path_containment(&backups_dir(root), backup_rel)?;
    atomic_copy(&backup, target)?;
    Ok(())
}

fn verify_result_hash(target: &Path, action: &JournalAction) -> Result<()> {
    if let Some(expected) = &action.result_hash {
        let actual = crate::util::hash_path(target)
            .with_context(|| format!("could not read {}", target.display()))?;
        if &actual != expected {
            bail!(
                "{} changed after the merge; move it away (or back it up) before undoing",
                action.path
            );
        }
    }
    Ok(())
}

fn prune_empty_parents(root: &Path, start: Option<&Path>) {
    let mut current = start.map(|p| p.to_path_buf());
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        match std::fs::read_dir(&dir) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    break;
                }
                if std::fs::remove_dir(&dir).is_err() {
                    break;
                }
                current = dir.parent().map(|p| p.to_path_buf());
            }
            Err(_) => break,
        }
    }
}

fn rollback_journal(root: &Path, journal_path: &Path) -> Result<()> {
    let text = std::fs::read_to_string(journal_path)
        .with_context(|| format!("could not read {}", pretty_path(journal_path)))?;
    let mut journal: Journal = serde_json::from_str(&text)
        .with_context(|| format!("{} is not a valid journal", pretty_path(journal_path)))?;
    restore_journal_impl(root, &mut journal, false)
}

/// Undo the most recent merge. Returns the journal id when something was undone.
pub fn undo_last(root: &Path) -> Result<Option<String>> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not open {}", pretty_path(root)))?;
    if !crate::project::meta_dir(&root).is_dir() {
        return Ok(None);
    }
    let _lock = crate::project::ProjectLock::acquire(&root)?;
    match latest_journal(&root)? {
        Some((_, mut journal)) => {
            let id = journal.id.clone();
            restore_journal(&root, &mut journal)?;
            Ok(Some(id))
        }
        None => Ok(None),
    }
}

fn resolve_program(program: &str) -> Result<PathBuf> {
    let direct = Path::new(program);
    if direct.is_absolute() || direct.components().count() > 1 {
        let candidate = if direct.is_absolute() {
            direct.to_path_buf()
        } else {
            std::env::current_dir()?.join(direct)
        };
        return candidate
            .canonicalize()
            .with_context(|| format!("could not find '{program}'"));
    }

    let path = std::env::var_os("PATH").unwrap_or_default();
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .split(';')
            .filter(|ext| !ext.is_empty())
            .map(|ext| ext.to_string())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        for ext in &extensions {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return candidate
                    .canonicalize()
                    .with_context(|| format!("could not resolve '{}'", candidate.display()));
            }
        }
    }
    bail!("could not find '{program}' in PATH")
}

fn run_command(root: &Path, cmd: &str) -> Result<bool> {
    // Run the program directly instead of through a shell: no command
    // injection, and the arguments are exactly what the user typed.
    let mut parts = shell_words::split(cmd)
        .with_context(|| format!("could not parse the test command '{cmd}'"))?;
    if parts.is_empty() {
        bail!("the test command is empty");
    }
    let program = resolve_program(&parts.remove(0))?;
    if program.starts_with(root) {
        bail!(
            "refusing to run '{}': the program lives inside the project folder",
            program.display()
        );
    }
    let status = Command::new(&program)
        .args(&parts)
        .current_dir(root)
        .status()
        .with_context(|| format!("could not run '{}'", program.display()))?;
    Ok(status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_way_merge_clean() -> Result<()> {
        let base = b"a\nb\nc\nd\ne\n";
        let ours = b"a\nB\nc\nd\ne\n";
        let theirs = b"a\nb\nc\nd\nE\n";
        let merged = merge_text(base, ours, theirs)
            .context("inputs should be text")?
            .map_err(|m| anyhow::anyhow!("unexpected conflict:\n{m}"))?;
        assert_eq!(merged, "a\nB\nc\nd\nE\n");
        Ok(())
    }

    #[test]
    fn three_way_merge_conflict() -> Result<()> {
        let base = b"a\nb\nc\n";
        let ours = b"a\nX\nc\n";
        let theirs = b"a\nY\nc\n";
        let marked = merge_text(base, ours, theirs)
            .context("inputs should be text")?
            .err()
            .context("expected a conflict")?;
        assert!(marked.contains("<<<<<<<"));
        Ok(())
    }

    #[test]
    fn identical_insertions_are_not_duplicated() -> Result<()> {
        let base = b"a\nb\n";
        let ours = b"a\nX\nb\n";
        let theirs = b"a\nX\nb\n";
        let merged = merge_text(base, ours, theirs)
            .context("inputs should be text")?
            .map_err(|m| anyhow::anyhow!("unexpected conflict:\n{m}"))?;
        assert_eq!(merged, "a\nX\nb\n");
        Ok(())
    }

    #[test]
    fn different_insertions_at_the_same_line_conflict() -> Result<()> {
        let base = b"a\nb\n";
        let ours = b"a\nO\nT\nb\n";
        let theirs = b"a\nO\nb\n";
        let marked = merge_text(base, ours, theirs)
            .context("inputs should be text")?
            .err()
            .context("expected a conflict")?;
        assert!(marked.contains("<<<<<<<"));
        Ok(())
    }

    #[test]
    fn merging_an_already_merged_result_is_stable() -> Result<()> {
        let base = "1\n2\n3\n4\n5\n";
        let ours = "1\nTWO\n3\n4\n5\n";
        let theirs = "1\n2\n3\n4\nFIVE\n";
        let first =
            merge3(base, ours, theirs).map_err(|m| anyhow::anyhow!("unexpected conflict:\n{m}"))?;
        let second = merge3(base, &first, theirs)
            .map_err(|m| anyhow::anyhow!("re-merge conflicted:\n{m}"))?;
        assert_eq!(first, second);
        Ok(())
    }

    #[test]
    fn crlf_is_preserved() -> Result<()> {
        let base = b"a\r\nb\r\nc\r\nd\r\ne\r\n";
        let ours = b"a\r\nB\r\nc\r\nd\r\ne\r\n";
        let theirs = b"a\r\nb\r\nc\r\nd\r\nE\r\n";
        let merged = merge_text(base, ours, theirs)
            .context("inputs should be text")?
            .map_err(|m| anyhow::anyhow!("unexpected conflict:\n{m}"))?;
        assert_eq!(merged, "a\r\nB\r\nc\r\nd\r\nE\r\n");
        Ok(())
    }

    #[test]
    fn adjacent_different_replacements_do_not_collapse() -> Result<()> {
        // Both sides replace a different (adjacent) line with the same text.
        // Taking only the hunk texts would collapse them to one line.
        let base = b"a\nb\n";
        let ours = b"Z\nb\n";
        let theirs = b"a\nZ\n";
        let marked = merge_text(base, ours, theirs)
            .context("inputs should be text")?
            .err()
            .context("expected a conflict, not a silent collapse")?;
        assert!(marked.contains("<<<<<<<"));
        Ok(())
    }

    #[test]
    fn conflict_sections_keep_unchanged_lines_between_hunks() -> Result<()> {
        let base = "1\n2\n3\n4\n5\n";
        let ours = "1\nTWO\n3\nFOUR\n5\n";
        let theirs = "1\n2\nTHREE\n4\n5\n";
        let marked = merge3(base, ours, theirs)
            .err()
            .context("expected a conflict")?;
        assert!(
            marked.contains("TWO\n3\nFOUR\n"),
            "ours section must keep the unchanged line between its hunks:\n{marked}"
        );
        assert!(marked.contains("2\nTHREE\n4\n"), "{marked}");
        Ok(())
    }

    #[test]
    fn empty_base_merges() -> Result<()> {
        let merged =
            merge3("", "x\n", "x\n").map_err(|m| anyhow::anyhow!("unexpected conflict:\n{m}"))?;
        assert_eq!(merged, "x\n");
        let marked = merge3("", "x\n", "y\n")
            .err()
            .context("expected conflict")?;
        assert!(marked.contains("<<<<<<<"));
        Ok(())
    }
}
