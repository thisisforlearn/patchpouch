//! Project scanning: walk a folder with sane ignores, then hash files in
//! parallel. The same walker powers pack, status, snapshot and init.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ignore::WalkBuilder;
use indicatif::ProgressBar;
use rayon::prelude::*;

use crate::util::{file_mode, hash_path, rel_to_slash};

pub const DEFAULT_MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

/// Folders that are almost never source code and would only bloat a package.
const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".patchpouch",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".idea",
    ".vscode",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".gradle",
    ".terraform",
    "coverage",
    "vendor",
];

/// Junk files by exact name or suffix.
const IGNORED_FILES: &[&str] = &[".DS_Store", "Thumbs.db", "desktop.ini", "ehthumbs.db"];

const IGNORED_SUFFIXES: &[&str] = &[
    ".pyc",
    ".pyo",
    ".tmp",
    ".swp",
    ".swo",
    ".patchpouch.zip",
    ".patchpouch.7z",
];

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub max_file_size: u64,
    /// Also walk files hidden by `.gitignore` and the default junk filters.
    pub include_ignored: bool,
    /// Exact paths that must never be scanned (for example a package being
    /// written into the project by a previous run).
    pub exclude: Vec<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            include_ignored: false,
            exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScannedFile {
    /// `/`-separated path relative to the project root.
    pub rel: String,
    pub abs: PathBuf,
    pub size: u64,
    pub mode: Option<u32>,
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct SkippedFile {
    pub path: String,
    pub size: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub files: Vec<ScannedFile>,
    pub skipped: Vec<SkippedFile>,
}

impl ScanResult {
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

fn is_ignored_name(name: &str, is_dir: bool) -> bool {
    if is_dir {
        return IGNORED_DIRS.iter().any(|d| name.eq_ignore_ascii_case(d));
    }
    if IGNORED_FILES.iter().any(|f| name.eq_ignore_ascii_case(f)) {
        return true;
    }
    IGNORED_SUFFIXES
        .iter()
        .any(|suffix| name.to_ascii_lowercase().ends_with(suffix))
}

/// Walk `root` and hash every file that survives the ignore rules.
pub fn scan_and_hash(
    root: &Path,
    opts: &ScanOptions,
    bar: Option<&ProgressBar>,
) -> Result<ScanResult> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not open project folder {}", root.display()))?;
    if !root.is_dir() {
        anyhow::bail!("{} is not a folder", root.display());
    }

    let mut builder = WalkBuilder::new(&root);
    let include_all = opts.include_ignored;
    let excludes = opts.exclude.clone();
    builder
        .hidden(false)
        .follow_links(false)
        .parents(false)
        .ignore(true)
        .git_ignore(!opts.include_ignored)
        .git_global(!opts.include_ignored)
        .git_exclude(!opts.include_ignored)
        // Apply .gitignore rules even when the folder is not a git repo.
        .require_git(false)
        .add_custom_ignore_filename(".patchpouchignore")
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                return false;
            }
            // Metadata must never be packed, even with --include-ignored.
            if name.eq_ignore_ascii_case(crate::model::META_DIR) {
                return false;
            }
            if excludes
                .iter()
                .any(|p| crate::util::same_path(entry.path(), p))
            {
                return false;
            }
            if include_all {
                return true;
            }
            !is_ignored_name(&name, is_dir)
        });

    let mut candidates: Vec<(String, PathBuf, u64, Option<u32>)> = Vec::new();
    let mut skipped = Vec::new();

    for result in builder.build() {
        let entry = match result {
            Ok(e) => e,
            Err(err) => {
                eprintln!("warning: skipped an unreadable entry: {err}");
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = entry.path();
        let rel = match rel_to_slash(&root, path) {
            Ok(r) => r,
            Err(err) => {
                skipped.push(SkippedFile {
                    path: path.display().to_string(),
                    size: 0,
                    reason: format!("unsupported path: {err}"),
                });
                continue;
            }
        };
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                skipped.push(SkippedFile {
                    path: rel,
                    size: 0,
                    reason: format!("could not read metadata: {err}"),
                });
                continue;
            }
        };
        let size = meta.len();
        if size > opts.max_file_size {
            skipped.push(SkippedFile {
                path: rel,
                size,
                reason: format!(
                    "larger than the {} limit",
                    crate::util::human_bytes(opts.max_file_size)
                ),
            });
            continue;
        }
        candidates.push((rel, path.to_path_buf(), size, file_mode(&meta)));
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(bar) = bar {
        bar.set_length(candidates.len() as u64);
    }

    let hashed: Vec<(String, Result<ScannedFile>)> = candidates
        .into_par_iter()
        .map(|(rel, abs, size, mode)| {
            let result = (|| -> Result<ScannedFile> {
                let hash =
                    hash_path(&abs).with_context(|| format!("could not read {}", abs.display()))?;
                Ok(ScannedFile {
                    rel: rel.clone(),
                    abs,
                    size,
                    mode,
                    hash,
                })
            })();
            if let Some(bar) = bar {
                bar.inc(1);
            }
            (rel, result)
        })
        .collect();

    let mut files = Vec::with_capacity(hashed.len());
    for (rel, item) in hashed {
        match item {
            Ok(f) => files.push(f),
            Err(err) => {
                skipped.push(SkippedFile {
                    path: rel,
                    size: 0,
                    reason: format!("{err:#}"),
                });
            }
        }
    }

    Ok(ScanResult { files, skipped })
}
