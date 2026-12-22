//! Content-addressed blob store (`.patchpouch/store/<ab>/<rest>`).
//!
//! Keeping every version the developer has ever seen lets a later package be
//! merged in 3-way even when the contributor's base is old. Blobs are named by
//! their BLAKE3 hash and verified on read.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::model::META_DIR;
use crate::util::{atomic_copy, atomic_write, hash_bytes, is_valid_hash};

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open(project_root: &Path) -> Self {
        Self {
            root: project_root.join(META_DIR).join("store"),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_path(&self, hash: &str) -> Result<PathBuf> {
        if !is_valid_hash(hash) {
            bail!("invalid content hash '{hash}'");
        }
        Ok(self.root.join(&hash[..2]).join(&hash[2..]))
    }

    pub fn contains(&self, hash: &str) -> bool {
        self.blob_path(hash).map(|p| p.is_file()).unwrap_or(false)
    }

    /// Returns the blob bytes, or `None` when it was never stored.
    pub fn read(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        let path = self.blob_path(hash)?;
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = fs::read(&path)
            .with_context(|| format!("could not read stored blob {}", path.display()))?;
        let actual = hash_bytes(&bytes);
        if actual != hash {
            bail!(
                "stored blob {} is corrupted (expected {}, got {})",
                path.display(),
                hash,
                actual
            );
        }
        Ok(Some(bytes))
    }

    /// Like `read`, but treats a blob larger than `limit` as unavailable
    /// instead of loading it into memory.
    pub fn read_limited(&self, hash: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let path = self.blob_path(hash)?;
        if !path.is_file() {
            return Ok(None);
        }
        if std::fs::metadata(&path)?.len() > limit {
            return Ok(None);
        }
        let mut file = fs::File::open(&path)
            .with_context(|| format!("could not read stored blob {}", path.display()))?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Ok(None);
        }
        let actual = hash_bytes(&bytes);
        if actual != hash {
            bail!(
                "stored blob {} is corrupted (expected {}, got {})",
                path.display(),
                hash,
                actual
            );
        }
        Ok(Some(bytes))
    }

    pub fn put_bytes(&self, bytes: &[u8]) -> Result<String> {
        let hash = hash_bytes(bytes);
        let path = self.blob_path(&hash)?;
        if !path.is_file() {
            atomic_write(&path, bytes)?;
        }
        Ok(hash)
    }

    /// Copy a project file into the store under its already-computed hash.
    pub fn put_path(&self, path: &Path, expected_hash: &str) -> Result<bool> {
        let dest = self.blob_path(expected_hash)?;
        if dest.is_file() {
            return Ok(false);
        }
        atomic_copy(path, &dest).with_context(|| format!("could not store {}", path.display()))?;
        let actual = crate::util::hash_path(&dest)
            .with_context(|| format!("could not verify stored blob {}", dest.display()))?;
        if actual != expected_hash {
            if let Err(err) = fs::remove_file(&dest) {
                eprintln!("warning: could not remove {}: {err}", dest.display());
            }
            bail!(
                "{} changed while it was being stored; please run the command again",
                path.display()
            );
        }
        Ok(true)
    }

    pub fn blob_count(&self) -> usize {
        let mut count = 0;
        if let Ok(buckets) = fs::read_dir(&self.root) {
            for bucket in buckets.flatten() {
                if bucket.path().is_dir() {
                    if let Ok(entries) = fs::read_dir(bucket.path()) {
                        count += entries.flatten().filter(|e| e.path().is_file()).count();
                    }
                }
            }
        }
        count
    }

    /// Remove blobs not referenced by `keep`, older than `max_age`.
    pub fn gc(
        &self,
        keep: &std::collections::HashSet<String>,
        max_age: std::time::Duration,
    ) -> Result<usize> {
        let mut removed = 0;
        if !self.root.exists() {
            return Ok(0);
        }
        for bucket in fs::read_dir(&self.root)?.flatten() {
            if !bucket.path().is_dir() {
                continue;
            }
            let bucket_name = bucket.file_name().to_string_lossy().to_string();
            for entry in fs::read_dir(bucket.path())?.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let hash = format!("{bucket_name}{name}");
                if keep.contains(&hash) {
                    continue;
                }
                let meta = entry.metadata()?;
                let age = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .unwrap_or_default();
                if age >= max_age {
                    fs::remove_file(entry.path())?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}
