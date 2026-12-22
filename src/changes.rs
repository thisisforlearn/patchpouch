//! Compare a scanned folder against a baseline manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::model::{EntryKind, FileStamp};

#[derive(Debug, Clone)]
pub struct Change {
    pub path: String,
    pub kind: EntryKind,
    pub old: Option<FileStamp>,
    pub new: Option<FileStamp>,
}

/// Returns changes sorted by path. A file with the same hash is unchanged.
pub fn diff_files(
    current: &BTreeMap<String, FileStamp>,
    baseline: &BTreeMap<String, FileStamp>,
) -> Vec<Change> {
    let mut keys: BTreeSet<&String> = BTreeSet::new();
    keys.extend(current.keys());
    keys.extend(baseline.keys());

    let mut out = Vec::new();
    for key in keys {
        let old = baseline.get(key);
        let new = current.get(key);
        match (old, new) {
            (Some(o), Some(n)) if o.hash == n.hash => {}
            (Some(o), Some(n)) => out.push(Change {
                path: key.clone(),
                kind: EntryKind::Modified,
                old: Some(o.clone()),
                new: Some(n.clone()),
            }),
            (None, Some(n)) => out.push(Change {
                path: key.clone(),
                kind: EntryKind::Added,
                old: None,
                new: Some(n.clone()),
            }),
            (Some(o), None) => out.push(Change {
                path: key.clone(),
                kind: EntryKind::Deleted,
                old: Some(o.clone()),
                new: None,
            }),
            (None, None) => {}
        }
    }
    out
}

/// A baseline entry missing from the scan is only a deletion when the file is
/// really gone. Files that are ignored, too large or unreadable must never be
/// reported (or sent) as deletions, or a merge would delete them.
pub fn drop_false_deletions(root: &Path, changes: Vec<Change>) -> (Vec<Change>, Vec<String>) {
    let mut kept = Vec::with_capacity(changes.len());
    let mut left_alone = Vec::new();
    for change in changes {
        if change.kind == EntryKind::Deleted {
            let really_gone = match crate::util::join_rel(root, &change.path) {
                Ok(path) => match std::fs::symlink_metadata(&path) {
                    // Something is still there (file, directory, symlink, even
                    // a broken link): never treat it as a deletion.
                    Ok(_) => false,
                    // Genuinely absent, or a parent is a file so the path
                    // cannot exist.
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        true
                    }
                    // Permission denied, I/O error, ...: the file may well
                    // still be there. Do not guess that it was deleted.
                    Err(_) => false,
                },
                // The path cannot even be represented here (for example a name
                // from another OS): do not guess that it was deleted.
                Err(_) => false,
            };
            if !really_gone {
                left_alone.push(change.path);
                continue;
            }
        }
        kept.push(change);
    }
    (kept, left_alone)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(hash: &str, size: u64) -> FileStamp {
        FileStamp {
            hash: hash.into(),
            size,
            mode: None,
        }
    }

    #[test]
    fn classifies_all_three_kinds() {
        let mut base = BTreeMap::new();
        base.insert("same.txt".to_string(), stamp("aa", 1));
        base.insert("gone.txt".to_string(), stamp("bb", 1));
        base.insert("edit.txt".to_string(), stamp("cc", 1));

        let mut cur = BTreeMap::new();
        cur.insert("same.txt".to_string(), stamp("aa", 1));
        cur.insert("edit.txt".to_string(), stamp("dd", 2));
        cur.insert("new.txt".to_string(), stamp("ee", 3));

        let changes = diff_files(&cur, &base);
        let kinds: Vec<_> = changes.iter().map(|c| (c.path.as_str(), c.kind)).collect();
        assert_eq!(
            kinds,
            vec![
                ("edit.txt", EntryKind::Modified),
                ("gone.txt", EntryKind::Deleted),
                ("new.txt", EntryKind::Added),
            ]
        );
    }
}
