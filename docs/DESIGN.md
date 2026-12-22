# PatchPouch design

This document explains how PatchPouch works, what it guarantees, and where the
limits are. It is meant for someone maintaining or auditing the code.

## Goals

1. Someone with no git knowledge can edit a project folder and send the changes
   back as a single archive.
2. The developer's project is never damaged by a package. Anything ambiguous is
   reported, not guessed.
3. The package is small: only changed files, compressed, with no repository
   history.
4. One executable with no runtime, on Windows, macOS and Linux.
5. Every merge is reversible.

Non-goals: replacing git for teams, hosting history, or resolving semantic code
conflicts. PatchPouch is a hand-off tool between a contributor and a developer.

## Roles and state

- **Developer**: owns the canonical project. Applies packages.
- **Contributor**: edits a copy. Builds packages.

Per project, PatchPouch keeps a `.patchpouch/` folder:

```
.patchpouch/
  config.json        project id, name, this peer's id/name, role
  baseline.json      the shared snapshot: path -> {hash, size, mode}
  store/ab/cdef...   content-addressed file versions (BLAKE3 hash names)
  backups/<journal>/ copies of files touched by a merge
  journal/*.json     undo records
  review/<package>/  conflict copies (.ours, .base, .theirs, .merged)
```

`baseline.json` means "the version both sides started from". A contributor diffs
their folder against it. The developer uses it to understand a package. The
`store` lets the developer reconstruct an old base long after the contributor's
copy moved on. Metadata is always excluded from packages.

## The package

A package is a normal ZIP:

```
manifest.json
HOW-TO-SEND.txt
files/<path>          new content of added/modified files
base/<path>           base content of modified files (optional)
```

`manifest.json` (schema 1) contains:

- tool name/version, package id, creation time, sender name, optional message;
- project id/name;
- stats (entry count, new bytes, base bytes, deletions);
- `skipped` entries (files the sender's scanner ignored, with reasons);
- one entry per change:
  `path`, `kind` (`added`/`modified`/`deleted`), `base_hash`, `new_hash`,
  `size`, `base_size`, `base_included`, `mode`, `binary`.

All hashes are BLAKE3, lowercase hex. Paths are UTF-8, `/`-separated and
relative. The archive's own names are never trusted for extraction: the
manifest drives everything, and each path is validated.

## Packing

1. Load config and baseline.
2. Walk the project (`ignore` crate) and hash every file in parallel with
   rayon + BLAKE3.
3. Diff the result against the baseline:
   - same hash: unchanged, skip;
   - only on disk: added;
   - only in baseline: deleted;
   - different hash: modified.
4. For each modified file, include the base content if it is in the local
   store and within the size limit.
5. Write the manifest, the changed files and the base files with deflate level 9.

The result is proportional to the size of the changes, not the project. The
scan itself still reads every file (there is no change index yet), so time is
linear in the project size even when the package is tiny. The default ignores
(`node_modules`, `target`, caches, ...), `.gitignore` (also when the folder is
not a git repo) and `.patchpouchignore` keep junk out.

## Merging

`merge` computes a plan first, item by item. `check` is exactly the same code
with `dry_run = true`.

For each entry:

| Situation | Action |
| --- | --- |
| added, file missing | write it |
| added, same content already there | skip (idempotent) |
| added, different file exists | conflict |
| modified, file missing | conflict (developer deleted it) |
| modified, current already equals incoming | skip |
| modified, current equals base | replace |
| modified, both sides changed, base available, text, clean merge | write merged result |
| modified, both sides changed, base available, conflicting lines | conflict, save markers |
| modified, both sides changed, binary | conflict |
| modified, both sides changed, no base | conflict |
| deleted, file missing | skip |
| deleted, current equals base | delete |
| deleted, developer changed it | conflict |

The base is resolved from, in order: the package's `base/<path>`, the developer's
content store, or the current file when its hash equals the base hash. It is
never invented.

Text merge is a line-based diff3 merge (implemented in `merge3` on top of
`similar`), with CRLF normalized for the merge and restored afterwards. Changes
at the same place are combined only when they are identical; otherwise they
conflict. Adjacent changed lines conflict, matching git's behavior. Binary
files and invalid UTF-8 are never merged.

Before writing:

- if there is any conflict and the mode is `abort` (default), nothing is
  written at all;
- otherwise the user confirms, and `review` mode saves copies of every
  conflicting version before applying the clean files.

Applying:

1. Back up every existing file that will be replaced or deleted.
2. Write a journal describing every action.
3. Write new files atomically (temp file + rename) and delete as planned.
4. Store every new version (and the base) in the content store.
5. If `--test` was given, run it; on failure restore the journal.

`undo` reads the newest un-undone journal and reverses it: created files are
removed, replaced/deleted files are restored from the backups. Empty directories
created by a merge are pruned. Before touching anything, `undo` checks that every
file still has the hash the merge produced; if someone edited it afterwards, it
refuses instead of discarding that work.

Merges, undos, snapshots and `gc` take an exclusive lock
(`.patchpouch/operation.lock`), so two commands cannot interleave. A stale lock
after a crash can be deleted by hand. Undo is idempotent: an action whose target
already holds the backed-up content (already restored, or never applied because
of a crash mid-merge) is skipped, so a failed undo can simply be retried.

The baseline is a *shared starting point* and is deliberately not advanced by a
merge: the contributor's next diff should stay relative to the version they
actually have. `status` may therefore still list merged files as local changes;
`snapshot` refreshes the baseline when the developer sends a new copy.

## Hostile input and failure modes

Packages are data from another machine and are treated as untrusted:

- **Path traversal / zip slip**: paths must be relative, must not contain `..`,
  `.`, backslashes, empty segments, control characters, or point into
  `.patchpouch`, `.git`, `.hg`, `.svn`. On Windows, reserved device names and
  names ending in dot/space are rejected. Files are written only through
  validated relative paths.
- **Case collisions**: `A.txt` and `a.txt` in one package are rejected on
  case-insensitive filesystems.
- **Zip bombs**: per-entry size limits are enforced both from the header and
  while reading (`take(limit + 1)`), plus a total-read limit.
- **Corruption**: every file's size and hash must match the manifest; base
  files must match their base hash; stored blobs are re-hashed on read.
- **Wrong project**: the package's project id must match the folder's id.
- **Symlinks**: a package path that is a symlink on the developer's machine is
  refused instead of being written through.
- **Crash during apply**: the journal is written before the first modification,
  so a rollback is possible. A failed apply attempts the rollback itself.
- **Secrets**: nothing is sent unless it is inside the project and not ignored.
  `.env` and keys are usually gitignored; users should still check packages
  before sending.

## Performance

- BLAKE3 hashing, parallel over files with rayon.
- Files are streamed when hashing and when writing share archives; during packing each changed file is read, written and dropped one at a time, so memory does not grow with the number of changes.
- Merging keeps the planned entries in memory and is capped at 512 MiB by default (`--max-total-size`), counted across new, base and current content (a base loaded from the content store is limited per file). Larger packages must be split or the cap raised explicitly.
- Content store deduplicates by hash, so the same version is stored once.
- Deflate level 9 for the small package; the whole-project share is written streaming at level 6.
- Progress bars are drawn on stderr for long operations and disappear when not
  attached to a terminal.

## Testing

- Unit tests for path validation, hashing, binary detection, change
  classification and three-way merge (including CRLF).
- End-to-end tests that create a developer project, simulate a contributor by
  copying it, edit/add/delete files, pack, merge, re-merge (idempotence),
  undo, conflict handling, review copies (including when everything conflicts),
  missing base, base carried inside the package, wrong project id, ignored
  junk, ignored/oversized baselined files (never sent as deletions), corrupted
  packages, unsafe paths, file/folder prefix conflicts, binary conflicts and
  snapshot contents.
- Merge unit tests for identical insertions (not duplicated), same-location
  insertions (conflict), re-merge stability and CRLF preservation.
- The SlopShield gate (`python tools/slopshield.py check`) plus
  `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and
  `cargo test`.

## Future work

- Optional 7z backend when `7z` is installed.
- A small GUI wrapper around the wizard.
- A metadata index (`size`, `mtime`) so `status`/`pack` only re-hash changed
  files instead of the whole project.
- Pruning of old journals and backups, and a `gc --journals`.
- Per-contributor baselines for many simultaneous contributors.
- Custom merge drivers for structured files (JSON, lock files).
