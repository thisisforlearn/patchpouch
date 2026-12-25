# PatchPouch — developer README

> Just want to send or receive changes? Start at the [website](https://thisisforlearn.github.io/patchpouch/) —
> it's the friendly, interactive version of this page. This file is the full technical reference.

**Simple, safe code sharing for people who do not use git.**

PatchPouch lets someone edit a project copy without knowing anything about git,
then send the changes back as one small `.zip`. The developer drops that file
into the project folder and applies it with a checked, reversible merge.

- No accounts, no server, no git history to learn.
- Only changed files travel, so packages stay small.
- The developer always sees what would happen before anything is written.
- Every merge is backed up and can be undone.

Author: **Vaibhav** (legal name)

## Where the code lives

The official places where the code is available:

1. GitHub - <https://github.com/thisisforlearn/patchpouch> (the official source)
2. Email requests, sorted by priority:
   a. nekomeowpurr@proton.me
   b. nekosite@proton.me (backup)

Other profiles: [Hugging Face](https://huggingface.co/neko-i-am-a-cat)

## The idea in one picture

```
 contributor (no git)                    developer (has the project)
 -------------------                     ---------------------------
 edits a normal folder
        |
        |  patchpouch pack
        v
   changes.zip  ---------------------->  patchpouch check changes.zip
                                                 |
                                                 |  patchpouch merge changes.zip
                                                 v
                                          checked + merged + backed up
```

The developer can prepare a share file with `patchpouch snapshot`, which is the
whole project plus a baseline. The contributor edits it and runs
`patchpouch pack`. Because both sides know the baseline, the developer's tool
can do a real three-way merge instead of blindly copying files.

## Install

No developer tools and no Rust needed — these one-liners use only what your
operating system already ships (PowerShell on Windows, curl + tar on
Linux/macOS). They download the latest stable release, verify its checksum
against the release's SHA256SUMS, install it, and put it on your PATH.

**Windows 11 / 10** (PowerShell):

```powershell
winget install --id Vaibhav.PatchPouch
```

or, without winget:

```powershell
irm https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.ps1 | iex
```

**Linux and macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.sh | sh
```

**Nightly builds** (newest code, may be buggy) — a new nightly is published
whenever the code changes (checked daily, skipped when nothing changed):

```powershell
# Windows
$env:PATCHPOUCH_CHANNEL = "nightly"; irm https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.ps1 | iex
```

```bash
# Linux / macOS
PATCHPOUCH_CHANNEL=nightly curl -fsSL https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.sh | sh
```

To pin an exact version instead of a channel, set `PATCHPOUCH_TAG` (for
example `v0.1.0`) before running the same one-liner. Releases are built for
Windows (x86_64, arm64), Linux (x86_64, arm64) and macOS (x86_64, arm64) by
the GitHub release pipeline (Windows, macOS and Linux, x86_64 and arm64).

Building from source still works if you have Rust 1.80 or newer:

```bash
cargo install --path .        # or: cargo build --release
```

The binary is `target/release/patchpouch` (`patchpouch.exe` on Windows).
There is no runtime to install: it is one executable.

## Quick start

Just run it with no arguments for a guided menu:

```bash
patchpouch
```

### On the developer's machine (one time)

```bash
cd my-project
patchpouch snapshot             # make project-share-....zip for someone else
```

`snapshot` writes a `.zip` with the project, a config and a baseline (it sets
the folder up automatically if needed). Send it to the person who will edit the
project. `patchpouch init` does just the setup if you prefer to run it
separately.

### On the contributor's machine (no git needed)

1. Unzip the share file.
2. Edit the files normally.
3. Run:

```bash
patchpouch pack
```

It asks for a name and an optional message, then writes something like
`my-project-patch-20261221-143313.patchpouch.zip`. Send that file back.

### Back on the developer's machine

```bash
patchpouch check my-project-patch-....patchpouch.zip --into my-project
patchpouch merge my-project-patch-....patchpouch.zip --into my-project
```

`merge` shows the plan first and asks for confirmation. If anything conflicts,
it changes nothing by default. To apply the safe files and keep conflict copies
for review:

```bash
patchpouch merge package.zip --into my-project --on-conflict review
```

Changed your mind?

```bash
patchpouch undo my-project
```

## Commands

| Command | What it does |
| --- | --- |
| `patchpouch` | Guided wizard (no arguments) |
| `init <dir>` | Set up metadata and take a baseline |
| `status <dir>` | List changes since the baseline |
| `snapshot <dir>` | Whole project + baseline as a share file |
| `pack <dir>` | Changed files only, as a small package |
| `check <pkg> --into <dir>` | Dry-run the merge, exit code 2 on conflicts |
| `merge <pkg> --into <dir>` | Apply with checks, backup, journal |
| `info <pkg>` | Show what a package contains, without applying |
| `undo <dir>` | Undo the last merge |
| `gc <dir>` | Remove old unreferenced stored versions |
| `update [--stable\|--nightly] [--check]` | Update PatchPouch itself (experimental, nightly branch) |
| `rebase <share.zip> [--mode merge\|replace] [--into <dir>]` | Bring an edited copy up to date from a new share (experimental) |
| `send <pkg.zip> [--email\|--whatsapp] [--to <addr>]` | Send a finished package by email or WhatsApp (experimental) |
| `connect` | Set up sending: contacts and optional direct email (experimental) |

Useful flags:

```bash
patchpouch pack --sender "Vaibhav" --message "fixed the header"
patchpouch pack --no-base              # smaller package
patchpouch pack --no-baseline          # send every file (no baseline yet)
patchpouch check pkg.zip --into .      # never writes; exit code 2 on conflicts
patchpouch merge pkg.zip --into . --yes
patchpouch merge pkg.zip --into . --on-conflict review
patchpouch merge pkg.zip --into . --test "cargo test"   # roll back if the test fails
patchpouch merge pkg.zip --into . --force               # take incoming on conflicts
patchpouch merge pkg.zip --into . --max-file-size 100M --max-total-size 256M
```

`--test` runs the program directly (no shell), so pipes and redirection are not
interpreted. On Windows, `.cmd`/`.bat` tools need a shell, for example
`--test "cmd /C npm test"`. If the command exits non-zero, every change is
rolled back.

### Updating PatchPouch itself (experimental)

```bash
patchpouch update --check     # ask which channel, then only report
patchpouch update --stable    # newest stable release from GitHub
patchpouch update --nightly   # newest nightly release from GitHub
```

With no flag it asks which channel (interactive terminals only). The download
uses `curl` (bundled with Windows 11, macOS and most Linux), is verified
against the release `SHA256SUMS`, the new binary must answer `--version`
before it may replace the current one, and a release with no checksums file
is refused.

### Rebasing onto a new share (experimental)

For a contributor who already edited their copy when the developer sends a
new share zip:

```bash
patchpouch rebase new-share.zip --into .
patchpouch rebase new-share.zip --into . --mode replace
patchpouch rebase new-share.zip --dry-run
```

The developer's changes since your starting baseline are applied on top of
your current files (files only you changed stay yours; files both sides
changed become conflicts with review copies). `--mode replace` starts from
the new share and then puts your edits back on top. Either way your baseline
is switched to the new share afterwards (the old baseline is backed up under
`.patchpouch/backups/`), so your next `pack` diffs against the new starting
point. Undo works through the normal merge journals (in replace mode, undo
twice to fully revert).

### Sending by email or WhatsApp (experimental)

```bash
patchpouch connect                        # guided setup, once per project
patchpouch send my-changes.patchpouch.zip # asks email or WhatsApp when both are saved
patchpouch send pkg.zip --whatsapp --to 919876543210
patchpouch snapshot . --email dev@example.com --whatsapp 919876543210
```

`connect` saves an email address and WhatsApp number in the project config.
When a developer snapshots with `--email`/`--whatsapp` (or after running
`connect`), those contacts ride inside the share file, so the contributor
never types an address. Sending offers two email paths: direct SMTP
(lavailable via `connect`, app password stored in the OS keyring, tested
before saving) or the person's own mail app opened with a prefilled draft
via `mailto:`, where they attach the zip themselves. WhatsApp opens a
`wa.me` link with the message ready, and the person attaches the zip there.
Both manual paths exist because no mail app or website can attach a file
automatically. Receiving is out of scope for now: download the reply zip and
use the normal `merge`/`rebase` commands.

Exit codes: `0` success, `1` error, `2` merge aborted because of conflicts
(`check` and `merge`).

## Safety model

PatchPouch is built so a bad package cannot quietly break the developer's code:

- **Dry run first.** The merge plan is computed before any file is touched.
- **Three-way merge.** Each changed file is compared with the baseline and both
  sides. Clean changes are merged; ambiguous ones become conflicts.
- **Never guess.** If both sides changed a binary file, or no base is available,
  the file is left alone and reported.
- **Backup + journal.** Every replaced or deleted file is copied first, and an
  undo journal is written. `patchpouch undo` restores it exactly.
- **Undo is checked.** `undo` refuses when a file changed after the merge, so it
  cannot silently throw away later edits.
- **Verified packages.** Every file hash and size is checked against the
  manifest before use.
- **Hostile archives are rejected.** Absolute paths, `..`, backslashes, reserved
  Windows names, case-only duplicates, symlink targets and over-size entries
  are refused.
- **Wrong project is refused.** A package carries the project id, and a
  mismatch is an error unless `--force` is used.
- **Test then roll back.** `--test` runs your own check and undoes everything if
  it fails.

When a package is applied to a folder that was never set up, `merge` asks first
(and `--yes` counts as consent) before taking a baseline and storing versions.

## What gets sent

Only files that differ from the baseline: modified, added and deleted files,
plus a JSON manifest with hashes, sizes and modes. For modified files the base
version is included when the sender has it (the developer's stored versions are
the primary source), so a merge can still be done without local history.

Default ignores keep packages small: `.git`, `.patchpouch`, `node_modules`,
`target`, `dist`, `build`, virtualenvs, caches, `*.pyc`, editor folders and
similar. `.gitignore` rules are respected too (also outside a git repo), and
`.patchpouchignore` uses the same syntax for project-specific rules. Use
`--include-ignored` to include everything normally ignored.

A file that is in the baseline but is ignored, too large or unreadable is
**never** sent as a deletion: PatchPouch notices it is still on disk and leaves
it alone.

## Notes and limits

- Packages are **ZIP** files. ZIP is readable on every platform with no extra
  program; a 7z backend is a possible future addition.
- Text merge is line-based. Very large binary files are limited by
  `--max-file-size` (256 MiB by default).
- There is no central server and no history to host: the project folder plus
  its `.patchpouch` directory is the state.
- macOS and Windows can treat `File.txt` and `file.txt` as the same file;
  PatchPouch detects that kind of collision when applying.
- File modes (the executable bit) are preserved on Unix. A package made on
  Windows carries no mode, so a new file arrives as `0644` on the developer's
  machine.

Design details are in [docs/DESIGN.md](docs/DESIGN.md).

## Contributing

Code, bug reports and suggestions are welcome. Patches by email go to
**nekomeowpurr@proton.me** (priority) or **nekosite@proton.me** (backup), with a
`Signed-off-by` line. Please keep the code formatted and tested:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
python tools/slopshield.py check
```

## License

GNU General Public License v3.0 or later (GPL-3.0-or-later), see [LICENSE](LICENSE)
or <https://www.gnu.org/licenses/gpl-3.0.en.html>.

Copyright (C) 2026 Vaibhav (PatchPouch)
