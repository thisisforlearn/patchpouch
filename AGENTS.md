# AGENTS.md

PatchPouch: Rust CLI (lib + bin, same crate) for git-free code hand-off. User docs: `README.md` (short, links the website), `README-DEV.md` (full reference), `docs/DESIGN.md` (format, merge model, threat model). Trust code and config over prose when they conflict.

## Commands

- Tests: `cargo test` (36 tests). Single test: `cargo test --test end_to_end <name-filter>` or `cargo test --lib <filter>`.
- Lint gate, in this order before committing: `cargo fmt` then `cargo clippy --all-targets -- -D warnings` then `cargo test` then `python tools/slopshield.py check`.
- Release build: `cargo build --release --locked` (fat LTO, about 90s locally). Never add `--target-cpu=native` to shipped builds.
- The pre-commit hook (`.githooks/pre-commit`, enabled locally via `core.hooksPath`) runs the SlopShield gate. On Windows `python3` may be the Microsoft Store stub; the hook probes `python3`, `python`, `py` with `--version`. Bypass once with `SLOPSHIELD_SKIP_HOOK=1` only after running the gate manually.

## Architecture that is not obvious from filenames

- `src/main.rs` is a thin clap shell. Logic lives in the library modules; tests import `patchpouch::...` directly.
- `src/merge.rs` is the safety core: compute a full plan first, then apply. `decide()` is the per-file state machine; `merge3()` in the same file is a hand-written diff3 over `similar` line hunks. Do not swap it for `diffy`: it duplicates same-location insertions and breaks re-merge idempotence.
- `baseline.json` is the shared starting point both sides diff against. Merge deliberately does **not** advance it; `snapshot` refreshes it. `status` may therefore list just-merged files as changes. That is intended, see `docs/DESIGN.md`.
- Project state lives in `.patchpouch/` (`config.json`, `baseline.json`, content-addressed BLAKE3 `store/`, plus `backups/`, `journal/`, `review/`). The CLI exit code 2 means "merge aborted on conflicts" for both `check` and `merge`; 1 is an error.

## Gotchas that bite

- A baseline file missing from a scan is **not** a deletion (it may be ignored, oversized or unreadable). `changes::drop_false_deletions` guards this by checking the path still exists; do not simplify it away. Only `NotFound`/`NotADirectory` count as gone.
- Undo is strict: it verifies each file still has the journal's `result_hash`, skips already-restored actions (`already_restored`) so retries work, and refuses corrupt or newer-schema journals in `latest_journal`. Keep new journal fields `#[serde(default)]` so old journals still parse.
- Any path that comes from a package or a journal must pass both `util::validate_rel_path` and `util::check_path_containment` (symlink/reparse ancestors). Reserved names (`.patchpouch`, `.git`, `.hg`, `.svn`) are rejected at every depth, not just the first component.
- `ProjectLock` (`.patchpouch/operation.lock`) is held by merge, undo, gc, snapshot and init. A stale lock after a crash blocks further commands by design; the error tells the user to delete it.
- File modes from packages are masked to `0o777` in `set_mode`. Windows-built packages carry `mode: None`; apply keeps the existing file mode, or `0644` for new files.
- Package bytes reach disk only after size and BLAKE3 verification against the manifest. Base content may come from the package (`base/`) or the developer's store; store reads go through `Store::read_limited`.
- `collision_key` applies NFC plus lowercasing only on Windows/macOS. On Linux the identity mapping is intentional (distinct filenames are legal there).
- On Windows, use `util::pretty_path` in messages (canonical paths gain a `\\?\` prefix) and `util::same_path` when comparing a path against the output-file exclusion.

## Code conventions the gate enforces

- No `unwrap`/`expect` in production code, and tests are flagged too: propagate with `?` and `.context(...)`.
- No shell execution sinks. The `--test` command resolver (`merge.rs`) builds an argv list from `shell_words` and refuses programs inside the project root. Keep it that way.
- GitHub Actions must be pinned by full commit SHA or SlopShield blocks. The only action used is `actions/checkout` (already pinned in the workflows); prefer `run:` steps and the preinstalled `gh` CLI over adding new actions.
- `tools/` is the vendored SlopShield engine. Never edit, reformat or "fix" it; `.slopshield.yml` puts it in `ignore_paths` on purpose. `print()` calls in `scripts/*.py` produce tolerated WARNs.
- `cargo clippy --all-targets -- -D warnings` is the bar. Watch for `too_many_arguments` on `decide()` (it has an allow attribute already).

## Tests

- `tests/end_to_end.rs` simulates contributor and developer by copying a project. `copy_project` strips the store, so the package-base path is only exercised by `copy_project_with_store`. Re-merging must stay a no-op; there are regression tests for that, for 3-way merges, and for undo-after-edit refusal.
- `tests/cli.rs` uses `assert_cmd` against the real binary. `check` must exit 2 on conflicts and leave files untouched.

## Releases, installers, site, winget

- Push a `vX.Y.Z` tag to trigger `.github/workflows/release.yml`; `nightly.yml` calls it as a reusable workflow and publishes a `nightly-YYYYMMDD` prerelease. The daily schedule skips the build when `main` is unchanged since the last nightly (same commit); manual dispatch always builds. Assets are named `patchpouch-<label>-<os>-<arch>.zip|tar.gz` and built only via `scripts/package_release.py` (shared by every job).
- `scripts/install.ps1` must stay PowerShell 5.1 compatible (no ternary, no null-coalescing). `scripts/install.sh` must stay POSIX `sh`. Channel selection is `PATCHPOUCH_CHANNEL=stable|nightly`, exact pin is `PATCHPOUCH_TAG`. Keep README and website one-liners in sync with these scripts.
- The website is GitHub Pages from `docs/` (`docs/index.html` plus `tokens.css`/`base.css`, Hallmark Grid; the stamp comment must stay the first lines of the page CSS). Preserve every id, `data-os`/`data-channel`/`data-copy`/`data-goto` hook and href; `.hallmark/before.json` is the kept-record. `.hallmark/` is gitignored except `log.json`.
- Winget manifests do not live in this repo. They are in PR microsoft/winget-pkgs#514308 on fork branch `thisisforlearn:patchpouch-0.1.0`, package `Vaibhav.PatchPouch`. For a new version: update `ManifestVersion` and the aka.ms 1.28.0 schema headers together (the PR validator errors without headers), take hashes from the GitHub release `SHA256SUMS` (uppercase), run `winget validate` locally, then push manifest updates to that branch.
- GitHub is the only remote (`github`, branch `main`). GitLab was dropped; do not re-add GitLab CI or a gitlab remote.
