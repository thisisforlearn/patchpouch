use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use patchpouch::merge::{self, ConflictMode, MergeOptions};
use patchpouch::model::Role;
use patchpouch::pack::{self, PackOptions, SnapshotOptions};
use patchpouch::project::{self, InitOptions};
use patchpouch::rebase::{self, RebaseMode, RebaseOptions};
use patchpouch::scan::{ScanOptions, DEFAULT_MAX_FILE_SIZE};
use patchpouch::send::{self, SendChannel, SendOptions};
use patchpouch::store::Store;
use patchpouch::update::{self, Channel, UpdateOptions};
use patchpouch::util::human_bytes;
use patchpouch::wizard;

#[derive(Parser)]
#[command(
    name = "patchpouch",
    version,
    about = "Simple, safe code sharing for people who do not use git",
    long_about = "PatchPouch lets someone edit a project without git and send the changes back as a \
                  small .zip. The developer checks and merges it safely, with backups and undo."
)]
struct Cli {
    /// Do not draw progress bars
    #[arg(long, global = true)]
    no_progress: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Set up a folder (create the baseline snapshot)
    Init {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// dev (main project) or contributor (editing copy)
        #[arg(long, value_parser = ["dev", "contributor"], default_value = "dev")]
        role: String,
        /// Project name
        #[arg(long)]
        name: Option<String>,
        /// Re-initialize even if metadata already exists
        #[arg(long)]
        force: bool,
        /// Do not copy files into the content store
        #[arg(long)]
        no_store: bool,
    },
    /// Show what changed since the baseline
    Status {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Build a .zip package of your changes to send to the developer
    Pack {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Where to write the package
        #[arg(long)]
        out: Option<PathBuf>,
        /// Your name, shown to the developer
        #[arg(long)]
        sender: Option<String>,
        /// Short message for the developer
        #[arg(long)]
        message: Option<String>,
        /// Do not include the base version of changed files
        #[arg(long)]
        no_base: bool,
        /// Also include files hidden by .gitignore rules
        #[arg(long)]
        include_ignored: bool,
        /// Skip files larger than this (for example 100M)
        #[arg(long, value_parser = parse_size)]
        max_file_size: Option<u64>,
        /// Allow packing a folder with no baseline (sends every file)
        #[arg(long)]
        no_baseline: bool,
    },
    /// Export the whole project + baseline as a share file for a contributor
    Snapshot {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Skip files larger than this (for example 100M)
        #[arg(long, value_parser = parse_size)]
        max_file_size: Option<u64>,
        /// Your email, embedded in the share so they can reply easily
        #[arg(long)]
        email: Option<String>,
        /// Your WhatsApp number with country code, embedded in the share
        #[arg(long)]
        whatsapp: Option<String>,
    },
    /// Check a package without changing anything
    Check {
        /// The package (.zip) to inspect
        package: PathBuf,
        /// Project folder it would be applied to
        #[arg(long, default_value = ".")]
        into: PathBuf,
    },
    /// Apply a package to the project
    Merge {
        package: PathBuf,
        #[arg(long, default_value = ".")]
        into: PathBuf,
        /// Apply without asking
        #[arg(long)]
        yes: bool,
        /// What to do when a file conflicts: abort, skip or review
        #[arg(long, default_value = "abort")]
        on_conflict: ConflictMode,
        /// Take the incoming version even when both sides changed
        #[arg(long)]
        force: bool,
        /// Run a command after applying; roll back if it fails
        #[arg(long = "test", value_name = "COMMAND")]
        run_test: Option<String>,
        /// Only show what would happen
        #[arg(long)]
        dry_run: bool,
        /// Do not set up the target folder automatically
        #[arg(long)]
        no_init: bool,
        /// Skip files larger than this (for example 100M)
        #[arg(long, value_parser = parse_size)]
        max_file_size: Option<u64>,
        /// Memory cap while checking a package (for example 256M)
        #[arg(long, value_parser = parse_size)]
        max_total_size: Option<u64>,
    },
    /// Show the contents of a package
    Info { package: PathBuf },
    /// Undo the last merge in a project
    Undo {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Remove old, unreferenced stored versions to save space
    Gc {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Only remove blobs older than this many days
        #[arg(long, default_value_t = 180)]
        days: u64,
    },
    /// Update PatchPouch itself to the newest stable or nightly release
    Update {
        /// Update to the newest stable release
        #[arg(long, conflicts_with = "nightly")]
        stable: bool,
        /// Update to the newest nightly release
        #[arg(long)]
        nightly: bool,
        /// Only report what is available; do not install it
        #[arg(long)]
        check: bool,
    },
    /// Bring this already-edited copy up to date from a new share zip
    Rebase {
        /// The new share zip from the developer
        share: PathBuf,
        /// Folder to update (default: current folder)
        #[arg(long, default_value = ".")]
        into: PathBuf,
        /// merge: keep my edits and take dev changes too (default)
        /// replace: start from the new share, then restore my edits on top
        #[arg(long, value_parser = ["merge", "replace"], default_value = "merge")]
        mode: String,
        /// What to do on conflicts: abort, skip or review (default: review)
        #[arg(long, default_value = "review")]
        on_conflict: ConflictMode,
        /// Apply without asking
        #[arg(long)]
        yes: bool,
        /// Only show what would happen
        #[arg(long)]
        dry_run: bool,
        /// Allow a share from a different project id
        #[arg(long)]
        force: bool,
    },
    /// Send a finished package by email or WhatsApp
    Send {
        /// The package (.zip) to send
        package: PathBuf,
        /// Project folder holding the saved contacts (default: current folder)
        #[arg(long = "in", default_value = ".")]
        folder: PathBuf,
        /// Send to this address or number instead of the saved contact
        #[arg(long)]
        to: Option<String>,
        /// Send by email
        #[arg(long, conflicts_with = "whatsapp")]
        email: bool,
        /// Send by WhatsApp
        #[arg(long)]
        whatsapp: bool,
    },
    /// Set up sending: contacts and optional direct email
    Connect {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
}

fn parse_size(s: &str) -> std::result::Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty size".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let suffixes: [(&str, u64); 13] = [
        ("tib", 1 << 40),
        ("tb", 1 << 40),
        ("t", 1 << 40),
        ("gib", 1 << 30),
        ("gb", 1 << 30),
        ("g", 1 << 30),
        ("mib", 1 << 20),
        ("mb", 1 << 20),
        ("m", 1 << 20),
        ("kib", 1 << 10),
        ("kb", 1 << 10),
        ("k", 1 << 10),
        ("b", 1),
    ];
    let mut number = lower.as_str();
    let mut multiplier = 1u64;
    for (suffix, mul) in suffixes {
        if let Some(n) = lower.strip_suffix(suffix) {
            number = n;
            multiplier = mul;
            break;
        }
    }
    let value: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("'{s}' is not a size (try 100M or 1048576)"))?;
    if !value.is_finite() || value < 0.0 {
        return Err(format!("'{s}' is not a size"));
    }
    Ok((value * multiplier as f64) as u64)
}

fn print_skipped(skipped: &[patchpouch::scan::SkippedFile], limit: usize) {
    if skipped.is_empty() {
        return;
    }
    println!("  skipped {} file(s):", skipped.len());
    for s in skipped.iter().take(limit) {
        println!("    {} ({}) - {}", s.path, human_bytes(s.size), s.reason);
    }
    if skipped.len() > limit {
        println!("    ... and {} more", skipped.len() - limit);
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> Result<i32> {
    let no_progress = cli.no_progress;
    let Some(command) = cli.command else {
        let cwd = std::env::current_dir()?;
        wizard::run(&cwd, no_progress)?;
        return Ok(0);
    };

    let scan_default = ScanOptions::default();

    match command {
        Commands::Init {
            path,
            role,
            name,
            force,
            no_store,
        } => {
            let role = if role == "contributor" {
                Role::Contributor
            } else {
                Role::Dev
            };
            let bar = patchpouch::util::progress_bar(0, "Scanning project", !no_progress);
            let report = project::init_project(
                &path,
                &InitOptions {
                    role,
                    name,
                    force,
                    store_files: !no_store && role == Role::Dev,
                    scan: scan_default,
                },
                Some(&bar),
            )?;
            bar.finish_and_clear();
            println!(
                "Set up {}: {} file(s), {}.",
                path.display(),
                report.files,
                human_bytes(report.bytes)
            );
            if report.stored > 0 {
                println!(
                    "  {} file version(s) saved for future merges.",
                    report.stored
                );
            }
            if !report.skipped.is_empty() {
                print_skipped(&report.skipped, 10);
            }
            Ok(0)
        }
        Commands::Status { path } => {
            let bar = patchpouch::util::progress_bar(0, "Scanning project", !no_progress);
            let report = project::status(&path, &scan_default, Some(&bar))?;
            bar.finish_and_clear();
            if let Some(config) = &report.config {
                println!(
                    "Project: {} ({:?}) - {} file(s), {}",
                    config.project_name,
                    config.role,
                    report.total_files,
                    human_bytes(report.total_bytes)
                );
            } else {
                println!(
                    "Not set up: {} file(s), {}",
                    report.total_files,
                    human_bytes(report.total_bytes)
                );
            }
            if report.changes.is_empty() {
                println!("No changes since the baseline.");
            } else {
                println!("{} change(s):", report.changes.len());
                for change in &report.changes {
                    let label = match change.kind {
                        patchpouch::model::EntryKind::Added => "new",
                        patchpouch::model::EntryKind::Modified => "changed",
                        patchpouch::model::EntryKind::Deleted => "deleted",
                    };
                    let size = change
                        .new
                        .as_ref()
                        .map(|n| human_bytes(n.size))
                        .or_else(|| change.old.as_ref().map(|o| human_bytes(o.size)))
                        .unwrap_or_default();
                    println!("  {:<8} {:<50} {}", label, change.path, size);
                }
            }
            if !report.skipped.is_empty() {
                print_skipped(&report.skipped, 10);
            }
            Ok(0)
        }
        Commands::Pack {
            path,
            out,
            sender,
            message,
            no_base,
            include_ignored,
            max_file_size,
            no_baseline,
        } => {
            let opts = PackOptions {
                root: path,
                out,
                sender,
                message,
                include_base: !no_base,
                scan: ScanOptions {
                    max_file_size: max_file_size.unwrap_or(DEFAULT_MAX_FILE_SIZE),
                    include_ignored,
                    exclude: Vec::new(),
                },
                no_progress,
                allow_no_baseline: no_baseline,
                ..Default::default()
            };
            let report = pack::pack(&opts)?;
            pack::print_pack_report(&report, opts.warn_above);
            Ok(0)
        }
        Commands::Snapshot {
            path,
            out,
            max_file_size,
            email: contact_email,
            whatsapp: contact_whatsapp,
        } => {
            let opts = SnapshotOptions {
                root: path,
                out,
                scan: ScanOptions {
                    max_file_size: max_file_size.unwrap_or(DEFAULT_MAX_FILE_SIZE),
                    ..scan_default
                },
                no_progress,
                contact_email,
                contact_whatsapp,
                ..Default::default()
            };
            let report = pack::snapshot(&opts)?;
            println!("Share file ready: {}", report.out.display());
            println!(
                "  {} file(s), {}",
                report.files,
                human_bytes(report.archive_bytes)
            );
            Ok(0)
        }
        Commands::Check { package, into } => {
            let opts = MergeOptions {
                package,
                into,
                dry_run: true,
                yes: true,
                on_conflict: ConflictMode::Skip,
                auto_init: false,
                no_progress,
                ..Default::default()
            };
            let report = merge::merge(&opts)?;
            if report.has_conflicts() {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        Commands::Merge {
            package,
            into,
            yes,
            on_conflict,
            force,
            run_test,
            dry_run,
            no_init,
            max_file_size,
            max_total_size,
        } => {
            let mut opts = MergeOptions {
                package,
                into,
                yes,
                dry_run,
                on_conflict,
                force,
                run_test,
                auto_init: !no_init,
                no_progress,
                ..Default::default()
            };
            if let Some(size) = max_file_size {
                opts.max_file_size = size;
                opts.scan.max_file_size = size;
            }
            if let Some(size) = max_total_size {
                opts.max_total_bytes = size;
            }
            let report = merge::merge(&opts)?;
            if report.aborted {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        Commands::Info { package } => {
            let archive_size = std::fs::metadata(&package)
                .with_context(|| format!("could not read {}", package.display()))?
                .len();
            let manifest = merge::read_manifest(&package)?;
            let clean = patchpouch::util::shorten;
            println!("Package: {}", clean(&manifest.package_id, 120));
            println!("  archive: {}", human_bytes(archive_size));
            println!(
                "  made with: {} {}",
                clean(&manifest.tool, 40),
                clean(&manifest.tool_version, 40)
            );
            println!("  created: {}", manifest.created_at);
            if let Some(sender) = &manifest.sender {
                println!("  sender: {}", clean(sender, 120));
            }
            if let Some(message) = &manifest.message {
                println!("  message: {}", clean(message, 500));
            }
            if let Some(name) = &manifest.project.name {
                println!("  project: {}", clean(name, 120));
            }
            println!(
                "  entries: {} ({} new content, {} base content, {} deletion(s))",
                manifest.stats.entries,
                human_bytes(manifest.stats.new_bytes),
                human_bytes(manifest.stats.base_bytes),
                manifest.stats.deleted
            );
            for entry in &manifest.entries {
                let kind = match entry.kind {
                    patchpouch::model::EntryKind::Added => "new",
                    patchpouch::model::EntryKind::Modified => "changed",
                    patchpouch::model::EntryKind::Deleted => "deleted",
                };
                println!(
                    "    {:<8} {:<50} {}",
                    kind,
                    patchpouch::util::shorten(&entry.path, 200),
                    human_bytes(entry.size)
                );
            }
            if !manifest.skipped.is_empty() {
                println!("  sender skipped {} file(s):", manifest.skipped.len());
                for skipped in &manifest.skipped {
                    println!(
                        "    {} - {}",
                        patchpouch::util::shorten(&skipped.path, 200),
                        patchpouch::util::shorten(&skipped.reason, 200)
                    );
                }
            }
            Ok(0)
        }
        Commands::Undo { path } => match merge::undo_last(&path)? {
            Some(id) => {
                println!("Undone the last merge (journal {id}).");
                Ok(0)
            }
            None => {
                println!("There is nothing to undo in {}.", path.display());
                Ok(0)
            }
        },
        Commands::Gc { path, days } => {
            let root = path
                .canonicalize()
                .with_context(|| format!("could not open {}", path.display()))?;
            let _lock = project::ProjectLock::acquire(&root)?;
            let baseline = project::load_baseline(&root)?;
            let keep: HashSet<String> = baseline
                .map(|b| b.files.into_values().map(|f| f.hash).collect())
                .unwrap_or_default();
            let store = Store::open(&root);
            println!(
                "Removing stored versions not used by the baseline and older than {days} day(s).\n\
                 Packages older than that may lose their base version."
            );
            let removed = store.gc(&keep, Duration::from_secs(days.saturating_mul(86_400)))?;
            println!(
                "Removed {removed} old stored version(s); {} remain.",
                store.blob_count()
            );
            let (journals, backups) = project::prune_history(&root, days, 5)?;
            println!("Removed {journals} old journal(s) and {backups} backup folder(s).");
            Ok(0)
        }
        Commands::Update {
            stable,
            nightly,
            check,
        } => {
            let channel = if nightly {
                Some(Channel::Nightly)
            } else if stable {
                Some(Channel::Stable)
            } else {
                None
            };
            let report = update::run_update(&UpdateOptions {
                channel,
                check_only: check,
            })?;
            if check && !report.already_current {
                println!(
                    "Update available: {} ({} channel). Run 'patchpouch update --{}' to install it.",
                    report.tag,
                    report.channel.label(),
                    report.channel.label()
                );
            }
            Ok(0)
        }
        Commands::Rebase {
            share,
            into,
            mode,
            on_conflict,
            yes,
            dry_run,
            force,
        } => {
            let mode = mode.parse::<RebaseMode>().map_err(anyhow::Error::msg)?;
            let report = rebase::rebase(&RebaseOptions {
                share,
                into,
                mode,
                on_conflict,
                yes,
                dry_run,
                force,
                no_progress,
                ..Default::default()
            })?;
            if report.aborted {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        Commands::Send {
            package,
            folder,
            to,
            email,
            whatsapp,
        } => {
            let channel = if whatsapp {
                Some(SendChannel::WhatsApp)
            } else if email {
                Some(SendChannel::Email)
            } else {
                None
            };
            send::send_package(
                &folder,
                &SendOptions {
                    pack: package,
                    to,
                    channel,
                    from_name: None,
                },
            )?;
            Ok(0)
        }
        Commands::Connect { path } => {
            send::setup_wizard(&path)?;
            Ok(0)
        }
    }
}
