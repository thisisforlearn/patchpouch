//! The guided wizard shown when `patchpouch` runs with no arguments.
//! Designed for people who have never used a version control system.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::Result;
use dialoguer::{Confirm, Input, Select};

use crate::merge::{read_manifest, ConflictMode, MergeOptions};
use crate::model::Role;
use crate::pack::{self, PackOptions, SnapshotOptions};
use crate::project::{self, InitOptions};
use crate::scan::ScanOptions;
use crate::util::{human_bytes, progress_bar};

pub fn run(cwd: &Path, no_progress: bool) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "the guided wizard needs an interactive terminal.\n\
             Use the command line options instead, for example: patchpouch pack --help"
        );
    }
    println!("PatchPouch {} - simple, safe code sharing", crate::VERSION);
    println!();

    loop {
        let choices = [
            "Send my changes to the developer",
            "Apply a package I received",
            "Send a finished package",
            "Update my copy from a new share file",
            "See what changed in this folder",
            "Prepare a project copy to share",
            "Set up this folder",
            "Set up email / WhatsApp sending",
            "Update PatchPouch itself",
            "Undo the last merge",
            "Quit",
        ];
        let choice = Select::new()
            .with_prompt("What do you want to do?")
            .items(&choices)
            .default(0)
            .interact()?;

        let result = match choice {
            0 => pack_wizard(cwd, no_progress),
            1 => merge_wizard(cwd, no_progress),
            2 => send_wizard(cwd),
            3 => rebase_wizard(cwd, no_progress),
            4 => status_wizard(cwd, no_progress),
            5 => snapshot_wizard(cwd, no_progress),
            6 => init_wizard(cwd, no_progress),
            7 => connect_wizard(cwd),
            8 => update_wizard(),
            9 => undo_wizard(cwd),
            _ => break,
        };
        if let Err(err) = result {
            eprintln!("\nerror: {err:#}");
        }
        println!();
    }
    Ok(())
}

fn ask_path(prompt: &str, default: &Path) -> Result<PathBuf> {
    let value: String = Input::new()
        .with_prompt(prompt)
        .default(default.display().to_string())
        .interact_text()?;
    Ok(parse_user_path(&value))
}

/// Accept quoted paths (drag and drop) and a leading `~`.
fn parse_user_path(value: &str) -> PathBuf {
    let trimmed = value.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(trimmed)
}

fn pack_wizard(cwd: &Path, no_progress: bool) -> Result<()> {
    let dir = ask_path("Which folder has your changes?", cwd)?;
    let mut allow_no_baseline = false;
    if project::load_baseline(&dir)?.is_none() {
        println!("Note: this folder has no baseline yet. Without one every file would be sent.");
        if !Confirm::new()
            .with_prompt("Continue anyway?")
            .default(false)
            .interact()?
        {
            return Ok(());
        }
        allow_no_baseline = true;
    }

    let config = project::load_config(&dir)?;
    let sender_default = config
        .as_ref()
        .and_then(|c| c.peer_name.clone())
        .or_else(project::os_username)
        .unwrap_or_default();
    let sender: String = Input::new()
        .with_prompt("Your name (shown to the developer)")
        .default(sender_default)
        .allow_empty(true)
        .interact_text()?;
    let message: String = Input::new()
        .with_prompt("Short message (optional)")
        .allow_empty(true)
        .interact_text()?;

    let opts = PackOptions {
        root: dir,
        sender: (!sender.trim().is_empty()).then(|| sender.trim().to_string()),
        message: (!message.trim().is_empty()).then(|| message.trim().to_string()),
        no_progress,
        allow_no_baseline,
        ..Default::default()
    };
    let report = pack::pack(&opts)?;
    println!();
    pack::print_pack_report(&report, opts.warn_above);
    if let Some(out) = &report.out {
        if Confirm::new()
            .with_prompt("Send this package now?")
            .default(false)
            .interact()?
        {
            crate::send::send_package(
                &opts.root,
                &crate::send::SendOptions {
                    pack: out.clone(),
                    to: None,
                    channel: None,
                    from_name: None,
                },
            )?;
        }
    }
    Ok(())
}

fn find_packages(cwd: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(cwd) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("zip") {
                continue;
            }
            if let Ok(manifest) = read_manifest(&path) {
                let label = format!(
                    "{}  ({} file(s), from {})",
                    path.file_name().unwrap_or_default().to_string_lossy(),
                    manifest.entries.len(),
                    crate::util::shorten(manifest.sender.as_deref().unwrap_or("unknown"), 80)
                );
                out.push((path, label));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn merge_wizard(cwd: &Path, no_progress: bool) -> Result<()> {
    let packages = find_packages(cwd);
    let package = if packages.is_empty() {
        ask_path("Path to the package (.zip) you received", cwd)?
    } else {
        let mut labels: Vec<&str> = packages.iter().map(|(_, l)| l.as_str()).collect();
        labels.push("Enter a path...");
        let idx = Select::new()
            .with_prompt("Which package do you want to apply?")
            .items(&labels)
            .default(0)
            .interact()?;
        if idx == packages.len() {
            ask_path("Path to the package (.zip)", cwd)?
        } else {
            packages[idx].0.clone()
        }
    };

    let target = ask_path("Project folder to apply it to", cwd)?;

    let conflict_choice = Select::new()
        .with_prompt("If some files conflict (both sides changed them), what should happen?")
        .items(&[
            "Stop and change nothing (recommended)",
            "Apply the safe files and save the conflicts for review",
        ])
        .default(0)
        .interact()?;

    let opts = MergeOptions {
        package,
        into: target,
        on_conflict: if conflict_choice == 0 {
            ConflictMode::Abort
        } else {
            ConflictMode::Review
        },
        no_progress,
        ..Default::default()
    };
    let report = crate::merge::merge(&opts)?;
    if report.aborted {
        println!("Nothing was changed.");
    }
    Ok(())
}

fn status_wizard(cwd: &Path, no_progress: bool) -> Result<()> {
    let dir = ask_path("Which folder do you want to check?", cwd)?;
    let bar = progress_bar(0, "Scanning project", !no_progress);
    let report = project::status(&dir, &ScanOptions::default(), Some(&bar))?;
    bar.finish_and_clear();
    println!();
    if let Some(config) = &report.config {
        println!(
            "Project: {}  ({:?}, {} file(s) on disk)",
            config.project_name, config.role, report.total_files
        );
    } else {
        println!(
            "This folder is not set up yet ({} file(s) on disk).",
            report.total_files
        );
    }
    if !report.baseline_present && report.config.is_some() {
        println!("No baseline yet: every file would count as new.");
    }
    if report.changes.is_empty() {
        println!("No changes since the baseline.");
        return Ok(());
    }
    println!("Changes since the baseline:");
    for change in &report.changes {
        let label = match change.kind {
            crate::model::EntryKind::Added => "new",
            crate::model::EntryKind::Modified => "changed",
            crate::model::EntryKind::Deleted => "deleted",
        };
        let size = change
            .new
            .as_ref()
            .map(|n| human_bytes(n.size))
            .or_else(|| change.old.as_ref().map(|o| human_bytes(o.size)))
            .unwrap_or_default();
        println!("  {:<8} {:<50} {}", label, change.path, size);
    }
    Ok(())
}

fn snapshot_wizard(cwd: &Path, no_progress: bool) -> Result<()> {
    let dir = ask_path("Which project folder do you want to share?", cwd)?;
    println!(
        "This makes one .zip with the whole project plus a baseline,\n\
         so the person you send it to can send back small changes later."
    );
    if !Confirm::new()
        .with_prompt("Continue?")
        .default(true)
        .interact()?
    {
        return Ok(());
    }
    let existing = project::load_config(&dir)?;
    let email_default = existing
        .as_ref()
        .and_then(|c| c.contact_email.clone())
        .unwrap_or_default();
    let email_in: String = Input::new()
        .with_prompt("Your email to embed in the share (Enter to skip)")
        .default(email_default)
        .allow_empty(true)
        .interact_text()?;
    let phone_default = existing
        .as_ref()
        .and_then(|c| c.contact_whatsapp.clone())
        .unwrap_or_default();
    let phone_in: String = Input::new()
        .with_prompt("Your WhatsApp number to embed (Enter to skip)")
        .default(phone_default)
        .allow_empty(true)
        .interact_text()?;
    let opts = SnapshotOptions {
        root: dir,
        no_progress,
        contact_email: (!email_in.trim().is_empty()).then(|| email_in.trim().to_string()),
        contact_whatsapp: (!phone_in.trim().is_empty()).then(|| phone_in.trim().to_string()),
        ..Default::default()
    };
    let report = pack::snapshot(&opts)?;
    println!("\nShare file ready: {}", report.out.display());
    println!(
        "  {} file(s), {}",
        report.files,
        human_bytes(report.archive_bytes)
    );
    println!("Send it to the person who will edit the project.");
    Ok(())
}

fn init_wizard(cwd: &Path, no_progress: bool) -> Result<()> {
    let dir = ask_path("Which folder do you want to set up?", cwd)?;
    let already = project::load_config(&dir)?.is_some();
    if already
        && !Confirm::new()
            .with_prompt("This folder is already set up. Refresh the baseline?")
            .default(false)
            .interact()?
    {
        return Ok(());
    }
    let role = Select::new()
        .with_prompt("What is this folder?")
        .items(&[
            "The main project (I receive changes)",
            "A copy I edit (I send changes back)",
        ])
        .default(0)
        .interact()?;
    let role = if role == 0 {
        Role::Dev
    } else {
        Role::Contributor
    };
    let name: String = Input::new()
        .with_prompt("Project name")
        .default(project::project_name(&dir))
        .interact_text()?;
    let name = name.trim().to_string();

    let bar = progress_bar(0, "Scanning project", !no_progress);
    let report = project::init_project(
        &dir,
        &InitOptions {
            role,
            name: (!name.is_empty()).then_some(name),
            force: already,
            store_files: role == Role::Dev,
            ..Default::default()
        },
        Some(&bar),
    )?;
    bar.finish_and_clear();
    println!(
        "\nSet up complete: {} file(s), {}.",
        report.files,
        human_bytes(report.bytes)
    );
    if !report.skipped.is_empty() {
        println!("  skipped {} file(s).", report.skipped.len());
    }
    Ok(())
}

fn undo_wizard(cwd: &Path) -> Result<()> {
    if !Confirm::new()
        .with_prompt("Undo the last merge in this folder?")
        .default(false)
        .interact()?
    {
        return Ok(());
    }
    match crate::merge::undo_last(cwd)? {
        Some(id) => println!("Undone (journal {id})."),
        None => println!("There is nothing to undo."),
    }
    Ok(())
}

fn rebase_wizard(cwd: &Path, no_progress: bool) -> Result<()> {
    let share = ask_path("Path to the new share zip from the developer", cwd)?;
    let into = ask_path("Which folder of yours should be updated?", cwd)?;
    let mode = Select::new()
        .with_prompt("How should your changes be treated?")
        .items(&[
            "Keep my edits and take the developer changes too (recommended)",
            "Replace my copy with the new share, then restore my edits on top",
        ])
        .default(0)
        .interact()?;
    let mode = if mode == 0 {
        crate::rebase::RebaseMode::Merge
    } else {
        crate::rebase::RebaseMode::Replace
    };
    println!(
        "Files both sides changed differently will be saved for you to look at, never overwritten."
    );
    let report = crate::rebase::rebase(&crate::rebase::RebaseOptions {
        share,
        into,
        mode,
        no_progress,
        ..Default::default()
    })?;
    if report.aborted {
        println!("Nothing was changed.");
    }
    Ok(())
}

fn update_wizard() -> Result<()> {
    let channel = Select::new()
        .with_prompt("Update to which channel?")
        .items(&[
            "Stable (recommended)",
            "Nightly (newest code, may be buggy)",
            "Cancel",
        ])
        .default(0)
        .interact()?;
    let channel = match channel {
        0 => crate::update::Channel::Stable,
        1 => crate::update::Channel::Nightly,
        _ => return Ok(()),
    };
    let report = crate::update::run_update(&crate::update::UpdateOptions {
        channel: Some(channel),
        check_only: false,
    })?;
    if report.installed {
        println!("Restart PatchPouch to use the new version.");
    }
    Ok(())
}

fn send_wizard(cwd: &Path) -> Result<()> {
    let pack_path = ask_path("Path to the finished package (.zip)", cwd)?;
    let folder = ask_path("Which project folder holds your saved contacts?", cwd)?;
    crate::send::send_package(
        &folder,
        &crate::send::SendOptions {
            pack: pack_path,
            to: None,
            channel: None,
            from_name: None,
        },
    )?;
    Ok(())
}

fn connect_wizard(cwd: &Path) -> Result<()> {
    let folder = ask_path("Which project folder should remember these details?", cwd)?;
    crate::send::setup_wizard(&folder)?;
    Ok(())
}
