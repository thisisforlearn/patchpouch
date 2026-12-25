//! Self-update: download the newest stable or nightly release from GitHub,
//! verify it against the release SHA256SUMS, and swap the running binary.
//!
//! The download uses `curl`, which ships with Windows 11, macOS and most
//! Linux distributions, so no extra dependency (or developer tooling) is
//! needed. The new binary must answer `--version` correctly before it is
//! allowed to replace the current one.

use std::fs::File;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use dialoguer::Select;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::util::{atomic_copy, set_mode};

pub const GITHUB_REPO: &str = "thisisforlearn/patchpouch";
const API_BASE: &str = "https://api.github.com/repos/thisisforlearn/patchpouch";
const USER_AGENT: &str = "PatchPouch-Updater";

/// Release tag this binary was built as, when CI sets it at compile time
/// (`PATCHPOUCH_RELEASE_TAG`). Local builds have no tag.
pub const BUILD_TAG: Option<&str> = option_env!("PATCHPOUCH_RELEASE_TAG");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Nightly,
}

impl Channel {
    pub fn label(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Nightly => "nightly",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    /// `None` asks the user (interactive terminal) or fails (non-interactive).
    pub channel: Option<Channel>,
    /// Only report what is available; do not install it.
    pub check_only: bool,
}

#[derive(Debug, Clone)]
pub struct UpdateReport {
    pub tag: String,
    pub channel: Channel,
    pub asset_name: String,
    pub already_current: bool,
    pub installed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    #[allow(dead_code)]
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub tag_name: String,
    pub prerelease: bool,
    pub assets: Vec<ReleaseAsset>,
}

/// The asset naming our release pipelines publish for this build target.
pub fn current_os_arch() -> Result<(&'static str, &'static str)> {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        bail!(
            "PatchPouch does not publish binaries for {} yet",
            std::env::consts::OS
        )
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        bail!(
            "PatchPouch does not publish binaries for {} yet",
            std::env::consts::ARCH
        )
    };
    Ok((os, arch))
}

pub fn pick_asset<'a>(release: &'a Release, os: &str, arch: &str) -> Result<&'a ReleaseAsset> {
    let suffix = if os == "windows" { ".zip" } else { ".tar.gz" };
    let wanted = format!("-{os}-{arch}{suffix}");
    release
        .assets
        .iter()
        .find(|a| a.name.starts_with("patchpouch-") && a.name.ends_with(&wanted))
        .with_context(|| format!("release {} has no binary for {os}-{arch}", release.tag_name))
}

/// SHA-256 of a file as lowercase hex. Release checksums are SHA-256, unlike
/// PatchPouch's internal BLAKE3 content hashes in `util`.
fn sha256_path(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("could not read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Find the expected hash for `filename` in a SHA256SUMS file body.
pub fn parse_checksums(text: &str, filename: &str) -> Option<String> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name.trim_start_matches('*') == filename {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn curl_missing_error(err: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(err).context(
        "could not run curl (it ships with Windows 11, macOS and most Linux systems).\n\
         Download the update manually from https://github.com/thisisforlearn/patchpouch/releases",
    )
}

/// Download a URL to a file with curl.
fn download(url: &str, dest: &Path) -> Result<()> {
    let status = Command::new("curl")
        .args(["-fsSL", "-A", USER_AGENT, "-o"])
        .arg(dest)
        .arg(url)
        .status()
        .map_err(curl_missing_error)?;
    if !status.success() {
        bail!("download failed: {url}");
    }
    Ok(())
}

/// Fetch a URL as text with curl.
fn fetch_text(url: &str) -> Result<String> {
    let output = Command::new("curl")
        .args(["-fsSL", "-A", USER_AGENT, url])
        .output()
        .map_err(curl_missing_error)?;
    if !output.status.success() {
        bail!(
            "request failed: {url} ({})",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout).context("server returned invalid text")
}

pub fn fetch_release(channel: Channel) -> Result<Release> {
    match channel {
        Channel::Stable => {
            let text = fetch_text(&format!("{API_BASE}/releases/latest"))?;
            serde_json::from_str(&text).context("could not read the latest release")
        }
        Channel::Nightly => {
            let text = fetch_text(&format!("{API_BASE}/releases?per_page=30"))?;
            let releases: Vec<Release> =
                serde_json::from_str(&text).context("could not read the release list")?;
            releases
                .into_iter()
                .find(|r| r.prerelease && r.tag_name.starts_with("nightly-"))
                .context("no nightly release found yet; try the stable channel")
        }
    }
}

fn resolve_channel(explicit: Option<Channel>) -> Result<Channel> {
    if let Some(channel) = explicit {
        return Ok(channel);
    }
    if !std::io::stdin().is_terminal() {
        bail!("pass --stable or --nightly to choose the update channel");
    }
    let choice = Select::new()
        .with_prompt("Update to which channel?")
        .items(&[
            "Stable (recommended)",
            "Nightly (newest code, may be buggy)",
            "Cancel",
        ])
        .default(0)
        .interact()?;
    match choice {
        0 => Ok(Channel::Stable),
        1 => Ok(Channel::Nightly),
        _ => bail!("update cancelled"),
    }
}

fn extract_binary(archive: &Path, os: &str, out_dir: &Path) -> Result<PathBuf> {
    if os == "windows" {
        let file = File::open(archive).context("could not open the downloaded archive")?;
        let mut zip = zip::ZipArchive::new(file).context("downloaded file is not a valid zip")?;
        let mut entry = zip
            .by_name("patchpouch.exe")
            .context("the archive does not contain patchpouch.exe")?;
        let exe = out_dir.join("patchpouch.exe");
        let mut out = File::create(&exe).context("could not write the new binary")?;
        std::io::copy(&mut entry, &mut out)?;
        Ok(exe)
    } else {
        let status = Command::new("tar")
            .args(["-xzf"])
            .arg(archive)
            .args(["-C"])
            .arg(out_dir)
            .arg("patchpouch")
            .status()
            .context("could not run tar (it ships with macOS and most Linux systems)")?;
        if !status.success() {
            bail!("could not extract the downloaded archive");
        }
        Ok(out_dir.join("patchpouch"))
    }
}

fn verify_runs(exe: &Path) -> Result<()> {
    set_mode(exe, Some(0o755))?;
    let output = Command::new(exe)
        .arg("--version")
        .output()
        .with_context(|| format!("could not run the downloaded binary {}", exe.display()))?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || !text.contains("patchpouch") {
        bail!("the downloaded binary did not run correctly; refusing to install it");
    }
    Ok(())
}

fn swap_binary(new_exe: &Path, current: &Path) -> Result<()> {
    let file_name = current
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "patchpouch".to_string());
    let staging = current.with_file_name(format!(".{file_name}.new"));
    atomic_copy(new_exe, &staging).with_context(|| {
        format!(
            "could not stage the new binary next to {}",
            current.display()
        )
    })?;
    set_mode(&staging, Some(0o755))?;

    #[cfg(windows)]
    {
        // A running .exe cannot be overwritten, but it can be renamed away.
        let mut backup = current.with_file_name(format!("{file_name}.old"));
        if backup.exists() {
            if let Err(err) = std::fs::remove_file(&backup) {
                eprintln!(
                    "warning: could not remove the stale backup {}: {err}",
                    backup.display()
                );
            }
        }
        if backup.exists() {
            backup = current.with_file_name(format!(
                "{file_name}.old-{}",
                crate::util::timestamp_compact()
            ));
        }
        std::fs::rename(current, &backup)
            .context("could not move the current binary aside for replacement")?;
        if let Err(err) = std::fs::rename(&staging, current) {
            if let Err(restore_err) = std::fs::rename(&backup, current) {
                eprintln!(
                    "warning: could not restore the old binary from {}: {restore_err}; it is kept there",
                    backup.display()
                );
            }
            return Err(err).context("could not install the new binary; the old one was restored");
        }
        if std::fs::remove_file(&backup).is_err() {
            eprintln!(
                "note: the old binary could not be deleted yet ({}); it is no longer used",
                backup.display()
            );
        }
    }
    #[cfg(not(windows))]
    {
        // Renaming over a running binary is atomic on Unix.
        std::fs::rename(&staging, current).context("could not install the new binary")?;
    }
    Ok(())
}

/// Run the self-update flow and report what happened.
pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    let channel = resolve_channel(opts.channel)?;
    let (os, arch) = current_os_arch()?;
    println!("Looking for the latest {} release...", channel.label());
    let release = fetch_release(channel)?;
    let asset = pick_asset(&release, os, arch)?.clone();

    let current_tag = BUILD_TAG.map(|t| t.to_string());
    match &current_tag {
        Some(tag) if *tag == release.tag_name => {
            println!(
                "PatchPouch is already at {}. Nothing to do.",
                release.tag_name
            );
            return Ok(UpdateReport {
                tag: release.tag_name,
                channel,
                asset_name: asset.name,
                already_current: true,
                installed: false,
            });
        }
        Some(tag) => println!(
            "Current: {tag}. Latest {}: {}.",
            channel.label(),
            release.tag_name
        ),
        None => println!("Latest {}: {}.", channel.label(), release.tag_name),
    }

    if opts.check_only {
        return Ok(UpdateReport {
            tag: release.tag_name,
            channel,
            asset_name: asset.name,
            already_current: false,
            installed: false,
        });
    }

    let sums = release
        .assets
        .iter()
        .find(|a| a.name == "SHA256SUMS")
        .context("this release has no SHA256SUMS file; refusing to install unverified code")?;

    let tmp = tempfile::tempdir().context("could not create a temporary folder")?;
    let archive_path = tmp.path().join(&asset.name);
    println!("Downloading {} ...", asset.name);
    download(&asset.browser_download_url, &archive_path)?;
    let sums_text = fetch_text(&sums.browser_download_url)?;
    let expected = parse_checksums(&sums_text, &asset.name)
        .with_context(|| format!("SHA256SUMS has no entry for {}", asset.name))?;
    let actual = sha256_path(&archive_path)?;
    if actual != expected {
        bail!(
            "checksum mismatch for {}: expected {expected}, got {actual}",
            asset.name
        );
    }
    println!("Checksum verified.");

    let extracted = extract_binary(&archive_path, os, tmp.path())?;
    verify_runs(&extracted)?;

    let current_exe = std::env::current_exe()
        .context("could not find the running PatchPouch binary")?
        .canonicalize()
        .context("could not resolve the running PatchPouch binary")?;
    swap_binary(&extracted, &current_exe)?;

    println!("PatchPouch updated to {}.", release.tag_name);
    Ok(UpdateReport {
        tag: release.tag_name,
        channel,
        asset_name: asset.name,
        already_current: false,
        installed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(name: &str) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            browser_download_url: format!("https://example.invalid/{name}"),
            size: 1,
        }
    }

    #[test]
    fn picks_the_matching_os_arch_asset() -> Result<()> {
        let release = Release {
            tag_name: "v0.1.0".into(),
            prerelease: false,
            assets: vec![
                asset("patchpouch-0.1.0-linux-x86_64.tar.gz"),
                asset("patchpouch-0.1.0-windows-x86_64.zip"),
                asset("patchpouch-0.1.0-windows-arm64.zip"),
                asset("SHA256SUMS"),
            ],
        };
        assert_eq!(
            pick_asset(&release, "windows", "x86_64")?.name,
            "patchpouch-0.1.0-windows-x86_64.zip"
        );
        assert_eq!(
            pick_asset(&release, "linux", "x86_64")?.name,
            "patchpouch-0.1.0-linux-x86_64.tar.gz"
        );
        assert!(pick_asset(&release, "macos", "arm64").is_err());
        Ok(())
    }

    #[test]
    fn parses_checksums() {
        let text = "abc123  patchpouch-x.zip\ndef456 *patchpouch-y.tar.gz\n";
        assert_eq!(
            parse_checksums(text, "patchpouch-x.zip").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            parse_checksums(text, "patchpouch-y.tar.gz").as_deref(),
            Some("def456")
        );
        assert_eq!(parse_checksums(text, "missing.zip"), None);
    }

    #[test]
    fn sha256_of_known_bytes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("data.bin");
        std::fs::write(&path, b"abc")?;
        assert_eq!(
            sha256_path(&path)?,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        Ok(())
    }

    #[test]
    fn parses_release_json() -> Result<()> {
        let json = r#"{
            "tag_name": "nightly-20261222",
            "prerelease": true,
            "assets": [
                {"name": "patchpouch-nightly-20261222-linux-x86_64.tar.gz",
                 "browser_download_url": "https://example.invalid/a.tar.gz", "size": 42}
            ]
        }"#;
        let release: Release = serde_json::from_str(json)?;
        assert_eq!(release.tag_name, "nightly-20261222");
        assert!(release.prerelease);
        assert_eq!(release.assets.len(), 1);
        Ok(())
    }
}
