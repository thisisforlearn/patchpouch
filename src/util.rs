//! Small shared helpers: hashing, safe relative paths, atomic writes, formatting.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use indicatif::{ProgressBar, ProgressStyle};

/// A progress bar that behaves like a no-op when progress is disabled.
pub fn progress_bar(len: u64, msg: &str, enabled: bool) -> ProgressBar {
    if !enabled {
        let bar = ProgressBar::hidden();
        bar.set_length(len);
        return bar;
    }
    let bar = ProgressBar::new(len);
    let style = ProgressStyle::with_template(
        "{msg}\n{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
    )
    .map(|s| s.progress_chars("=>-"))
    .unwrap_or_else(|_| ProgressStyle::default_bar());
    bar.set_style(style);
    bar.set_message(msg.to_string());
    bar.enable_steady_tick(std::time::Duration::from_millis(100));
    bar
}

/// BLAKE3 as lowercase hex. Fast enough to hash whole projects on a laptop.
pub fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Hash a reader without loading it all into memory.
pub fn hash_reader<R: Read>(mut reader: R) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn hash_path(path: &Path) -> io::Result<String> {
    hash_reader(File::open(path)?)
}

/// A hash as stored in manifests and the content store: 64 lowercase hex chars.
pub fn is_valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Reject anything that could escape the project directory or clobber metadata
/// when a package is applied. Paths are always stored with `/` separators.
pub fn validate_rel_path(path: &str) -> Result<()> {
    if path.is_empty() {
        bail!("empty path");
    }
    if path.len() > 4096 {
        bail!("path is too long ({})", path.len());
    }
    if path.contains('\\') {
        bail!("path contains a backslash; packages must use '/' separators");
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains("//") {
        bail!("path has an empty segment");
    }
    // Path::components() silently drops interior "." segments, so check the
    // raw string before parsing.
    for segment in path.split('/') {
        if segment == "." || segment == ".." {
            bail!("'.' and '..' segments are not allowed");
        }
    }
    if path.chars().any(|c| c.is_control()) {
        bail!("path contains control characters");
    }
    let p = Path::new(path);
    if p.is_absolute() {
        bail!("absolute path is not allowed");
    }
    for comp in p.components() {
        match comp {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                if name == "." || name == ".." {
                    bail!("'.' and '..' are not allowed");
                }
                // Reserved metadata names are refused at any depth, not just
                // the first component: nested repos and metadata folders exist.
                let lower = name.to_ascii_lowercase();
                if matches!(lower.as_str(), ".patchpouch" | ".git" | ".hg" | ".svn") {
                    bail!("path points into reserved metadata directory '{name}'");
                }
                if cfg!(windows) {
                    validate_windows_component(&name)?;
                }
            }
            Component::CurDir => bail!("'.' path components are not allowed"),
            _ => bail!("path must stay inside the project directory"),
        }
    }
    Ok(())
}

fn validate_windows_component(name: &str) -> Result<()> {
    if name.ends_with('.') || name.ends_with(' ') {
        bail!("Windows does not allow names ending with a dot or space: '{name}'");
    }
    if name.contains(':') {
        bail!("Windows does not allow ':' in file names: '{name}'");
    }
    if let Some(bad) = name
        .chars()
        .find(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        bail!("Windows does not allow '{bad}' in file names: '{name}'");
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        bail!("'{name}' is a reserved Windows file name");
    }
    Ok(())
}

/// Convert a path below `root` into a validated, `/`-separated string.
pub fn rel_to_slash(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .with_context(|| format!("{} is not inside {}", path.display(), root.display()))?;
    let mut out = String::new();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            bail!("unexpected path component in {}", rel.display());
        };
        let part = part
            .to_str()
            .with_context(|| format!("path is not valid UTF-8: {}", rel.display()))?;
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(part);
    }
    validate_rel_path(&out)?;
    Ok(out)
}

/// Join a validated relative path onto a root directory.
pub fn join_rel(root: &Path, rel: &str) -> Result<PathBuf> {
    validate_rel_path(rel)?;
    Ok(root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR)))
}

/// Heuristic used for merge decisions: NUL bytes or invalid UTF-8 mean binary.
pub fn is_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(8192)];
    if probe.contains(&0u8) {
        return true;
    }
    std::str::from_utf8(probe).is_err()
}

/// Write a file via a temporary sibling + rename so a crash never leaves a
/// half-written source file behind.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("could not create {}", parent.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("could not create a temporary file in {}", parent.display()))?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("could not replace {}", path.display()))?;
    sync_parent_dir(parent);
    Ok(())
}

#[cfg_attr(not(unix), allow(unused_variables))]
fn sync_parent_dir(parent: &Path) {
    #[cfg(unix)]
    match File::open(parent) {
        Ok(dir) => {
            if let Err(err) = dir.sync_all() {
                eprintln!("warning: could not sync {}: {err}", parent.display());
            }
        }
        Err(err) => eprintln!(
            "warning: could not open {} for syncing: {err}",
            parent.display()
        ),
    }
}

/// Copy a file into place atomically.
pub fn atomic_copy(src: &Path, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .with_context(|| format!("{} has no parent directory", dst.display()))?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut input = File::open(src).with_context(|| format!("could not open {}", src.display()))?;
    io::copy(&mut input, &mut tmp)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(dst).map_err(|e| e.error)?;
    sync_parent_dir(parent);
    let mode = file_mode(&fs::metadata(src)?);
    set_mode(dst, mode)?;
    Ok(())
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn timestamp_compact() -> String {
    Utc::now().format("%Y%m%d-%H%M%S").to_string()
}

pub fn short_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_string()
}

/// Human readable byte count (KiB/MiB/GiB, powers of 1024).
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(unix)]
pub fn file_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
pub fn file_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: Option<u32>) -> Result<()> {
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        // Never let a package set setuid/setgid/sticky bits.
        fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o777))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: Option<u32>) -> Result<()> {
    // Windows has no executable bit; nothing to preserve.
    Ok(())
}

/// Normalize for case-insensitive filesystems when checking for collisions.
/// NFC matters on macOS: `é` and `e` + combining accent are the same file.
/// On Linux those are legitimately distinct names, so leave them alone.
#[cfg(any(windows, target_os = "macos"))]
pub fn collision_key(path: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    path.nfc().collect::<String>().to_lowercase()
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn collision_key(path: &str) -> String {
    path.to_string()
}

/// Make sure a package path cannot escape the project through a symlinked or
/// junctioned parent directory. `root` must already be canonical.
pub fn check_path_containment(root: &Path, rel: &str) -> Result<()> {
    let mut current = root.to_path_buf();
    let mut deepest_existing = root.to_path_buf();
    for part in rel.split('/') {
        current.push(part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("refusing to follow the symlink {}", pretty_path(&current));
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        bail!(
                            "refusing to follow the reparse point {}",
                            pretty_path(&current)
                        );
                    }
                }
                deepest_existing = current.clone();
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| format!("could not inspect {}", current.display()))
            }
        }
    }

    let resolved = deepest_existing
        .canonicalize()
        .with_context(|| format!("could not resolve {}", deepest_existing.display()))?;
    if !resolved.starts_with(root) {
        bail!(
            "path '{rel}' escapes the project folder ({} is outside {})",
            pretty_path(&resolved),
            pretty_path(root)
        );
    }
    if let Ok(inner) = resolved.strip_prefix(root) {
        for comp in inner.components() {
            if let Component::Normal(name) = comp {
                let lower = name.to_string_lossy().to_ascii_lowercase();
                if matches!(lower.as_str(), ".patchpouch" | ".git" | ".hg" | ".svn") {
                    bail!("path '{rel}' resolves into reserved metadata");
                }
            }
        }
    }
    Ok(())
}

/// Compare two paths for identity without worrying about Windows' `\\?\`
/// prefix or case differences on case-insensitive filesystems.
pub fn same_path(a: &Path, b: &Path) -> bool {
    let (a, b) = (pretty_path(a), pretty_path(b));
    if cfg!(windows) || cfg!(target_os = "macos") {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

/// Strip control and bidirectional characters from untrusted text before it is
/// printed to a terminal or written into a report.
pub fn sanitize_text(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(c,
                    '\u{200E}' | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub fn shorten(text: &str, max_chars: usize) -> String {
    let clean = sanitize_text(text);
    if clean.chars().count() <= max_chars {
        clean
    } else {
        let mut out: String = clean.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

/// Filename heuristic for things that usually should not be sent around.
pub fn looks_sensitive(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    const EXACT: &[&str] = &[
        ".env",
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".htpasswd",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "credentials",
        "credentials.json",
        "secrets.json",
    ];
    EXACT.contains(&name.as_str())
        || name.starts_with(".env.")
        || name.starts_with("id_rsa")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.ends_with(".pfx")
        || name.ends_with(".keystore")
        || name.ends_with(".jks")
}

/// Human-friendly path for messages: on Windows, `canonicalize` adds a
/// `\\?\` prefix that is noise in the terminal.
pub fn pretty_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_paths() -> Result<()> {
        for p in ["a.txt", "src/lib.rs", "dir/sub/file name.md", ".env"] {
            validate_rel_path(p)?;
        }
        Ok(())
    }

    #[test]
    fn rejects_escapes_and_metadata() {
        for p in [
            "",
            "../evil",
            "a/../../evil",
            "/abs/path",
            "a\\b",
            "a/./b",
            "a//b",
            "a/b/",
            ".patchpouch/config.json",
            ".git/hooks/pre-commit",
            "sub/.git/config",
        ] {
            assert!(validate_rel_path(p).is_err(), "{p} should be rejected");
        }
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_oddities() {
        for p in ["CON", "dir/nul.txt", "trailing.", "trailing ", "colon:name"] {
            assert!(validate_rel_path(p).is_err(), "{p} should be rejected");
        }
    }

    #[test]
    fn hash_roundtrip() -> Result<()> {
        let bytes = b"hello world";
        let h = hash_bytes(bytes);
        assert_eq!(h, hash_reader(&bytes[..])?);
        assert!(is_valid_hash(&h));
        assert!(!is_valid_hash(&h.to_uppercase()));
        Ok(())
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn binary_detection() {
        assert!(!is_binary(b"plain text\n"));
        assert!(is_binary(b"abc\0def"));
    }
}
