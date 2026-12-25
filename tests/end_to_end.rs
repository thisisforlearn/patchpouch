//! End-to-end tests: set up a project, simulate a contributor editing a copy,
//! pack, then merge back into the developer project.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use patchpouch::merge::{merge, ConflictMode, MergeOptions};
use patchpouch::model::Role;
use patchpouch::pack::{pack, PackOptions};
use patchpouch::project::{init_project, InitOptions};
use patchpouch::scan::ScanOptions;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn read(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).unwrap()
}

fn exists(root: &Path, rel: &str) -> bool {
    root.join(rel).exists()
}

fn init(root: &Path) {
    init_project(
        root,
        &InitOptions {
            role: Role::Dev,
            name: Some("demo".into()),
            force: false,
            store_files: true,
            scan: ScanOptions::default(),
        },
        None,
    )
    .unwrap();
}

/// Copy a project like a developer would send it, without the content store.
fn copy_project(src: &Path, dst: &Path) {
    copy_project_inner(src, dst, false)
}

/// Same, but keeps `.patchpouch/store` so packages can carry base content.
fn copy_project_with_store(src: &Path, dst: &Path) {
    copy_project_inner(src, dst, true)
}

fn copy_project_inner(src: &Path, dst: &Path, include_store: bool) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        if path.is_dir() {
            if !include_store
                && (name_str == "store" || name_str == "backups" || name_str == "journal")
            {
                continue;
            }
            copy_project_inner(&path, &dst.join(&name), include_store);
        } else {
            fs::copy(&path, dst.join(&name)).unwrap();
        }
    }
}

fn merge_options(package: PathBuf, into: &Path, mode: ConflictMode) -> MergeOptions {
    MergeOptions {
        package,
        into: into.to_path_buf(),
        yes: true,
        dry_run: false,
        on_conflict: mode,
        force: false,
        run_test: None,
        scan: ScanOptions::default(),
        no_progress: true,
        auto_init: true,
        max_file_size: 64 * 1024 * 1024,
        max_total_bytes: 512 * 1024 * 1024,
    }
}

#[test]
fn full_roundtrip_then_undo() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "main.txt", "line1\nline2\nline3\n");
    write(&dev, "old.txt", "old\n");
    write(&dev, "keep.txt", "keep\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "main.txt", "LINE1\nline2\nline3\n");
    write(&contributor, "new.txt", "brand new\n");
    fs::remove_file(contributor.join("old.txt")).unwrap();

    let package = tmp.path().join("pkg.patchpouch.zip");
    let opts = PackOptions {
        root: contributor.clone(),
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    };
    let report = pack(&opts).unwrap();
    assert_eq!(report.entries, 3, "one modified, one added, one deleted");
    assert!(package.is_file());

    let merge_report = merge(&merge_options(package.clone(), &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(merge_report.conflicts, 0);
    assert_eq!(merge_report.applied, 3);
    assert_eq!(read(&dev, "main.txt"), "LINE1\nline2\nline3\n");
    assert_eq!(read(&dev, "new.txt"), "brand new\n");
    assert!(!exists(&dev, "old.txt"));

    // Merging the same package again must be a no-op.
    let again = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(again.applied, 0);
    assert_eq!(again.skipped, 3);

    // Undo restores the project exactly.
    let undone = patchpouch::merge::undo_last(&dev).unwrap();
    assert!(undone.is_some());
    assert_eq!(read(&dev, "main.txt"), "line1\nline2\nline3\n");
    assert_eq!(read(&dev, "old.txt"), "old\n");
    assert!(!exists(&dev, "new.txt"));
}

#[test]
fn clean_three_way_merge_keeps_both_sides() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    let base = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n";
    write(&dev, "code.txt", base);
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(
        &contributor,
        "code.txt",
        "1\nTWO\n3\n4\n5\n6\n7\n8\n9\n10\n",
    );

    // The developer edits a far-away line after the copy was sent.
    write(&dev, "code.txt", "1\n2\n3\n4\n5\n6\n7\n8\nNINE\n10\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    let report = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(report.conflicts, 0);
    assert_eq!(
        read(&dev, "code.txt"),
        "1\nTWO\n3\n4\n5\n6\n7\n8\nNINE\n10\n"
    );
}

#[test]
fn conflicting_edit_is_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "app.txt", "alpha\nbeta\ngamma\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "app.txt", "alpha\nCONTRIBUTOR\ngamma\n");
    write(&contributor, "safe.txt", "safe change\n");

    // Developer edits the same line.
    write(&dev, "app.txt", "alpha\nDEVELOPER\ngamma\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    // Default: abort and touch nothing.
    let report = merge(&merge_options(package.clone(), &dev, ConflictMode::Abort)).unwrap();
    assert!(report.aborted);
    assert_eq!(report.conflicts, 1);
    assert_eq!(read(&dev, "app.txt"), "alpha\nDEVELOPER\ngamma\n");
    assert!(!exists(&dev, "safe.txt"));

    // Review mode: apply the clean file, keep the conflict, save copies.
    let report = merge(&merge_options(package, &dev, ConflictMode::Review)).unwrap();
    assert_eq!(report.conflicts, 1);
    assert_eq!(read(&dev, "app.txt"), "alpha\nDEVELOPER\ngamma\n");
    assert_eq!(read(&dev, "safe.txt"), "safe change\n");
    let review = report.review_dir.expect("review folder");
    assert!(review.join("app.txt.ours").is_file());
    assert!(review.join("app.txt.theirs").is_file());
    assert!(review.join("app.txt.base").is_file());
    assert!(review.join("app.txt.merged").is_file());
    assert!(review.join("REPORT.md").is_file());
}

#[test]
fn without_base_it_refuses_to_guess() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "f.txt", "one\ntwo\nthree\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "f.txt", "one\nTWO\nthree\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        include_base: false,
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    // Developer changes the file and the content store is gone: no base.
    write(&dev, "f.txt", "one\ntwo\nTHREE\n");
    fs::remove_dir_all(dev.join(".patchpouch").join("store")).unwrap();

    let report = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(report.conflicts, 1);
    assert_eq!(read(&dev, "f.txt"), "one\ntwo\nTHREE\n");
}

#[test]
fn package_for_another_project_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "a.txt", "hello\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    // Pretend the copy belongs to a different project.
    let config_path = contributor.join(".patchpouch").join("config.json");
    let mut config: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
    config["project_id"] = serde_json::json!("11111111-2222-3333-4444-555555555555");
    fs::write(&config_path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    write(&contributor, "a.txt", "hello changed\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    let err = merge(&merge_options(package.clone(), &dev, ConflictMode::Abort)).unwrap_err();
    assert!(format!("{err:#}").contains("belongs to project"));
    assert_eq!(read(&dev, "a.txt"), "hello\n");

    let mut opts = merge_options(package, &dev, ConflictMode::Abort);
    opts.force = true;
    merge(&opts).unwrap();
    assert_eq!(read(&dev, "a.txt"), "hello changed\n");
}

#[test]
fn ignored_junk_is_not_packed() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "src.rs", "fn main() {}\n");
    write(&dev, ".gitignore", "secret.log\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "target/debug/junk.bin", "junk");
    write(&contributor, "node_modules/pkg/index.js", "junk");
    write(&contributor, "secret.log", "ignored");
    write(&contributor, "src.rs", "fn main() { println!(\"hi\"); }\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    let report = pack(&PackOptions {
        root: contributor,
        out: Some(package),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(report.entries, 1, "only src.rs should be sent");
}

#[test]
fn corrupt_package_is_rejected() {
    use std::io::Read;
    use zip::write::SimpleFileOptions;
    use zip::{ZipArchive, ZipWriter};

    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "f.txt", "original\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "f.txt", "changed\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    // Rewrite the archive with tampered file content.
    let mut archive = ZipArchive::new(fs::File::open(&package).unwrap()).unwrap();
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let name = entry.name().to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name == "files/f.txt" {
            data = b"tamperd\n".to_vec(); // same length, different content
        }
        entries.push((name, data));
    }
    drop(archive);
    let mut out = fs::File::create(&package).unwrap();
    {
        let mut zw = ZipWriter::new(&mut out);
        for (name, data) in entries {
            zw.start_file(name, SimpleFileOptions::default()).unwrap();
            zw.write_all(&data).unwrap();
        }
        zw.finish().unwrap();
    }

    let err = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap_err();
    assert!(format!("{err:#}").contains("corrupted"));
    assert_eq!(read(&dev, "f.txt"), "original\n");
}

#[test]
fn unsafe_paths_in_a_package_are_rejected() {
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "f.txt", "x\n");
    init(&dev);

    let content = b"evil\n";
    let hash = patchpouch::util::hash_bytes(content);
    let manifest = serde_json::json!({
        "schema": 1,
        "tool": "patchpouch",
        "tool_version": "0.1.0",
        "package_id": "evil-package",
        "created_at": "2026-01-01T00:00:00Z",
        "project": {"name": "demo"},
        "stats": {"entries": 1, "new_bytes": 5, "base_bytes": 0, "deleted": 0},
        "entries": [{
            "path": "../evil.txt",
            "kind": "added",
            "new_hash": hash,
            "size": 5,
            "base_included": false,
            "binary": false
        }]
    });
    let package = tmp.path().join("evil.zip");
    {
        let file = fs::File::create(&package).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&serde_json::to_vec(&manifest).unwrap())
            .unwrap();
        zw.start_file("files/../evil.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(content).unwrap();
        zw.finish().unwrap();
    }

    let err = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap_err();
    assert!(format!("{err:#}").contains("unsafe path"));
    assert!(!tmp.path().join("evil.txt").exists());
}

#[test]
fn binary_conflict_is_kept_for_review() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    fs::write(dev.join("img.bin"), [0u8, 1, 2, 3, 4]).unwrap();
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    fs::write(contributor.join("img.bin"), [0u8, 9, 9, 9, 9]).unwrap();
    fs::write(dev.join("img.bin"), [0u8, 7, 7, 7, 7]).unwrap();

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    let report = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(report.conflicts, 1);
    assert_eq!(fs::read(dev.join("img.bin")).unwrap(), vec![0, 7, 7, 7, 7]);
}

#[test]
fn oversized_baselined_file_is_not_sent_as_a_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "big.txt", "small\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "big.txt", &"x".repeat(500));

    let package = tmp.path().join("pkg.patchpouch.zip");
    let report = pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        scan: ScanOptions {
            max_file_size: 100,
            ..Default::default()
        },
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    // Nothing changed that can be sent: the file was skipped, not deleted.
    assert!(report.out.is_none());
    assert!(!package.exists());
    assert!(report.skipped.iter().any(|s| s.path == "big.txt"));
}

#[test]
fn review_mode_saves_conflicts_even_when_nothing_is_applicable() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "f.txt", "a\nb\nc\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "f.txt", "a\nCONTRIBUTOR\nc\n");
    write(&dev, "f.txt", "a\nDEVELOPER\nc\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    let report = merge(&merge_options(package, &dev, ConflictMode::Review)).unwrap();
    assert_eq!(report.conflicts, 1);
    assert_eq!(report.applied, 0);
    let review = report
        .review_dir
        .expect("review folder even with no clean files");
    assert!(review.join("f.txt.ours").is_file());
    assert!(review.join("f.txt.theirs").is_file());
    assert!(review.join("f.txt.merged").is_file());
}

#[test]
fn merging_a_three_way_merged_file_twice_is_a_noop() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "code.txt", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(
        &contributor,
        "code.txt",
        "1\nTWO\n3\n4\n5\n6\n7\n8\n9\n10\n",
    );
    write(&dev, "code.txt", "1\n2\n3\n4\n5\n6\n7\n8\nNINE\n10\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    let first = merge(&merge_options(package.clone(), &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(first.conflicts, 0);
    assert_eq!(first.applied, 1);

    let second = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(second.conflicts, 0, "re-merging must not invent a conflict");
    assert_eq!(second.applied, 0, "re-merging must not write again");
    assert_eq!(second.skipped, 1);
}

#[test]
fn undo_refuses_to_discard_edits_made_after_the_merge() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "base.txt", "base\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "new.txt", "from contributor\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();
    merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();

    write(&dev, "new.txt", "edited after the merge\n");
    let err = patchpouch::merge::undo_last(&dev).unwrap_err();
    assert!(format!("{err:#}").contains("changed after the merge"));
    assert_eq!(read(&dev, "new.txt"), "edited after the merge\n");
}

#[test]
fn package_can_carry_its_base_when_the_developer_store_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "code.txt", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project_with_store(&dev, &contributor);
    write(
        &contributor,
        "code.txt",
        "1\nTWO\n3\n4\n5\n6\n7\n8\n9\n10\n",
    );
    write(&dev, "code.txt", "1\n2\n3\n4\n5\n6\n7\n8\nNINE\n10\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    let report = pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();
    assert!(report.base_bytes > 0, "the package should carry the base");

    // Simulate a developer without local history.
    fs::remove_dir_all(dev.join(".patchpouch").join("store")).unwrap();

    let merged = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap();
    assert_eq!(merged.conflicts, 0);
    assert_eq!(
        read(&dev, "code.txt"),
        "1\nTWO\n3\n4\n5\n6\n7\n8\nNINE\n10\n"
    );
}

#[test]
fn file_and_folder_with_the_same_name_are_rejected() {
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();

    let content = b"x";
    let hash = patchpouch::util::hash_bytes(content);
    let entry = |path: &str| {
        serde_json::json!({
            "path": path,
            "kind": "added",
            "new_hash": hash,
            "size": 1,
            "base_included": false,
            "binary": false
        })
    };
    let manifest = serde_json::json!({
        "schema": 1,
        "tool": "patchpouch",
        "tool_version": "0.1.0",
        "package_id": "prefix-conflict",
        "created_at": "2026-01-01T00:00:00Z",
        "project": {"name": "demo"},
        "stats": {"entries": 2, "new_bytes": 2, "base_bytes": 0, "deleted": 0},
        "entries": [entry("a"), entry("a/b")]
    });
    let package = tmp.path().join("prefix.zip");
    {
        let file = fs::File::create(&package).unwrap();
        let mut zw = ZipWriter::new(file);
        zw.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(&serde_json::to_vec(&manifest).unwrap())
            .unwrap();
        zw.start_file("files/a", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(content).unwrap();
        zw.start_file("files/a/b", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(content).unwrap();
        zw.finish().unwrap();
    }

    let err = merge(&merge_options(package, &dev, ConflictMode::Abort)).unwrap_err();
    assert!(format!("{err:#}").contains("file/folder conflict"));
}

#[test]
fn snapshot_makes_a_shareable_zip_with_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "index.html", "<h1>hi</h1>\n");
    init(&dev);
    write(&dev, "index.html", "<h1>changed</h1>\n");

    let out = tmp.path().join("share.zip");
    let report = patchpouch::pack::snapshot(&patchpouch::pack::SnapshotOptions {
        root: dev.clone(),
        out: Some(out.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();
    assert!(report.out.is_file());

    // The share file contains the project and the metadata, not the store.
    let archive = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
    let names: Vec<String> = archive.file_names().map(|s| s.to_string()).collect();
    assert!(names.contains(&"index.html".to_string()));
    assert!(names.contains(&".patchpouch/config.json".to_string()));
    assert!(names.contains(&".patchpouch/baseline.json".to_string()));
    assert!(!names.iter().any(|n| n.contains("/store/")));
}

#[test]
fn prune_history_cannot_be_tricked_into_deleting_outside_backups() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "f.txt", "x\n");
    init(&dev);

    // A victim folder outside the backups directory.
    let victim = dev.join("victim");
    fs::create_dir_all(&victim).unwrap();
    write(&victim, "keep.txt", "precious\n");

    // A crafted journal whose id tries to escape via "..".
    let journal_dir = dev.join(".patchpouch").join("journal");
    fs::create_dir_all(&journal_dir).unwrap();
    let crafted = journal_dir.join("crafted.json");
    fs::write(
        &crafted,
        r#"{"schema":1,"id":"../../victim","package_id":"evil","created_at":"2020-01-01T00:00:00Z","actions":[],"undone":false}"#,
    )
    .unwrap();

    let (journals, backups) = patchpouch::project::prune_history(&dev, 0, 0).unwrap();
    assert_eq!((journals, backups), (0, 0));
    assert!(crafted.is_file(), "crafted journal must be left alone");
    assert_eq!(read(&victim, "keep.txt"), "precious\n");
}

fn snapshot_zip(root: &Path, out: &Path) {
    patchpouch::pack::snapshot(&patchpouch::pack::SnapshotOptions {
        root: root.to_path_buf(),
        out: Some(out.to_path_buf()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();
}

fn rebase_options(
    share: &Path,
    into: &Path,
    mode: patchpouch::rebase::RebaseMode,
) -> patchpouch::rebase::RebaseOptions {
    patchpouch::rebase::RebaseOptions {
        share: share.to_path_buf(),
        into: into.to_path_buf(),
        mode,
        on_conflict: ConflictMode::Review,
        yes: true,
        dry_run: false,
        force: false,
        scan: ScanOptions::default(),
        no_progress: true,
        max_file_size: patchpouch::scan::DEFAULT_MAX_FILE_SIZE,
    }
}

/// Dev project at v1, a contributor copy with edits, then dev moves to v2
/// and snapshots again. Returns (tmp, contributor, share_v2).
fn rebase_scenario(tmp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "keep.txt", "keep\n");
    write(&dev, "mine.txt", "base mine\n");
    write(&dev, "both.txt", "base both\nline2\n");
    write(&dev, "devonly.txt", "base devonly\n");
    write(&dev, "gone.txt", "gone base\n");
    init(&dev);

    let contributor = tmp.path().join("contributor");
    copy_project(&dev, &contributor);
    write(&contributor, "mine.txt", "my edit\n");
    write(&contributor, "both.txt", "my both\nline2\n");
    write(&contributor, "mynew.txt", "mine new\n");

    // The developer moves on and shares again.
    write(&dev, "both.txt", "dev both\nline2\n");
    write(&dev, "devonly.txt", "dev updated\n");
    write(&dev, "devnew.txt", "from dev\n");
    fs::remove_file(dev.join("gone.txt")).unwrap();
    let share_v2 = tmp.path().join("share-v2.zip");
    snapshot_zip(&dev, &share_v2);
    (contributor, share_v2)
}

#[test]
fn rebase_merge_mode_keeps_contributor_edits_and_takes_dev_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let (contributor, share_v2) = rebase_scenario(&tmp);

    let report = patchpouch::rebase::rebase(&rebase_options(
        &share_v2,
        &contributor,
        patchpouch::rebase::RebaseMode::Merge,
    ))
    .unwrap();

    assert!(report.baseline_updated);
    assert_eq!(report.conflicts, 1, "both.txt changed on both sides");
    assert_eq!(read(&contributor, "mine.txt"), "my edit\n");
    assert_eq!(read(&contributor, "mynew.txt"), "mine new\n");
    assert_eq!(read(&contributor, "devonly.txt"), "dev updated\n");
    assert_eq!(read(&contributor, "devnew.txt"), "from dev\n");
    assert!(!exists(&contributor, "gone.txt"));
    // The clashing file keeps the contributor version, with copies saved.
    assert_eq!(read(&contributor, "both.txt"), "my both\nline2\n");
    let review = report.review_dir.expect("conflict copies");
    assert!(review.join("both.txt.ours").is_file());
    assert!(review.join("both.txt.theirs").is_file());

    // Afterwards, status shows only the contributor's own remaining edits
    // against the new baseline.
    let status = patchpouch::project::status(
        &contributor,
        &patchpouch::scan::ScanOptions::default(),
        None,
    )
    .unwrap();
    let mut paths: Vec<&str> = status.changes.iter().map(|c| c.path.as_str()).collect();
    paths.sort_unstable();
    assert_eq!(paths, vec!["both.txt", "mine.txt", "mynew.txt"]);
}

#[test]
fn rebase_dry_run_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (contributor, share_v2) = rebase_scenario(&tmp);
    let baseline_before =
        fs::read_to_string(contributor.join(".patchpouch/baseline.json")).unwrap();

    let mut opts = rebase_options(
        &share_v2,
        &contributor,
        patchpouch::rebase::RebaseMode::Merge,
    );
    opts.dry_run = true;
    let report = patchpouch::rebase::rebase(&opts).unwrap();

    assert!(report.dry_run);
    assert!(!report.baseline_updated);
    assert_eq!(read(&contributor, "mine.txt"), "my edit\n");
    assert_eq!(read(&contributor, "devonly.txt"), "base devonly\n");
    assert!(!exists(&contributor, "devnew.txt"));
    assert_eq!(
        fs::read_to_string(contributor.join(".patchpouch/baseline.json")).unwrap(),
        baseline_before
    );
}

#[test]
fn rebase_replace_mode_restores_contributor_edits_on_new_share() {
    let tmp = tempfile::tempdir().unwrap();
    let (contributor, share_v2) = rebase_scenario(&tmp);

    let report = patchpouch::rebase::rebase(&rebase_options(
        &share_v2,
        &contributor,
        patchpouch::rebase::RebaseMode::Replace,
    ))
    .unwrap();

    assert!(report.baseline_updated);
    assert_eq!(read(&contributor, "mine.txt"), "my edit\n");
    assert_eq!(read(&contributor, "both.txt"), "my both\nline2\n");
    assert_eq!(read(&contributor, "devonly.txt"), "dev updated\n");
    assert_eq!(read(&contributor, "devnew.txt"), "from dev\n");
    assert!(!exists(&contributor, "gone.txt"));
}

#[test]
fn rebase_rejects_a_share_from_another_project() {
    let tmp = tempfile::tempdir().unwrap();
    let (contributor, _share_v2) = rebase_scenario(&tmp);

    let other = tmp.path().join("other");
    fs::create_dir_all(&other).unwrap();
    write(&other, "x.txt", "x\n");
    patchpouch::project::init_project(
        &other,
        &patchpouch::project::InitOptions {
            role: Role::Dev,
            name: Some("other-project".into()),
            force: false,
            store_files: false,
            scan: ScanOptions::default(),
        },
        None,
    )
    .unwrap();
    let foreign = tmp.path().join("foreign.zip");
    snapshot_zip(&other, &foreign);

    let err = patchpouch::rebase::rebase(&rebase_options(
        &foreign,
        &contributor,
        patchpouch::rebase::RebaseMode::Merge,
    ))
    .unwrap_err();
    assert!(format!("{err:#}").contains("belongs to project"));
    assert_eq!(read(&contributor, "mine.txt"), "my edit\n");
}

#[test]
fn snapshot_embeds_dev_contacts_in_share_and_config() {
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "a.txt", "hello\n");
    init(&dev);

    let out = tmp.path().join("share.zip");
    patchpouch::pack::snapshot(&patchpouch::pack::SnapshotOptions {
        root: dev.clone(),
        out: Some(out.clone()),
        contact_email: Some("dev@example.com".into()),
        contact_whatsapp: Some("+91 98765-43210".into()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    // The share carries the contacts inside its config.
    let mut archive = zip::ZipArchive::new(fs::File::open(&out).unwrap()).unwrap();
    let mut config_text = String::new();
    archive
        .by_name(".patchpouch/config.json")
        .unwrap()
        .read_to_string(&mut config_text)
        .unwrap();
    let config: serde_json::Value = serde_json::from_str(&config_text).unwrap();
    assert_eq!(config["contact_email"], "dev@example.com");
    assert_eq!(config["contact_whatsapp"], "919876543210");

    // And the developer's own config remembers them for next time.
    let saved = patchpouch::project::load_config(&dev).unwrap().unwrap();
    assert_eq!(saved.contact_email.as_deref(), Some("dev@example.com"));
    assert_eq!(saved.contact_whatsapp.as_deref(), Some("919876543210"));
}
