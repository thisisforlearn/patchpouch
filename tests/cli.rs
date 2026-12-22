//! CLI-level smoke tests: the binary starts, reports versions, reads packages
//! and uses the documented exit codes.

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;

use patchpouch::model::Role;
use patchpouch::pack::{pack, PackOptions};
use patchpouch::project::{init_project, InitOptions};
use patchpouch::scan::ScanOptions;

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn cargo_bin() -> Command {
    Command::cargo_bin("patchpouch").unwrap()
}

#[test]
fn version_and_help_work() {
    cargo_bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("patchpouch"));
    cargo_bin()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("merge"))
        .stdout(predicate::str::contains("pack"));
}

#[test]
fn info_reads_a_package() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "a.txt", "hello\n");
    init_project(
        &dev,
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

    let contributor = tmp.path().join("contributor");
    fs::create_dir_all(&contributor).unwrap();
    fs::copy(dev.join("a.txt"), contributor.join("a.txt")).unwrap();
    fs::create_dir_all(contributor.join(".patchpouch")).unwrap();
    fs::copy(
        dev.join(".patchpouch/config.json"),
        contributor.join(".patchpouch/config.json"),
    )
    .unwrap();
    fs::copy(
        dev.join(".patchpouch/baseline.json"),
        contributor.join(".patchpouch/baseline.json"),
    )
    .unwrap();
    write(&contributor, "a.txt", "hello changed\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    cargo_bin()
        .args(["info", package.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("a.txt"))
        .stdout(predicate::str::contains("changed"));
}

#[test]
fn check_exits_two_on_conflict() {
    let tmp = tempfile::tempdir().unwrap();
    let dev = tmp.path().join("dev");
    fs::create_dir_all(&dev).unwrap();
    write(&dev, "f.txt", "one\ntwo\nthree\n");
    init_project(
        &dev,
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

    let contributor = tmp.path().join("contributor");
    fs::create_dir_all(&contributor).unwrap();
    for rel in [
        "f.txt",
        ".patchpouch/config.json",
        ".patchpouch/baseline.json",
    ] {
        let src = dev.join(rel);
        let dst = contributor.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(src, dst).unwrap();
    }
    write(&contributor, "f.txt", "one\nCONTRIBUTOR\nthree\n");
    write(&dev, "f.txt", "one\nDEVELOPER\nthree\n");

    let package = tmp.path().join("pkg.patchpouch.zip");
    pack(&PackOptions {
        root: contributor,
        out: Some(package.clone()),
        no_progress: true,
        ..Default::default()
    })
    .unwrap();

    cargo_bin()
        .args([
            "check",
            package.to_str().unwrap(),
            "--into",
            dev.to_str().unwrap(),
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("conflict"));

    // The dry run must not have touched the project.
    assert_eq!(
        fs::read_to_string(dev.join("f.txt")).unwrap(),
        "one\nDEVELOPER\nthree\n"
    );
}
