#!/usr/bin/env python3
"""Package a PatchPouch binary into a release archive and checksum file.

Used identically by the GitHub Actions and GitLab CI release jobs so both
publish exactly the same assets:

    patchpouch-<label>-<os>-<arch>.zip       (Windows)
    patchpouch-<label>-<os>-<arch>.tar.gz     (Linux / macOS)

Each archive contains the executable at its root plus the LICENSE file.

Usage:
    package_release.py pack --binary target/release/patchpouch \
        --label 0.1.0 --os linux --arch x86_64 --out-dir dist
    package_release.py checksums dist        # writes dist/SHA256SUMS
"""

import argparse
import hashlib
import os
import sys
import tarfile
import zipfile

LICENSE_SOURCE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "LICENSE"
)


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pack(args):
    exe_name = "patchpouch.exe" if args.os == "windows" else "patchpouch"
    ext = ".zip" if args.os == "windows" else ".tar.gz"
    arch_label = "arm64" if args.arch in ("arm64", "aarch64") else args.arch
    archive_name = f"patchpouch-{args.label}-{args.os}-{arch_label}{ext}"
    archive_path = os.path.join(args.out_dir, archive_name)
    os.makedirs(args.out_dir, exist_ok=True)

    if ext == ".zip":
        with zipfile.ZipFile(
            archive_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9
        ) as zf:
            zf.write(args.binary, arcname=exe_name)
            if os.path.isfile(LICENSE_SOURCE):
                zf.write(LICENSE_SOURCE, arcname="LICENSE")
    else:
        with tarfile.open(archive_path, "w:gz", compresslevel=9) as tf:
            tf.add(args.binary, arcname=exe_name)
            if os.path.isfile(LICENSE_SOURCE):
                tf.add(LICENSE_SOURCE, arcname="LICENSE")

    print(f"{archive_name}  {os.path.getsize(archive_path)} bytes")
    return archive_path


def checksums(directory):
    names = sorted(
        name
        for name in os.listdir(directory)
        if name.startswith("patchpouch-")
        and (name.endswith(".zip") or name.endswith(".tar.gz"))
    )
    if not names:
        print(f"no release archives in {directory}", file=sys.stderr)
        return 1
    lines = []
    for name in names:
        lines.append(f"{sha256_of(os.path.join(directory, name))}  {name}")
    out_path = os.path.join(directory, "SHA256SUMS")
    with open(out_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"wrote {out_path} ({len(lines)} entries)")
    return 0


def main():
    parser = argparse.ArgumentParser(prog="package_release")
    sub = parser.add_subparsers(dest="command", required=True)

    pack_parser = sub.add_parser("pack")
    pack_parser.add_argument("--binary", required=True)
    pack_parser.add_argument("--label", required=True)
    pack_parser.add_argument(
        "--os", required=True, choices=["windows", "linux", "macos"]
    )
    pack_parser.add_argument(
        "--arch", required=True, choices=["x86_64", "aarch64", "arm64"]
    )
    pack_parser.add_argument("--out-dir", default="dist")

    sum_parser = sub.add_parser("checksums")
    sum_parser.add_argument("directory")

    args = parser.parse_args()
    if args.command == "pack":
        pack(args)
        return 0
    return checksums(args.directory)


if __name__ == "__main__":
    sys.exit(main())
