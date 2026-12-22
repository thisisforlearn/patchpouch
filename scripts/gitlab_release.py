#!/usr/bin/env python3
"""Publish a PatchPouch release to GitLab (generic packages + a Release).

Runs inside the GitLab CI `release` job with the job token. For every
archive in dist/ it uploads a generic package file under
patchpouch/<label>/ and then creates (or updates) the GitLab Release for
the tag with download links to those files.

Environment (set by GitLab CI):
    CI_API_V4_URL       e.g. https://gitlab.com/api/v4
    CI_PROJECT_ID       numeric project id
    CI_PROJECT_PATH     e.g. neko-meow/patchpouch
    CI_JOB_TOKEN        job token
    CI_SERVER_URL       e.g. https://gitlab.com

Usage:
    gitlab_release.py --dist dist --tag v0.1.0 --label 0.1.0
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

PACKAGE_NAME = "patchpouch"


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class GitLab:
    def __init__(self):
        self.api = os.environ.get("CI_API_V4_URL", "https://gitlab.com/api/v4").rstrip(
            "/"
        )
        self.project_id = os.environ["CI_PROJECT_ID"]
        self.token = os.environ["CI_JOB_TOKEN"]

    def request(self, method, path, body=None, content_type=None):
        url = f"{self.api}/projects/{self.project_id}{path}"
        data = None
        headers = {"JOB-TOKEN": self.token}
        if body is not None:
            data = body
            if content_type:
                headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req) as resp:
                raw = resp.read()
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", "replace")
            print(f"{method} {path} -> {err.code}: {raw[:400]}", file=sys.stderr)
            raise

    def upload_package_file(self, label, filename, data):
        path = f"/packages/generic/{PACKAGE_NAME}/{label}/{filename}"
        self.request("PUT", path, body=data, content_type="application/octet-stream")
        print(f"uploaded {filename}")

    def download_url(self, label, filename):
        return (
            f"{self.api}/projects/{self.project_id}/packages/generic/"
            f"{PACKAGE_NAME}/{label}/{filename}"
        )


def main():
    parser = argparse.ArgumentParser(prog="gitlab_release")
    parser.add_argument("--dist", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()

    names = sorted(
        name
        for name in os.listdir(args.dist)
        if name.startswith("patchpouch-")
        and (name.endswith(".zip") or name.endswith(".tar.gz"))
    )
    if not names:
        print(f"no release archives in {args.dist}", file=sys.stderr)
        return 1

    sums_path = os.path.join(args.dist, "SHA256SUMS")
    with open(sums_path, "w", encoding="utf-8", newline="\n") as handle:
        for name in names:
            handle.write(f"{sha256_of(os.path.join(args.dist, name))}  {name}\n")
    names.append("SHA256SUMS")

    gitlab = GitLab()
    links = []
    for name in names:
        with open(os.path.join(args.dist, name), "rb") as handle:
            gitlab.upload_package_file(args.label, name, handle.read())
        links.append(
            {
                "name": name,
                "url": gitlab.download_url(args.label, name),
                "filepath": f"/{name}",
            }
        )

    payload = {
        "tag_name": args.tag,
        "name": f"PatchPouch {args.tag}",
        "description": (
            f"PatchPouch {args.tag}\n\n"
            "Install (no dev tools needed):\n"
            "- Windows: winget install --id Vaibhav.PatchPouch, or the "
            "PowerShell one-liner in the README\n"
            "- Linux/macOS: the curl one-liner in the README\n\n"
            "Verify downloads against the SHA256SUMS file in this release."
        ),
        "assets": {"links": links},
    }
    body = json.dumps(payload).encode()
    try:
        gitlab.request("POST", "/releases", body=body, content_type="application/json")
        print(f"created release {args.tag}")
    except urllib.error.HTTPError as err:
        if err.code in (400, 409, 422):
            update = dict(payload)
            update.pop("tag_name", None)
            gitlab.request(
                "PUT",
                f"/releases/{urllib.parse.quote(args.tag, safe='')}",
                body=json.dumps(update).encode(),
                content_type="application/json",
            )
            print(f"release {args.tag} refreshed")
        else:
            raise
    return 0


if __name__ == "__main__":
    sys.exit(main())
