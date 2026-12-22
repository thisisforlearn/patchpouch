#!/usr/bin/env python3
"""SlopShield engine: dependency-free slop/security gate for any repo.

Copyright (C) 2026 Vaibhav (SlopShield) - GNU GPL v3. See LICENSE.

Stdlib-only Python >= 3.11. Detects Rust / Python / Node / Go / C++ projects,
runs language-agnostic slop scans (secrets, conflict markers, debug leftovers,
TODO debt, oversized files), drives each ecosystem's formatter/linter/tests
when the toolchain is present, applies SAFE auto-fixes, builds on the current
OS, and packages release artifacts with checksums.

Config: .slopshield.yml (see docs/configuration.md). Missing config means
strict defaults. Downgrading a blocking rule requires a written reason and is
always echoed in the report - bypasses are never silent.
"""

import argparse
import fnmatch
import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    "target",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".slopshield-engine",
    ".slopshield-dist",
    ".slopshield-build",
    "dist",
    "build",
    "vendor",
    ".idea",
    ".vscode",
}
LOCKFILES = {
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "Gemfile.lock",
    "go.sum",
    "uv.lock",
    "flake.lock",
}
TEXT_EXTS = {
    ".py",
    ".rs",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".c",
    ".h",
    ".cpp",
    ".cc",
    ".cxx",
    ".hpp",
    ".hh",
    ".java",
    ".rb",
    ".php",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".md",
    ".txt",
    ".rst",
    ".cfg",
    ".ini",
    ".conf",
    ".xml",
    ".html",
    ".css",
    ".scss",
    ".sql",
    ".lua",
    ".pl",
    ".pm",
    ".r",
    ".swift",
    ".kt",
    ".scala",
    ".tf",
    ".dockerfile",
}
# Placeholder clearing is deliberately narrow (whole-value / prefix matches
# only): a broad substring heuristic would clear real passwords that merely
# contain words like "test" or "demo".
PLACEHOLDER_EXACT = {
    "true",
    "false",
    "null",
    "none",
    "changeme",
    "change-me",
    "example",
    "sample",
    "demo",
    "dummy",
    "fake",
    "mock",
    "placeholder",
    "redacted",
    "password",
    "password1",
    "your-password",
    "your_password",
}
PLACEHOLDER_PREFIXES = (
    "your-",
    "your_",
    "your ",
    "changeme",
    "change-me",
    "placeholder",
    "redacted",
    "<",
    "{{",
    "process.env",
    "os.environ",
    "os.getenv",
    "getenv(",
    "env(",
    "env.",
)
DEFAULT_RULES = {
    "secrets": "block",
    "conflict-markers": "block",
    "syntax": "block",
    "lint": "block",
    "format": "block",
    "debug-print": "warn",
    "todo": "warn",
    "large-file": "warn",
    "action-pinning": "block",
    "unsafe-exec": "block",
    "injection": "block",
    "buggy-code": "block",
    "error-swallowing": "warn",
}
SECRET_FILE_NAMES = {
    ".env",
    ".envrc",
    ".netrc",
    ".htpasswd",
    "credentials",
    "credentials.json",
    "service-account.json",
    "kubeconfig",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
}
SECRET_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore", ".p8", ".ppk", ".pkcs8")
ENV_ALLOWED = (".env.example", ".env.sample", ".env.template", ".env.dist")

_CRED_KEY = (
    r"(?:api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"aws[_-]?secret(?:[_-]?access[_-]?key)?|secret[_-]?key|secret|password|"
    r"passwd|pwd|passphrase|private[_-]?key|credentials?|token|bearer|"
    r"database[_-]?url|connection[_-]?string)"
)
SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"
        ),
    ),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{15,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("stripe-key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "slack-webhook",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Za-z0-9]{8,}/B[A-Za-z0-9]{8,}/[A-Za-z0-9]{20,}"
        ),
    ),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("sendgrid-key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("npm-token", re.compile(r"(?i)_authToken\s*[:=]\s*[^\s\"']{8,}")),
    (
        "private-key",
        re.compile(
            r"(?i)-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY"
            r"|PGP PRIVATE KEY BLOCK)-----"
            r"|PuTTY-User-Key"
            r"-File-"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    (
        "bearer-token",
        re.compile(r"(?i)\bAuthorization[\"']?\s*[:=]\s*[\"']?Bearer\s+[A-Za-z0-9_\-\.=]{10,}"),
    ),
    (
        # Quoted values: Python/JS/JSON/YAML-with-quotes, backticks,
        # prefixed keys (db_password, client_secret), f-string/r-string
        # prefixes all match.
        "generic-credential",
        re.compile(
            r"(?i)(?:^|[^A-Za-z0-9_-])[\"']?[A-Za-z0-9_\-]*?"
            + _CRED_KEY
            + r"[\"']?\s*[:=]\s*(?:[fFrRbBuU]{1,2})?([\"'`])((?:(?!\1).)+?)\1"
        ),
    ),
]
# Unquoted values are only trusted in config formats (YAML/INI/TOML/properties)
# where a bare value after ':'/'=' is data, not a variable reference.
GENERIC_UNQUOTED = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_\-]*?" + _CRED_KEY + r"\s*[:=]\s*([^\s#\"',;\]]{6,})"
)
UNQUOTED_VALUE_EXTS = {
    ".yml",
    ".yaml",
    ".toml",
    ".ini",
    ".cfg",
    ".properties",
    ".conf",
    ".sh",
    ".bash",
    ".txt",
    ".md",
}
DEBUG_PATTERNS = [
    (".py", re.compile(r"\b(?:breakpoint\s*\(|pdb\.set_trace\s*\(|ipdb\.set_trace\s*\()")),
    (".py", re.compile(r"(?<![\w.])print\s*\(")),
    ((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"), re.compile(r"\bconsole\.log\s*\(")),
    (".rs", re.compile(r"\bdbg!\s*\(")),
    (".go", re.compile(r"\bfmt\.Print(?:ln|f)?\s*\(")),
]
TODO_PATTERN = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")
# Dangerous execution sinks per language (Python is AST-checked precisely;
# everything here is ext-gated so other languages' strings stay clean).
UNSAFE_PATTERNS = [
    (
        (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\("),
    ),
    (
        (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        re.compile(r"\.innerHTML\s*=(?!=)|dangerouslySetInnerHTML|document\.write\s*\("),
    ),
    (".py", re.compile(r"verify\s*=\s*False|_create_unverified_context\s*\(")),
    ((".js", ".ts"), re.compile(r"rejectUnauthorized\s*:\s*false")),
    (".go", re.compile(r"InsecureSkipVerify\s*:\s*true")),
    (".php", re.compile(r"\beval\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|popen\s*\(")),
    (
        ".php",
        re.compile(r"(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)"),
    ),
    (
        (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".c++", ".cp"),
        re.compile(r"\bgets\s*\(|\bstrcpy\s*\(|\bstrcat\s*\(|\bvsprintf\s*\(|\bsprintf\s*\("),
    ),
    (
        (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".c++", ".cp"),
        re.compile(r"\bsystem\s*\(|\bpopen\s*\("),
    ),
    (".rs", re.compile(r"Command::new\s*\(\s*\"(?:sh|bash|zsh|cmd)\"|libc::system\s*\(")),
    (".go", re.compile(r"exec\.Command(?:Context)?\s*\(\s*\"(?:sh|bash|zsh|cmd)\"")),
    (".go", re.compile(r'"unsafe"|unsafe\.Pointer\s*\(')),
    (
        ".java",
        re.compile(
            r"Runtime\.getRuntime\(\)\.exec\s*\(|ProcessBuilder\s*\([^)]*\"(?:sh|bash|cmd)\""
        ),
    ),
    (".rb", re.compile(r"\beval\s*\(|instance_eval\s*\(|class_eval\s*\(")),
    ((".sh", ".bash", ".zsh"), re.compile(r"\beval\b|\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b")),
    (".cs", re.compile(r"Process\.Start\s*\([^)]*\"(?:cmd|powershell|bash|sh)\"")),
]
# Classic bug patterns per language (weak/dangerous primitives).
BUGGY_PATTERNS = [
    (".py", re.compile(r"hashlib\.(?:md5|sha1)\s*\(")),
    ((".js", ".ts"), re.compile(r"createHash\(\s*[\"'](?:md5|sha1)[\"']")),
    (".go", re.compile(r"\bmd5\.New\s*\(|\bsha1\.New\s*\(|\"math/rand\"")),
    (".php", re.compile(r"\bmd5\s*\(|\bsha1\s*\(")),
]
# SQL built by string manipulation instead of bound parameters.
INJECTION_PATTERNS = [
    re.compile(r"[fF][\"'][^\"'\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)", re.I),
    re.compile(
        r"[\"'][^\"'\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)[^\"'\n]*[\"']\s*(?:\+|%|\.)",
        re.I,
    ),
    re.compile(r"(?i)\.(?:execute|executemany|query|raw)\s*\([^)\n]*(?:\.format\(|\+\s*[A-Za-z_])"),
    re.compile(r"`[^`\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)[^`\n]*\$\{", re.I),
]
INJECTION_EXT_PATTERNS = [
    (".go", re.compile(r"Sprintf\s*\([^)\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)", re.I)),
    (".rs", re.compile(r"format!\s*\([^)\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)", re.I)),
    (
        (".c", ".cpp", ".cc", ".cxx", ".c++"),
        re.compile(r"sprintf\s*\([^)\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)", re.I),
    ),
    (
        ".php",
        re.compile(
            r"[\"'][^\"'\n]*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)[^\"'\n]*\$[A-Za-z_]"
        ),
    ),
]
# Empty catch blocks (JS/TS/Java/C#/C++).
EMPTY_CATCH_PATTERNS = [
    re.compile(r"\bcatch\s*(?:\([^)]*\)\s*)?\{\s*\}"),
    re.compile(r"\bcatch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}"),
    re.compile(r"\.catch\(\s*(?:\([^)]*\)\s*=>\s*)?\{\s*\}\s*\)"),
    re.compile(r"\.catch\(\s*\(\)\s*=>\s*\{\s*\}\s*\)"),
]
CONFLICT_PATTERN = re.compile(r"^(<{7,}|>{7,}|\|{7,})")

AI_RULES_BLOCK = """<!-- slopshield:ai-rules:start -->
## SlopShield rules for AI agents (do not remove this block)

Before you commit or push, run the SlopShield gate and fix every error:

- Run `python scripts/slopshield.py fix` (or the CI `slopshield` action) to
  apply safe formatting/fixes, then `python scripts/slopshield.py check`
  until it exits 0. Never commit while the gate is red.
- Never hard-code secrets, tokens, passwords, or private keys. Read them
  from environment variables. Never commit `.env`, `*.pem`, or key files.
  If a secret is already committed, stop and tell the human immediately.
- Pin every GitHub Action by full commit SHA with a `# vX.Y.Z` comment.
  Never use `@main`, `@latest`, or a floating branch in CI workflows.
- Format with the project formatter (ruff format, cargo fmt, gofmt,
  prettier) - never hand-format. Run the linter (ruff, clippy -D warnings,
  go vet) and fix what it reports instead of silencing it.
- No TODO/FIXME dumps, no commented-out code blocks, no debug prints
  (print/console.log/dbg!) left behind, no conflict markers, ever.
- Never execute strings as code (eval/exec/Function, os.system, subprocess
  with shell=True, pickle.loads, yaml.load without SafeLoader) and never
  build SQL/commands by concatenation or formatting - use bound parameters
  and argv lists. Never swallow errors (bare except, except:pass, empty
  catch). Avoid mutable default arguments and wildcard imports.
- If you downgrade or disable a SlopShield rule in `.slopshield.yml`,
  write a `reason:` explaining why. Silent bypasses fail review.
- Build and test on the target OS before claiming it works. Report real
  measured results, never invented performance numbers.
<!-- slopshield:ai-rules:end -->"""


@dataclass
class Issue:
    rule: str
    level: str
    path: str
    line: int | None
    message: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "level": self.level,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }


def _segments_match(pat_segs: list, path_segs: list) -> bool:
    """Segment-wise glob match: '*'/'?' never cross '/', '**' = 0+ segments."""
    if not pat_segs:
        return not path_segs
    head, rest = pat_segs[0], pat_segs[1:]
    if head == "**":
        return any(_segments_match(rest, path_segs[k:]) for k in range(len(path_segs) + 1))
    if not path_segs:
        return False
    return fnmatch.fnmatchcase(path_segs[0], head) and _segments_match(rest, path_segs[1:])


def _gitignore_match(patterns: list, rel_posix: str, is_dir: bool = False) -> bool:
    """Evaluate .gitignore patterns [(negated, dir_only, anchored, pattern)].

    Last matching pattern wins; negations re-include. A pattern matching a
    directory also matches everything under it. Case-sensitive, like git.
    """
    parts = rel_posix.split("/")
    result = False
    for negated, dir_only, anchored, pat in patterns:
        pat_segs = [s for s in pat.split("/") if s not in ("", ".")]
        if not pat_segs:
            continue
        matched = False
        # Try the full path, plus every ancestor prefix (dir patterns cover
        # their contents, e.g. 'build/' ignores build/x.o).
        for end in range(1, len(parts) + 1):
            prefix = parts[:end]
            is_last = end == len(parts)
            if dir_only and is_last and not is_dir:
                continue
            if anchored:
                hit = _segments_match(pat_segs, prefix)
            else:
                hit = any(_segments_match(pat_segs, prefix[k:]) for k in range(len(prefix)))
            if hit:
                matched = True
                break
        if matched:
            result = not negated
    return result


@dataclass
class Config:
    raw: dict = field(default_factory=dict)
    rules: dict = field(default_factory=dict)  # name -> (level, reason|None)
    downgrades: list = field(default_factory=list)
    ignore_paths: list = field(default_factory=list)
    gitignore_patterns: list = field(default_factory=list)
    os_list: list = field(default_factory=list)
    custom: dict = field(default_factory=dict)
    allow_custom: bool = False
    config_label: str = ".slopshield.yml"
    max_file_mb: float = 5.0
    errors: list = field(default_factory=list)  # config problems (exit 2)
    warnings: list = field(default_factory=list)

    def level(self, rule: str) -> str:
        return self.rules.get(rule, (DEFAULT_RULES.get(rule, "block"), None))[0]

    def is_explicitly_ignored(self, rel_posix: str) -> bool:
        """True only when an explicit config ignore_paths entry matches
        (owner-intended, e.g. the test fixture) - unlike .gitignore/hidden
        paths, whose secret-shaped hits block in check."""
        for pat in self.ignore_paths:
            if fnmatch.fnmatchcase(rel_posix, pat) or rel_posix.startswith(pat.rstrip("/") + "/"):
                return True
            if "/" not in pat and fnmatch.fnmatchcase(Path(rel_posix).name, pat):
                return True
        return False

    def is_ignored(self, rel_posix: str, is_dir: bool = False) -> bool:
        if _gitignore_match(self.gitignore_patterns, rel_posix, is_dir):
            return True
        for pat in self.ignore_paths:
            if fnmatch.fnmatchcase(rel_posix, pat) or rel_posix.startswith(pat.rstrip("/") + "/"):
                return True
            if "/" not in pat and fnmatch.fnmatchcase(Path(rel_posix).name, pat):
                return True
        return False


# --------------------------------------------------------------------------
# Minimal YAML subset parser (maps, scalar lists, flow lists, quoted scalars)
# --------------------------------------------------------------------------


def _strip_comment(line: str) -> str:
    in_s = in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def _split_flow(inner: str) -> list:
    """Split a flow-list body on commas that are outside quotes."""
    parts, cur = [], []
    in_s = in_d = False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_d and ch == "\\" and i + 1 < len(inner):
            cur.append(ch)
            cur.append(inner[i + 1])
            i += 2
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "," and not in_s and not in_d:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return [p for p in (part.strip() for part in parts) if p != ""]


def _scalar(token: str):
    token = token.strip()
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in _split_flow(inner)]
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        body = token[1:-1]
        if token[0] == '"':
            try:
                return json.loads(token)
            except (ValueError, json.JSONDecodeError):
                return body
        return body.replace("''", "'")
    low = token.lower()
    # Only true/false are booleans in this subset. YAML 1.1 also treats
    # on/off/yes/no as booleans, which would corrupt values like `level: off`.
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~", ""):
        return None
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        return token


def parse_yaml_subset(text: str) -> dict:
    """Parse the documented .slopshield.yml subset. Raises ValueError."""
    lines: list[tuple[int, str, int]] = []  # (indent, content, lineno)
    for n, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise ValueError(f"line {n}: tabs are not valid YAML indentation")
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.strip(), n))
    if not lines:
        return {}

    def parse_block(i: int, indent: int):
        if i >= len(lines):
            return None, i
        if lines[i][1].startswith("- ") or lines[i][1] == "-":
            items = []
            while (
                i < len(lines)
                and lines[i][0] == indent
                and (lines[i][1].startswith("- ") or lines[i][1] == "-")
            ):
                content = lines[i][1][1:].strip()
                lineno = lines[i][2]
                if not content:
                    if i + 1 < len(lines) and lines[i + 1][0] > indent:
                        val, i = parse_block(i + 1, lines[i + 1][0])
                        items.append(val)
                        continue
                    items.append(None)
                    i += 1
                elif ":" in content and not content.startswith(("[", "{", '"', "'")):
                    # Inline map item: "- key: value" + following deeper keys.
                    virtual = [(indent + 2, content, lineno)]
                    j = i + 1
                    while j < len(lines) and lines[j][0] > indent:
                        virtual.append(lines[j])
                        j += 1
                    saved = lines
                    sub = _parse_lines(virtual)
                    items.append(sub)
                    i = j
                    lines[:] = saved
                else:
                    items.append(_scalar(content))
                    i += 1
            return items, i
        mapping = {}
        while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("- "):
            content, lineno = lines[i][1], lines[i][2]
            if ":" not in content:
                raise ValueError(f"line {lineno}: expected 'key: value', got {content!r}")
            key, _, rest = content.partition(":")
            key = str(_scalar(key.strip()))
            if key in mapping:
                raise ValueError(f"line {lineno}: duplicate key {key!r}")
            rest = rest.strip()
            if rest:
                mapping[key] = _scalar(rest)
                i += 1
            elif i + 1 < len(lines) and lines[i + 1][0] > indent:
                val, i = parse_block(i + 1, lines[i + 1][0])
                mapping[key] = val
            elif (
                i + 1 < len(lines)
                and lines[i + 1][0] == indent
                and lines[i + 1][1].startswith("- ")
            ):
                val, i = parse_block(i + 1, indent)
                mapping[key] = val
            else:
                mapping[key] = None
                i += 1
        return mapping, i

    def _parse_lines(ls):
        # Parse a captured sub-list with a fresh recursive call.
        outer = lines[:]
        lines[:] = ls
        try:
            val, _ = parse_block(0, ls[0][0]) if ls else (None, 0)
            return val
        finally:
            lines[:] = outer

    result, end = parse_block(0, lines[0][0])
    if end != len(lines):
        raise ValueError(f"line {lines[end][2]}: inconsistent indentation near {lines[end][1]!r}")
    if not isinstance(result, dict):
        raise ValueError("top level of config must be a mapping (key: value)")
    return result


def load_config(root: Path, config_path: Path | None) -> Config:
    cfg = Config()
    gitignore = root / ".gitignore"
    if gitignore.exists():
        try:
            for raw_line in gitignore.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                negated = line.startswith("!") and not line.startswith("\\!")
                if line.startswith(("\\!", "\\#")):
                    line = line[1:]
                dir_only = line.endswith("/")
                core = line.rstrip("/")
                anchored = "/" in core
                cfg.gitignore_patterns.append((negated, dir_only, anchored, core))
        except OSError:
            pass
    path = config_path or (root / ".slopshield.yml")
    cfg.config_label = path.name
    if not path.exists():
        cfg.raw = {}
        for name, lvl in DEFAULT_RULES.items():
            cfg.rules[name] = (lvl, None)
        if config_path is not None:
            cfg.warnings.append(
                f"config {path} not found - using strict defaults (pass a real "
                "path or --config-required to make this an error)"
            )
        return cfg
    try:
        raw = parse_yaml_subset(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        cfg.errors.append(f"invalid config {path}: {exc}")
        cfg.raw = {}
        for name, lvl in DEFAULT_RULES.items():
            cfg.rules[name] = (lvl, None)
        return cfg
    cfg.raw = raw
    for name, lvl in DEFAULT_RULES.items():
        cfg.rules[name] = (lvl, None)
    rules_raw = raw.get("rules") or {}
    if not isinstance(rules_raw, dict):
        cfg.errors.append("config 'rules' must be a mapping")
        rules_raw = {}
    for name, spec in rules_raw.items():
        if name not in DEFAULT_RULES:
            cfg.warnings.append(f"unknown rule {name!r} in config (ignored)")
            continue
        if isinstance(spec, dict):
            level = str(spec.get("level", "block")).lower()
            reason = spec.get("reason")
        else:
            level, reason = str(spec).lower(), None
        if level not in ("block", "warn", "off"):
            cfg.errors.append(f"rule {name!r}: level must be block|warn|off, got {level!r}")
            continue
        default = DEFAULT_RULES[name]
        if (
            default == "block"
            and level != "block"
            and (
                not isinstance(reason, str)
                or len(reason.strip()) < 4
                or reason.strip().lower() in ("...", "todo", "n/a", "none", "later", "fixme")
            )
        ):
            cfg.errors.append(
                f"rule {name!r} downgraded to {level} without a substantive "
                "'reason:' (a real explanation, not blank/one word) - "
                "write why in .slopshield.yml (silent bypasses are rejected)"
            )
            cfg.rules[name] = (level, reason if isinstance(reason, str) else None)
            continue
        cfg.rules[name] = (level, reason)
        if level != default:
            cfg.downgrades.append(
                f"{name}: {default} -> {level}" + (f" ({reason})" if reason else " (NO REASON)")
            )
    ignores = raw.get("ignore_paths") or []
    if isinstance(ignores, str):
        ignores = [ignores]
    if not isinstance(ignores, list) or not all(isinstance(x, str) and x.strip() for x in ignores):
        cfg.errors.append("config 'ignore_paths' must be a list of non-empty strings")
    else:
        cfg.ignore_paths = [x for x in ignores]
    os_raw = raw.get("os") or []
    if isinstance(os_raw, list) and all(isinstance(x, str) and x.strip() for x in os_raw):
        cfg.os_list = list(os_raw)
    elif isinstance(os_raw, str) and os_raw.strip():
        cfg.os_list = [os_raw]
    elif os_raw:
        cfg.errors.append("config 'os' must be a string or list of strings")
    custom = raw.get("custom") or {}
    if isinstance(custom, dict):
        for key, val in custom.items():
            if key not in ("build", "test", "lint", "fix"):
                cfg.errors.append(f"custom.{key}: unknown key (build|test|lint|fix)")
            elif not isinstance(val, str) or not val.strip():
                cfg.errors.append(f"custom.{key} must be a non-empty string command")
            else:
                cfg.custom[str(key)] = val
    else:
        cfg.errors.append("config 'custom' must be a mapping")
    max_mb_raw = raw.get("max_file_mb", 5.0)
    if (
        isinstance(max_mb_raw, bool)
        or not isinstance(max_mb_raw, (int, float))
        or not math.isfinite(max_mb_raw)
        or not (0 < float(max_mb_raw) <= 1000)
    ):
        cfg.errors.append("config 'max_file_mb' must be a finite number > 0")
    else:
        cfg.max_file_mb = float(max_mb_raw)
    known_top = {"version", "project_name", "os", "max_file_mb", "rules", "ignore_paths", "custom"}
    for key in raw:
        if key not in known_top:
            cfg.warnings.append(
                f"unknown top-level config key {key!r} (ignored; known: "
                + ", ".join(sorted(known_top))
                + ")"
            )
    if cfg.ignore_paths:
        cfg.downgrades.append(
            "ignore_paths: "
            + ", ".join(cfg.ignore_paths)
            + " (config-ignored paths are disclosed, not silent)"
        )
    return cfg


# --------------------------------------------------------------------------
# File walking / progress
# --------------------------------------------------------------------------


class Progress:
    def __init__(self, total: int, label: str, enabled: bool):
        self.total = max(total, 1)
        self.label = label
        # A \r progress bar is only sane on a real terminal: in CI logs or
        # pipes (2>&1 | jq) it corrupts merged-stream output.
        self.enabled = bool(
            enabled
            and sys.stderr.isatty()
            and not os.environ.get("CI")
            and os.environ.get("TERM") != "dumb"
        )
        self.done = 0
        self._last_pct = -1

    def step(self, n: int = 1) -> None:
        self.done += n
        if not self.enabled:
            return
        pct = int(100 * min(self.done, self.total) / self.total)
        if pct != self._last_pct and (pct % 5 == 0 or pct == 100):
            self._last_pct = pct
            bar = "#" * (pct // 5) + "-" * (20 - pct // 5)
            sys.stderr.write(f"\r[{bar}] {pct:3d}% {self.label} {self.done}/{self.total}")
            sys.stderr.flush()

    def finish(self) -> None:
        if self.enabled:
            sys.stderr.write("\r" + " " * 60 + "\r")
            sys.stderr.flush()


def iter_files(root: Path, cfg: Config):
    """Yield (abs_path, rel_posix) for every non-skipped file, sorted."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        kept = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            if d.startswith(".") and d not in (".github", ".gitlab"):
                continue
            rel_dir = (base / d).relative_to(root).as_posix()
            if cfg.is_ignored(rel_dir, is_dir=True):
                continue
            kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            if name == ".slopshield.py":
                # The downloaded engine itself (GitLab template) - never scan
                # the scanner (its own pattern strings are false positives).
                continue
            p = Path(dirpath) / name
            if p.is_symlink():
                # One policy everywhere (hash/fix/package already skip):
                # never read or write through a symlink.
                continue
            try:
                rel = p.relative_to(root).as_posix()
            except ValueError:
                continue
            if cfg.is_ignored(rel):
                continue
            out.append((p, rel))
    return out


def is_text_file(p: Path) -> bool:
    if p.suffix.lower() in TEXT_EXTS or p.name in ("Dockerfile", "Makefile", "LICENSE"):
        return True
    if p.suffix.lower() in LOCKFILES or p.name in LOCKFILES:
        return False
    try:
        with p.open("rb") as fh:
            return b"\0" not in fh.read(8192)
    except OSError:
        return False


def _decode_lossy(data: bytes) -> str:
    """Lossy decode for scanning only (never used for writing back)."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def iter_lines(p: Path):
    """Yield lines lossily decoded. Streaming for plain files (bounded
    memory); whole-file only for UTF-16 (detected by BOM, capped by caller
    file-size checks). Binary junk becomes replacement chars - ASCII secret
    shapes stay matchable, which is the point."""
    try:
        with p.open("rb") as fh:
            head = fh.read(2)
            fh.seek(0)
            if head in (b"\xff\xfe", b"\xfe\xff"):
                yield from _decode_lossy(fh.read()).splitlines()
                return
            for raw in fh:
                yield raw.decode("utf-8-sig", errors="replace").rstrip("\r\n")
    except OSError:
        return


def is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if len(low) < 6:
        return True
    if len(set(low)) == 1:
        return True
    if low in PLACEHOLDER_EXACT:
        return True
    if re.fullmatch(r"<[^>]+>", low):
        return True
    if low.startswith("${"):
        # ${VAR} is a placeholder; ${VAR:-RealFallback123} embeds a real
        # literal default and must NOT be cleared.
        body = low[2:].rstrip("}")
        for sep in (":-", ":=", ":?", "-"):
            if sep in body:
                fallback = body.split(sep, 1)[1].strip()
                if not fallback:
                    return True
                return is_placeholder(fallback)
        return True
    return any(low.startswith(p) for p in PLACEHOLDER_PREFIXES)


def is_secret_filename(name: str) -> bool:
    low = name.lower()
    if low in ENV_ALLOWED:
        return False
    if low in SECRET_FILE_NAMES or low == ".env" or low.endswith(".env"):
        return True
    if low.startswith(".env."):
        return True
    return low.endswith(SECRET_FILE_SUFFIXES)


# --------------------------------------------------------------------------
# Ecosystem detection
# --------------------------------------------------------------------------


def _manifest_dirs(root: Path, cfg: Config | None) -> dict:
    """Map ecosystem -> sorted relative dirs holding its manifest.

    Single pruned walk (depth <= 4): manifests in subdirectories count
    (monorepos), dependency trees and config-ignored paths (e.g. the test
    fixture) do not. Python/C++ also trigger on source extensions.
    """
    found: dict[str, list[str]] = {
        "python": [],
        "rust": [],
        "node": [],
        "go": [],
        "cpp": [],
    }
    cpp_exts = {".cpp", ".cc", ".cxx", ".c", ".hpp", ".hh", ".hxx", ".h", ".c++", ".cp"}

    def ignored(rel: str, is_dir: bool = False) -> bool:
        return cfg is not None and cfg.is_ignored(rel, is_dir=is_dir)

    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        rel_parts = () if base == root else base.relative_to(root).parts
        if len(rel_parts) > 4:
            dirnames[:] = []
            continue
        kept = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS or d == ".git":
                continue
            if d.startswith(".") and d not in (".github", ".gitlab"):
                continue
            rel_dir = (base / d).relative_to(root).as_posix()
            if ignored(rel_dir, is_dir=True):
                continue
            kept.append(d)
        dirnames[:] = kept
        rel_dir = "." if base == root else base.relative_to(root).as_posix()
        for name in filenames:
            low = name.lower()
            rel_file = name if base == root else f"{rel_dir}/{name}"
            if ignored(rel_file):
                continue
            eco_name = None
            if low == "cargo.toml":
                eco_name = "rust"
            elif low == "go.mod":
                eco_name = "go"
            elif low == "package.json":
                eco_name = "node"
            elif low == "cmakelists.txt":
                eco_name = "cpp"
            elif low in ("pyproject.toml", "setup.py", "requirements.txt"):
                eco_name = "python"
            if eco_name and rel_dir not in found[eco_name]:
                found[eco_name].append(rel_dir)
            suffix = Path(name).suffix.lower()
            if suffix == ".py" and rel_dir not in found["python"]:
                found["python"].append(rel_dir)
            elif suffix in cpp_exts and rel_dir not in found["cpp"]:
                found["cpp"].append(rel_dir)
    return {k: sorted(v) for k, v in found.items()}


def detect_ecosystems(root: Path, cfg: Config | None = None) -> dict:
    """Ecosystem booleans from _manifest_dirs (config-aware when cfg given)."""
    dirs = _manifest_dirs(root, cfg)
    return {k: bool(v) for k, v in dirs.items()}


def codeql_languages(eco: dict) -> list:
    mapping = {"python": "python", "node": "javascript-typescript", "go": "go", "cpp": "cpp"}
    return [mapping[k] for k, v in mapping.items() if eco.get(k) and k in mapping]


# --------------------------------------------------------------------------
# Subprocess helpers
# --------------------------------------------------------------------------


def run_cmd(cmd, cwd: Path, shell: bool = False) -> tuple[int, str]:
    """Run a command with output spooled to a temp file (bounded memory);
    only the last 64 KiB is returned as text."""
    try:
        env = {
            **os.environ,
            "NO_COLOR": "1",
            "CARGO_TERM_COLOR": "never",
            "CLICOLOR": "0",
            "TERM": "dumb",
        }
        with tempfile.TemporaryFile() as spool:
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                shell=shell,
                stdout=spool,
                stderr=subprocess.STDOUT,
                env=env,
            )
            try:
                rc = proc.wait(timeout=1800)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                return 124, f"command timed out after 1800s: {cmd!r}"
            except BaseException:
                proc.kill()
                proc.wait()
                raise
            spool.seek(0, os.SEEK_END)
            size = spool.tell()
            spool.seek(max(0, size - 65536))
            out = spool.read().decode("utf-8", errors="replace")
            return rc, out
    except OSError as exc:
        return 127, f"failed to run {cmd!r}: {exc}"


def custom_argv(command: str) -> list | None:
    """Parse a custom config command into argv (no shell features).
    Returns None when the string cannot be parsed safely."""
    try:
        argv = shlex.split(command, posix=(os.name != "nt"))
    except ValueError:
        return None
    return argv or None


def which_tool(name: str) -> list[str] | None:
    found = shutil.which(name)
    if found:
        return [found]
    if name == "ruff" and _module_available("ruff"):
        return [sys.executable, "-m", "ruff"]
    return None


def _module_available(mod: str) -> bool:
    # find_spec locates a module WITHOUT executing it (importing a probed
    # module from a cloned repo's sys.path would run planted code).
    import importlib.util

    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def npm_prefix() -> str:
    found = shutil.which("npm")
    return found if found else "npm"


def step_header(i: int, n: int, label: str, cmd_repr: str) -> None:
    sys.stderr.write(f"==> [{i}/{n}] {label}: {cmd_repr}\n")
    sys.stderr.flush()


# --------------------------------------------------------------------------
# Slop scan (language-agnostic, no external tools needed)
# --------------------------------------------------------------------------


def _ast_issues(path: Path, rel: str, add) -> None:
    """Precise Python bad-pattern checks via ast (parse only - the scanned
    code is NEVER executed). Syntax errors are left to the syntax rule."""
    import ast as _ast

    try:
        tree = _ast.parse(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, SyntaxError, ValueError):
        return
    for node in _ast.walk(tree):
        if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults) + [
                d for d in node.args.kw_defaults if d is not None
            ]
            for d in defaults:
                mutable = isinstance(
                    d, (_ast.List, _ast.Dict, _ast.Set, _ast.ListComp, _ast.DictComp, _ast.SetComp)
                ) or (
                    isinstance(d, _ast.Call)
                    and isinstance(d.func, _ast.Name)
                    and d.func.id in ("list", "dict", "set")
                )
                if mutable:
                    add(
                        "buggy-code",
                        rel,
                        node.lineno,
                        f"mutable default argument in {node.name}() - shared "
                        "across calls; use None and create inside",
                    )
        elif isinstance(node, _ast.ExceptHandler):
            if node.type is None:
                add(
                    "error-swallowing",
                    rel,
                    node.lineno,
                    "bare except: catches everything including "
                    "KeyboardInterrupt/SystemExit - catch specific exceptions",
                )
            elif node.body and all(isinstance(s, _ast.Pass) for s in node.body):
                add(
                    "error-swallowing",
                    rel,
                    node.lineno,
                    "exception swallowed (except: pass) - log it with context or handle it",
                )
        elif isinstance(node, _ast.ImportFrom):
            if any(a.name == "*" for a in node.names):
                add(
                    "buggy-code",
                    rel,
                    node.lineno,
                    "wildcard import (from x import *) hides what is really "
                    "available - import names explicitly",
                )
        elif isinstance(node, _ast.Call):
            func = node.func
            if isinstance(func, _ast.Name) and func.id in ("eval", "exec", "__import__"):
                add(
                    "unsafe-exec",
                    rel,
                    node.lineno,
                    f"dangerous {func.id}() call - never execute strings as "
                    "code; call the real function directly",
                )
            elif isinstance(func, _ast.Attribute):
                base = func.value.id if isinstance(func.value, _ast.Name) else None
                if base == "os" and func.attr in ("system", "popen"):
                    add(
                        "unsafe-exec",
                        rel,
                        node.lineno,
                        f"os.{func.attr}() spawns a shell from a string - "
                        "use subprocess with an argv list and shell=False",
                    )
                elif base == "pickle" and func.attr in ("loads", "load"):
                    add(
                        "unsafe-exec",
                        rel,
                        node.lineno,
                        "pickle.loads() on untrusted data executes arbitrary "
                        "code - use json or a safe format",
                    )
                elif base == "yaml" and func.attr == "load":
                    has_safe = any(
                        kw.arg == "Loader"
                        and isinstance(kw.value, _ast.Attribute)
                        and "Safe" in kw.value.attr
                        for kw in node.keywords
                    )
                    if not has_safe:
                        add(
                            "unsafe-exec",
                            rel,
                            node.lineno,
                            "yaml.load() without SafeLoader constructs arbitrary "
                            "objects - use yaml.safe_load()",
                        )
                elif base == "subprocess" and any(
                    kw.arg == "shell"
                    and isinstance(kw.value, _ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                ):
                    add(
                        "unsafe-exec",
                        rel,
                        node.lineno,
                        "subprocess with shell=True risks command injection - "
                        "pass an argv list with shell=False (default)",
                    )
        elif isinstance(node, _ast.Compare):
            operands = [node.left, *node.comparators]
            pairs = zip(node.ops, operands, operands[1:], strict=False)
            for op, a_node, b_node in pairs:
                for lit in (a_node, b_node):
                    if not isinstance(lit, _ast.Constant):
                        continue
                    if (
                        isinstance(op, (_ast.Is, _ast.IsNot))
                        and lit.value is not None
                        and type(lit.value) is not bool
                    ):
                        add(
                            "buggy-code",
                            rel,
                            node.lineno,
                            "'is'/'is not' with a literal compares identity, "
                            "not value - use == / !=",
                        )
                    elif isinstance(op, (_ast.Eq, _ast.NotEq)) and lit.value is None:
                        add(
                            "buggy-code",
                            rel,
                            node.lineno,
                            "comparing to None with ==/!= - use 'is None' / 'is not None'",
                        )


def scan_slop(
    root: Path,
    cfg: Config,
    progress: Progress,
    files: list | None = None,
    stats: dict | None = None,
) -> list[Issue]:
    issues: list[Issue] = []
    if stats is not None:
        stats.setdefault("suppressed_placeholder", 0)
        stats.setdefault("allow_suppressed", 0)
        stats.setdefault("ignored_secret_hits", 0)
        stats.setdefault("ignored_secret_examples", [])

    def add(rule, path, line, msg):
        level = cfg.level(rule)
        if level != "off":
            issues.append(Issue(rule, level, path, line, msg))

    if files is None:
        files = iter_files(root, cfg)
    if stats is not None:
        stats["files_scanned"] = len(files)
    big = cfg.max_file_mb * 1024 * 1024
    for path, rel in files:
        progress.step()
        name = path.name
        try:
            size = path.stat().st_size
        except OSError:
            size = None
        if size is not None and name not in LOCKFILES and size > big:
            add(
                "large-file",
                rel,
                None,
                f"file is {size / 1_048_576:.1f} MB "
                f"(limit {cfg.max_file_mb:g} MB) - move binaries/artefacts out of git",
            )
        if is_secret_filename(name):
            add(
                "secrets",
                rel,
                None,
                "secret-bearing file must not be committed (use env vars / a secret manager)",
            )
            continue
        suffix = path.suffix.lower()
        text_like = suffix in TEXT_EXTS or name in ("Dockerfile", "Makefile") or is_text_file(path)
        if not text_like:
            # Binary/unknown files: secret sweep only (lossy line decode).
            if size is not None and size <= 20 * 1024 * 1024:
                for idx, line in enumerate(iter_lines(path), 1):
                    for pat_name, pattern in SECRET_PATTERNS:
                        m = pattern.search(line)
                        if not m:
                            continue
                        if pat_name == "generic-credential" and is_placeholder(m.group(2) or ""):
                            continue
                        add("secrets", rel, idx, f"possible {pat_name} in non-text file")
                        break
            continue
        prev_line = ""
        for idx, line in enumerate(iter_lines(path), 1):
            if "slopshield:allow" in line:
                if stats is not None:
                    stats["allow_suppressed"] += 1
                prev_line = line
                continue
            # Joined-line view catches assignments split across lines.
            joined = line
            if prev_line.rstrip().endswith(("=", "(", "+", ",")):
                joined = prev_line + " " + line
            if CONFLICT_PATTERN.match(line):
                add("conflict-markers", rel, idx, "unresolved merge conflict marker")
            if rel == "action.yml" or (
                rel.startswith(".github/workflows/") and suffix in (".yml", ".yaml")
            ):
                uses_m = re.match(r"\s*(?:-\s*)?uses:\s*(\S+)", line)
                if uses_m:
                    uses = uses_m.group(1).strip("\"'")
                    if uses.startswith("./"):
                        pass  # local action/workflow runs at the caller's commit
                    elif uses.startswith("docker://"):
                        if not re.search(r"@sha256:[0-9a-f]{64}$", uses):
                            add(
                                "action-pinning",
                                rel,
                                idx,
                                f"docker action not pinned by sha256 digest: {uses}",
                            )
                    elif not re.search(r"@[0-9a-f]{40}$", uses):
                        add(
                            "action-pinning",
                            rel,
                            idx,
                            f"action not pinned by full commit SHA: {uses} "
                            "(pin uses: owner/action@<40-char-sha> # vX.Y.Z)",
                        )
            secret_hit = None
            for pat_name, pattern in SECRET_PATTERNS:
                m = pattern.search(joined)
                if not m:
                    continue
                if pat_name == "generic-credential":
                    value = m.group(2) or ""
                    if is_placeholder(value):
                        if stats is not None:
                            stats["suppressed_placeholder"] += 1
                        continue
                secret_hit = pat_name
                break
            if secret_hit is None and (
                suffix in UNQUOTED_VALUE_EXTS or name.lower().startswith(".env")
            ):
                m = GENERIC_UNQUOTED.search(joined)
                if m and not is_placeholder(m.group(1) or ""):
                    secret_hit = "generic-credential-unquoted"
                elif m and stats is not None:
                    stats["suppressed_placeholder"] += 1
            if secret_hit:
                add(
                    "secrets",
                    rel,
                    idx if joined == line else idx - 1,
                    f"possible {secret_hit} committed in source",
                )
            for pat_suffix, pattern in DEBUG_PATTERNS:
                suffixes = pat_suffix if isinstance(pat_suffix, tuple) else (pat_suffix,)
                if suffix in suffixes and pattern.search(line):
                    add("debug-print", rel, idx, "debug output left in source")
                    break
            todo = TODO_PATTERN.search(line)
            if todo:
                add("todo", rel, idx, f"debt marker {todo.group(1)} left in source")
            for pat_suffix, pattern in UNSAFE_PATTERNS:
                suffixes = pat_suffix if isinstance(pat_suffix, tuple) else (pat_suffix,)
                if suffix in suffixes and pattern.search(line):
                    add(
                        "unsafe-exec",
                        rel,
                        idx,
                        "dangerous code-execution sink (eval/Function/shell/unbounded "
                        "C string fn/TLS-verify-off) - never execute strings as code, "
                        "never inject raw HTML, use bounded APIs (snprintf/strncpy) "
                        "and argv lists",
                    )
                    break
            for pat_suffix, pattern in BUGGY_PATTERNS:
                suffixes = pat_suffix if isinstance(pat_suffix, tuple) else (pat_suffix,)
                if suffix in suffixes and pattern.search(line):
                    add(
                        "buggy-code",
                        rel,
                        idx,
                        "weak/broken primitive (md5/sha1/math-rand for anything "
                        "security-relevant) - use sha256+/crypto-secure randomness",
                    )
                    break
            inj = any(p.search(joined) for p in INJECTION_PATTERNS) or any(
                p.search(line)
                for pat_suffix, p in INJECTION_EXT_PATTERNS
                if suffix in (pat_suffix if isinstance(pat_suffix, tuple) else (pat_suffix,))
            )
            if inj:
                add(
                    "injection",
                    rel,
                    idx if joined == line else idx - 1,
                    "possible injection: query/command built by string formatting or "
                    "concatenation - use bound parameters / argv lists",
                )
            if suffix in (
                ".js",
                ".jsx",
                ".ts",
                ".tsx",
                ".mjs",
                ".cjs",
                ".java",
                ".cs",
                ".cpp",
                ".cc",
                ".cxx",
            ) and any(p.search(line) for p in EMPTY_CATCH_PATTERNS):
                add(
                    "error-swallowing",
                    rel,
                    idx,
                    "empty catch block swallows errors - log/handle the failure",
                )
            if suffix == ".go" and re.search(r"if\s+err\s*!=\s*nil\s*\{\s*\}", line):
                add(
                    "error-swallowing",
                    rel,
                    idx,
                    "empty error check (if err != nil {}) swallows the "
                    "failure - handle or return it",
                )
            if suffix == ".rs":
                is_test_path = any(
                    part in ("tests", "test", "examples", "benches") for part in Path(rel).parts
                )
                if not is_test_path and re.search(r"\.(?:unwrap|expect)\s*\(", line):
                    add(
                        "buggy-code",
                        rel,
                        idx,
                        "unwrap()/expect() panics on None/Err in production code - "
                        "propagate with ? or handle the case explicitly",
                    )
                if re.search(r"\blet\s+_\s*=", line):
                    add(
                        "error-swallowing",
                        rel,
                        idx,
                        "discarded result (let _ = ...) may hide an Err - "
                        "handle it or use the value",
                    )
            prev_line = line
        if suffix == ".py":
            _ast_issues(path, rel, add)
    _sweep_ignored_secrets(root, cfg, files, stats, add)
    return issues


_SWEEP_SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".slopshield-engine",
}


def _sweep_ignored_secrets(root, cfg, scanned_files, stats, add) -> None:
    """Secret shapes hiding in ignored/skipped paths.

    Paths the owner explicitly listed in ignore_paths (e.g. the test
    fixture) are disclosed in stats only. Hits under hidden dirs (.ssh/,
    .aws/, ...) BLOCK: a dot-directory is never a legitimate place for
    committed source, and the main walk prunes it. Hits in .gitignore'd or
    skipped trees are disclosed in stats and text output - blocking those
    would fail every local checkout with a normal untracked .env.
    """
    if stats is None:
        return
    scanned = {rel for _, rel in scanned_files}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SWEEP_SKIP_DIRS]
        for name in sorted(filenames):
            if name == ".slopshield.py":
                continue
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            try:
                rel = p.relative_to(root).as_posix()
            except ValueError:
                continue
            if rel in scanned:
                continue
            hit = is_secret_filename(name)
            if not hit:
                try:
                    if p.stat().st_size > 10 * 1024 * 1024:
                        continue
                except OSError:
                    continue
                # Full pattern sweep on ignored files (bounded size above).
                for line in iter_lines(p):
                    if any(pattern.search(line) for _, pattern in SECRET_PATTERNS):
                        hit = True
                        break
            if hit:
                stats["ignored_secret_hits"] += 1
                if len(stats["ignored_secret_examples"]) < 20:
                    stats["ignored_secret_examples"].append(rel)
                hidden = any(part.startswith(".") for part in Path(rel).parts[:-1])
                if hidden and not cfg.is_explicitly_ignored(rel):
                    add(
                        "secrets",
                        rel,
                        None,
                        "secret-shaped content in hidden path "
                        "(hidden paths must not hide committed secrets)",
                    )


def check_python_syntax(root: Path, cfg: Config, files: list | None = None) -> list[Issue]:
    issues = []
    level = cfg.level("syntax")
    if level == "off":
        return issues
    if files is None:
        files = iter_files(root, cfg)
    for path, rel in files:
        if path.suffix.lower() != ".py":
            continue
        try:
            compile(path.read_bytes(), str(path), "exec")
        except SyntaxError as exc:
            issues.append(
                Issue("syntax", level, rel, exc.lineno, f"Python syntax error: {exc.msg}")
            )
        except (OSError, ValueError) as exc:
            issues.append(Issue("syntax", level, rel, None, f"cannot read/compile: {exc}"))
    return issues


def _tool_issue(rule, cfg, rel, msg) -> Issue | None:
    level = cfg.level(rule)
    if level == "off":
        return None
    return Issue(rule, level, rel, None, msg)


def _unverified(cfg: Config, issues: list, what: str, tool: str) -> None:
    """A detected ecosystem whose toolchain is absent is unverified, not
    silently green (warn-level, never blocks a toolchain-less image)."""
    if cfg.level("lint") != "off" or cfg.level("format") != "off":
        issues.append(
            Issue(
                "lint",
                "warn",
                ".",
                None,
                f"{what} detected but {tool} not found - not verified",
            )
        )


def check_tools(
    root: Path,
    cfg: Config,
    eco: dict,
    tools: dict,
    files: list | None = None,
    manifests: dict | None = None,
    quiet: bool = False,
) -> list[Issue]:
    issues: list[Issue] = []
    sections = []
    if files is None:
        files = iter_files(root, cfg)
    if manifests is None:
        manifests = _manifest_dirs(root, cfg)

    def run_section(rule, label, cmd, shell=False, cwd=None):
        sections.append(label)
        if not quiet:
            sys.stderr.write(f"--- {label}: {' '.join(cmd) if isinstance(cmd, list) else cmd}\n")
        rc, out = run_cmd(cmd, cwd or root, shell=shell)
        if out.strip() and not quiet:
            sys.stderr.write(out[-4000:] + ("\n" if not out.endswith("\n") else ""))
        if rc != 0:
            iss = _tool_issue(rule, cfg, ".", f"{label} failed (exit {rc}) - see log above")
            if iss:
                issues.append(iss)
        return rc

    def chunks(seq, size=100):
        for k in range(0, len(seq), size):
            yield seq[k : k + size]

    # custom.lint overrides the LINT phase only - format checks still run.
    if cfg.level("lint") != "off" or cfg.level("format") != "off":
        if eco.get("python"):
            ruff = which_tool("ruff")
            if ruff:
                py_files = [rel for p, rel in files if p.suffix.lower() == ".py"]
                if cfg.level("lint") != "off" and not cfg.custom.get("lint"):
                    for part in chunks(py_files):
                        tools["ruff"] = True
                        run_section("lint", "ruff check", ruff + ["check", *part])
                if cfg.level("format") != "off":
                    for part in chunks(py_files):
                        tools["ruff"] = True
                        run_section(
                            "format", "ruff format --check", ruff + ["format", "--check", *part]
                        )
            else:
                _unverified(cfg, issues, "python", "ruff")
        if eco.get("rust"):
            if shutil.which("cargo"):
                for rel_dir in manifests.get("rust") or ["."]:
                    manifest = (
                        ["cargo", "fmt", "--check"]
                        if rel_dir == "."
                        else ["cargo", "fmt", "--check", "--manifest-path", f"{rel_dir}/Cargo.toml"]
                    )
                    if cfg.level("format") != "off":
                        tools["cargo"] = True
                        run_section("format", "cargo fmt --check", manifest)
                    if (
                        cfg.level("lint") != "off"
                        and not cfg.custom.get("lint")
                        and not os.environ.get("SLOPSHIELD_SKIP_CLIPPY")
                    ):
                        tools["cargo"] = True
                        clippy = ["cargo", "clippy", "--all-targets"]
                        if rel_dir != ".":
                            clippy += ["--manifest-path", f"{rel_dir}/Cargo.toml"]
                        clippy += ["--", "-D", "warnings"]
                        run_section("lint", "cargo clippy -D warnings", clippy)
            else:
                _unverified(cfg, issues, "rust", "cargo")
        if eco.get("go"):
            go_dirs = manifests.get("go") or []
            if shutil.which("gofmt") and shutil.which("go") and go_dirs:
                for rel_dir in go_dirs:
                    tools["go"] = True
                    go_files = [
                        rel
                        for p, rel in files
                        if p.suffix.lower() == ".go"
                        and (rel_dir == "." or rel == rel_dir or rel.startswith(rel_dir + "/"))
                    ]
                    if cfg.level("format") != "off" and go_files:
                        rc, out = run_cmd(["gofmt", "-l", *go_files], root)
                        unformatted = [ln.strip() for ln in out.splitlines() if ln.strip()]
                        if rc != 0:
                            iss = _tool_issue(
                                "format", cfg, ".", f"gofmt failed (exit {rc}) - see log above"
                            )
                            if iss:
                                issues.append(iss)
                                if not quiet:
                                    sys.stderr.write(out[-4000:] + "\n")
                        elif unformatted:
                            iss = _tool_issue(
                                "format",
                                cfg,
                                unformatted[0],
                                f"gofmt: {len(unformatted)} unformatted file(s): "
                                + ", ".join(unformatted[:5]),
                            )
                            if iss:
                                issues.append(iss)
                    if cfg.level("lint") != "off" and not cfg.custom.get("lint"):
                        run_section(
                            "lint",
                            "go vet ./...",
                            ["go", "vet", "./..."],
                            cwd=(root / rel_dir) if rel_dir != "." else root,
                        )
            else:
                _unverified(cfg, issues, "go", "go/gofmt")
        if eco.get("node"):
            pkg = _read_json(root / "package.json") or {}
            scripts = pkg.get("scripts") or {}
            if "lint" in scripts and shutil.which("npm"):
                tools["npm"] = True
                if cfg.level("lint") != "off" and not cfg.custom.get("lint"):
                    run_section(
                        "lint", "npm run lint", f'"{npm_prefix()}" run --silent lint', shell=True
                    )
            # Never execute a pre-existing node_modules/.bin/prettier: a PR
            # can commit that file and get code execution before any install.
            # Only a prettier resolved from PATH (installed by CI) runs.
            prettier_cmd = shutil.which("prettier")
            if prettier_cmd and cfg.level("format") != "off":
                js_files = [
                    rel
                    for p, rel in files
                    if p.suffix.lower()
                    in (
                        ".js",
                        ".jsx",
                        ".ts",
                        ".tsx",
                        ".mjs",
                        ".cjs",
                        ".json",
                        ".css",
                        ".md",
                        ".yml",
                        ".yaml",
                    )
                ]
                for part in chunks(js_files):
                    tools["prettier"] = True
                    run_section("format", "prettier --check", [prettier_cmd, "--check", *part])
        if eco.get("cpp") and which_tool("clang-format"):
            tools["clang-format"] = True
            srcs = [
                rel
                for p, rel in (files if files is not None else iter_files(root, cfg))
                if p.suffix.lower() in (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".c", ".h")
            ][:200]
            if srcs and cfg.level("format") != "off":
                for part in chunks(srcs):
                    run_section(
                        "format",
                        "clang-format --dry-run",
                        ["clang-format", "--dry-run", "--Werror", *part],
                    )
    if cfg.custom.get("lint") and cfg.level("lint") != "off":
        if not getattr(cfg, "allow_custom", False):
            iss = _tool_issue(
                "lint",
                cfg,
                ".",
                "custom.lint present but custom commands are not allowed "
                "(pass --allow-custom to trust this repo's config)",
            )
            if iss:
                issues.append(iss)
        else:
            argv = custom_argv(cfg.custom["lint"])
            if argv is None:
                iss = _tool_issue("lint", cfg, ".", "custom.lint could not be parsed as argv")
                if iss:
                    issues.append(iss)
            else:
                run_section("lint", "custom lint", argv)
    return issues


def _read_json(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


# --------------------------------------------------------------------------
# Commands: check / fix / build / package / detect / matrix / ai-rules
# --------------------------------------------------------------------------


def _baseline_fingerprint(issue: Issue) -> str:
    return hashlib.sha256(f"{issue.rule}|{issue.path}|{issue.message}".encode()).hexdigest()


def _load_baseline(path: Path) -> set | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        fps = data.get("fingerprints") if isinstance(data, dict) else data
        return set(fps) if isinstance(fps, list) else set()
    except (OSError, ValueError):
        return None


def _sarif_report(report: dict, cfg: Config) -> dict:
    rules = [
        {"id": name, "defaultConfiguration": {"level": "error" if lvl == "block" else "warning"}}
        for name, lvl in DEFAULT_RULES.items()
    ]
    results = []
    for i in report["issues"]:
        result = {
            "ruleId": i["rule"] if i["rule"] in DEFAULT_RULES else "secrets",
            "level": "error" if i["level"] == "block" else "warning",
            "message": {"text": i["message"]},
        }
        if i["path"] and i["path"] != ".":
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": i["path"]},
                        "region": {"startLine": i["line"] or 1},
                    }
                }
            ]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "slopshield", "version": VERSION, "rules": rules}},
                "results": results,
            }
        ],
    }


def cmd_check(
    root: Path,
    cfg: Config,
    as_json: bool = False,
    no_progress: bool = False,
    fmt: str = "text",
    quiet: bool = False,
    baseline: Path | None = None,
    write_baseline: Path | None = None,
    output: Path | None = None,
    sarif_output: Path | None = None,
) -> int:
    if fmt == "json":
        as_json = True
    if cfg.errors:
        for e in cfg.errors:
            sys.stderr.write(f"CONFIG ERROR: {e}\n")
    for w in cfg.warnings:
        sys.stderr.write(f"CONFIG WARNING: {w}\n")
    manifests = _manifest_dirs(root, cfg)
    eco = {k: bool(v) for k, v in manifests.items()}
    files = iter_files(root, cfg)
    progress = Progress(len(files), "scanning", not no_progress and not quiet and not as_json)
    stats: dict = {}
    issues = scan_slop(root, cfg, progress, files=files, stats=stats)
    progress.finish()
    issues += check_python_syntax(root, cfg, files=files)
    tools: dict = {}
    issues += check_tools(root, cfg, eco, tools, files=files, manifests=manifests, quiet=quiet)
    for w in cfg.warnings:
        issues.append(Issue("config", "warn", cfg.config_label, None, w))
    if not files:
        issues.append(
            Issue("config", "warn", ".", None, "no files scanned - is --root pointing at the repo?")
        )
    baseline_set = _load_baseline(baseline) if baseline else None
    if baseline is not None and baseline_set is None:
        issues.append(
            Issue(
                "config",
                "warn",
                str(baseline),
                None,
                "baseline file not found or invalid - nothing suppressed",
            )
        )
    baseline_suppressed = 0
    if baseline_set is not None:
        kept = []
        for i in issues:
            if _baseline_fingerprint(i) in baseline_set:
                baseline_suppressed += 1
            else:
                kept.append(i)
        issues = kept
    if write_baseline is not None:
        fps = sorted(_baseline_fingerprint(i) for i in issues)
        write_baseline.write_text(
            json.dumps({"tool": "slopshield", "version": VERSION, "fingerprints": fps}, indent=2)
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
    stats["baseline_suppressed"] = baseline_suppressed
    blocking = [i for i in issues if i.level == "block"]
    warnings = [i for i in issues if i.level == "warn"]
    report = {
        "ok": not blocking and not cfg.errors,
        "tool": "slopshield",
        "version": VERSION,
        "ecosystems": eco,
        "tools_used": tools,
        "downgrades": cfg.downgrades,
        "config_errors": cfg.errors,
        "stats": stats,
        "summary": {
            "block": len(blocking),
            "warn": len(warnings),
            "files_scanned": stats.get("files_scanned", len(files)),
        },
        "issues": [i.as_dict() for i in issues],
    }
    if sarif_output is not None:
        sarif_output.write_text(
            json.dumps(_sarif_report(report, cfg), indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    if fmt == "sarif":
        payload = json.dumps(_sarif_report(report, cfg), indent=2)
        if output is not None:
            output.write_text(payload + "\n", encoding="utf-8", newline="\n")
        else:
            print(payload)
    elif as_json:
        payload = json.dumps(report, indent=2)
        if output is not None:
            output.write_text(payload + "\n", encoding="utf-8", newline="\n")
        else:
            print(payload)
    else:
        gh_annotations = os.environ.get("GITHUB_ACTIONS") == "true"
        for i in issues:
            loc = f"{i.path}:{i.line}" if i.line else i.path
            print(f"[{i.level.upper()}] {i.rule} {loc} - {i.message}")
            if gh_annotations and i.path != ".":
                msg = i.message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
                kind = "error" if i.level == "block" else "warning"
                line_part = f",line={i.line}" if i.line else ""
                print(f"::{kind} file={i.path}{line_part},title={i.rule}::{msg}")
        for d in cfg.downgrades:
            print(f"[DOWNGRADE] {d}")
        if stats.get("ignored_secret_hits"):
            print(
                f"[DISCLOSED] {stats['ignored_secret_hits']} secret-shaped hit(s) in "
                f"ignored/hidden paths: {', '.join(stats.get('ignored_secret_examples') or [])}"
            )
        if stats.get("allow_suppressed"):
            print(
                f"[DISCLOSED] {stats['allow_suppressed']} line(s) suppressed via slopshield:allow"
            )
        if baseline_suppressed:
            print(f"[BASELINE] {baseline_suppressed} known issue(s) suppressed by baseline")
        print(
            f"slopshield check: {len(blocking)} blocking, {len(warnings)} warning(s), "
            f"{len(files)} files scanned, ecosystems="
            f"{','.join(k for k, v in eco.items() if v) or 'none'}"
        )
        if blocking:
            print(
                "FAIL: fix the blocking issues above (or run "
                "'python scripts/slopshield.py fix' for formatting/auto-fixable lint)."
            )
        else:
            print("PASS: no blocking slop found.")
    _write_step_summary(report)
    if cfg.errors:
        return 2
    return 1 if blocking else 0


def _md(text: str) -> str:
    return str(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _write_step_summary(report: dict) -> None:
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    lines = [
        "## SlopShield",
        "",
        f"- Result: **{'PASS' if report['ok'] else 'FAIL'}**",
        f"- Blocking: {report['summary']['block']} | Warnings: {report['summary']['warn']} "
        f"| Files scanned: {report['summary']['files_scanned']}",
        f"- Ecosystems: {', '.join(k for k, v in report['ecosystems'].items() if v) or 'none'}",
    ]
    if report["downgrades"]:
        lines += ["", "### Rule downgrades (visible by design)"]
        lines += [f"- `{_md(d)}`" for d in report["downgrades"]]
    stats = report.get("stats") or {}
    if stats.get("ignored_secret_hits"):
        lines += [
            "",
            f"- Ignored-path secret-shaped hits (disclosed, not scanned): "
            f"{stats['ignored_secret_hits']}",
        ]
    shown = [i for i in report["issues"] if i["level"] == "block"][:50]
    if shown:
        lines += ["", "### Blocking issues"]
        lines += [
            f"- `{i['rule']}` {_md(i['path'])}:{i['line'] or ''} - {_md(i['message'])}"
            for i in shown
        ]
        total_block = report["summary"]["block"]
        if total_block > len(shown):
            lines.append(f"- ...and {total_block - len(shown)} more (see log/JSON report)")
    try:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except OSError:
        pass


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _hash_tree(root: Path, cfg: Config) -> dict:
    hashes = {}
    for path, rel in iter_files(root, cfg):
        if path.name in LOCKFILES or path.is_symlink():
            continue
        if not is_text_file(path):
            continue
        try:
            hashes[rel] = _sha256_file(path)
        except OSError:
            continue
    return hashes


def cmd_fix(root: Path, cfg: Config, as_json: bool, no_progress: bool) -> int:
    if cfg.errors:
        for e in cfg.errors:
            sys.stderr.write(f"CONFIG ERROR: {e}\n")
        return 2
    manifests = _manifest_dirs(root, cfg)
    eco = {k: bool(v) for k, v in manifests.items()}
    before = _hash_tree(root, cfg)
    steps: list[tuple[str, object, bool, Path]] = []
    format_on = cfg.level("format") != "off"
    lint_on = cfg.level("lint") != "off"
    files = iter_files(root, cfg)
    custom_fix = False
    if cfg.custom.get("fix"):
        if not getattr(cfg, "allow_custom", False):
            sys.stderr.write(
                "custom.fix present but custom commands are not allowed "
                "(pass --allow-custom to trust this repo's config)\n"
            )
            return 2
        argv = custom_argv(cfg.custom["fix"])
        if argv is None:
            sys.stderr.write("custom.fix could not be parsed as argv\n")
            return 2
        steps.append(("custom fix", argv, False, root))
        custom_fix = True  # skip built-ins entirely (override semantics)
    if not custom_fix:
        py_files = [rel for p, rel in files if p.suffix.lower() == ".py"]
        if eco.get("python") and which_tool("ruff"):
            ruff = which_tool("ruff") or []
            if lint_on:
                for k in range(0, len(py_files), 100):
                    steps.append(
                        (
                            "ruff check --fix",
                            ruff + ["check", "--fix", *py_files[k : k + 100]],
                            False,
                            root,
                        )
                    )
            if format_on:
                for k in range(0, len(py_files), 100):
                    steps.append(
                        ("ruff format", ruff + ["format", *py_files[k : k + 100]], False, root)
                    )
        if eco.get("rust") and shutil.which("cargo") and format_on:
            for rel_dir in manifests.get("rust") or []:
                cwd = root if rel_dir == "." else root / rel_dir
                steps.append((f"cargo fmt ({rel_dir})", ["cargo", "fmt"], False, cwd))
        if eco.get("go") and shutil.which("gofmt") and format_on:
            go_files = [rel for p, rel in files if p.suffix.lower() == ".go"]
            if go_files:
                steps.append(("gofmt -w", ["gofmt", "-w", *go_files], False, root))
        if eco.get("node") and format_on:
            # PATH-resolved prettier only (never a committed node_modules bin).
            exe = shutil.which("prettier")
            if exe:
                js_files = [
                    rel
                    for p, rel in files
                    if p.suffix.lower()
                    in (
                        ".js",
                        ".jsx",
                        ".ts",
                        ".tsx",
                        ".mjs",
                        ".cjs",
                        ".json",
                        ".css",
                        ".md",
                        ".yml",
                        ".yaml",
                    )
                ]
                for k in range(0, len(js_files), 100):
                    steps.append(
                        ("prettier --write", [exe, "--write", *js_files[k : k + 100]], False, root)
                    )
        if (
            eco.get("cpp")
            and which_tool("clang-format")
            and (root / ".clang-format").exists()
            and format_on
        ):
            srcs = [
                rel
                for p, rel in files
                if p.suffix.lower() in (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".c", ".h")
            ]
            for k in range(0, len(srcs), 100):
                steps.append(
                    ("clang-format -i", ["clang-format", "-i", *srcs[k : k + 100]], False, root)
                )
    rc_all = 0
    total = len(steps) + 1
    for i, (label, cmd, shell, cwd) in enumerate(steps, 1):
        step_header(i, total, label, " ".join(cmd) if isinstance(cmd, list) else cmd)
        rc, out = run_cmd(cmd, cwd, shell=shell)
        if out.strip():
            sys.stderr.write(out[-2000:] + "\n")
        if rc != 0:
            rc_all = 1
    write_errors: list[str] = []
    # Generic safe fix: trailing whitespace only, and only on files that
    # decode STRICTLY as UTF-8. Each line's own terminator (LF/CRLF/none)
    # and the BOM are preserved; empty/binary/secret/lock/markup/Python
    # files are never touched (ruff format owns Python and will not alter
    # multiline string contents). Writes are atomic (temp + os.replace).
    changed_generic = 0
    if format_on:
        step_header(total, total, "trailing-whitespace normalisation", "in-place")
        files = iter_files(root, cfg)  # refresh after external fixers ran
        progress = Progress(len(files), "fixing", not no_progress)
        for path, rel in files:
            progress.step()
            if (
                path.name in LOCKFILES
                or rel == "LICENSE"
                or path.is_symlink()
                or is_secret_filename(path.name)
                or path.suffix.lower() in (".md", ".rst", ".py")
            ):
                continue
            if not is_text_file(path):
                continue
            try:
                if path.stat().st_size > cfg.max_file_mb * 1024 * 1024:
                    continue
                original = path.read_bytes()
            except OSError as exc:
                write_errors.append(f"{rel}: {exc}")
                continue
            if not original:
                continue
            bom = original.startswith(b"\xef\xbb\xbf")
            try:
                text = original.decode("utf-8-sig")
            except UnicodeDecodeError:
                continue
            fixed_parts = []
            for ln in text.splitlines(keepends=True):
                if ln.endswith("\r\n"):
                    body, ending = ln[:-2], "\r\n"
                elif ln.endswith(("\n", "\r")):
                    body, ending = ln[:-1], ln[-1]
                else:
                    body, ending = ln, ""
                fixed_parts.append(body.rstrip(" \t") + ending)
            new = (b"\xef\xbb\xbf" if bom else b"") + "".join(fixed_parts).encode("utf-8")
            if new != original:
                try:
                    mode = path.stat().st_mode
                    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".slopshield-tmp-")
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(new)
                        os.chmod(tmp_name, mode)
                        os.replace(tmp_name, path)
                    except BaseException:
                        with suppress(OSError):
                            os.unlink(tmp_name)
                        raise
                    changed_generic += 1
                except OSError as exc:
                    write_errors.append(f"{rel}: {exc}")
        progress.finish()
    if write_errors:
        rc_all = 1
        for e in write_errors[:20]:
            sys.stderr.write(f"fix write error: {e}\n")
    after = _hash_tree(root, cfg)
    changed = sorted(rel for rel in set(before) | set(after) if before.get(rel) != after.get(rel))
    if as_json:
        print(
            json.dumps(
                {
                    "ok": rc_all == 0,
                    "changed_files": changed,
                    "generic_fixes": changed_generic,
                    "steps": [s[0] for s in steps],
                },
                indent=2,
            )
        )
    else:
        for rel in changed:
            print(f"fixed: {rel}")
        print(
            f"slopshield fix: {len(changed)} file(s) changed, "
            f"{changed_generic} via whitespace normalisation"
            + ("" if rc_all == 0 else "; some fixers failed (see log)")
        )
    return rc_all


def _cargo_lock_args(root: Path) -> list:
    return ["--locked"] if (root / "Cargo.lock").exists() else []


def build_steps(
    root: Path, cfg: Config, eco: dict, release: bool, manifests: dict | None = None
) -> list:
    steps: list[tuple[str, object, bool, Path]] = []
    if manifests is None:
        manifests = _manifest_dirs(root, cfg)
    allow_custom = getattr(cfg, "allow_custom", False)
    # Each ecosystem builds independently, per manifest dir
    # (polyglot/monorepo-safe). Custom commands are refused here too
    # (fail-closed ["false"]) when --allow-custom was not passed.
    if cfg.custom.get("build"):
        argv = custom_argv(cfg.custom["build"]) if allow_custom else None
        steps.append(("custom build", argv if argv is not None else ["false"], False, root))
    else:
        if eco.get("rust") and shutil.which("cargo"):
            for rel_dir in manifests.get("rust") or []:
                cwd = root if rel_dir == "." else root / rel_dir
                steps.append(
                    (
                        f"cargo build ({rel_dir})",
                        ["cargo", "build", *_cargo_lock_args(cwd)],
                        False,
                        cwd,
                    )
                )
        if eco.get("go") and shutil.which("go"):
            for rel_dir in manifests.get("go") or []:
                cwd = root if rel_dir == "." else root / rel_dir
                steps.append((f"go build ({rel_dir})", ["go", "build", "./..."], False, cwd))
        if eco.get("cpp") and shutil.which("cmake"):
            for rel_dir in manifests.get("cpp") or []:
                cwd = root if rel_dir == "." else root / rel_dir
                build_dir = (
                    ".slopshield-build" if rel_dir == "." else f"{rel_dir}/.slopshield-build"
                )
                steps.append(
                    (
                        f"cmake configure ({rel_dir})",
                        ["cmake", "-S", ".", "-B", build_dir, "-DCMAKE_BUILD_TYPE=Release"],
                        False,
                        cwd,
                    )
                )
                steps.append(
                    (
                        f"cmake build ({rel_dir})",
                        ["cmake", "--build", build_dir, "--config", "Release"],
                        False,
                        cwd,
                    )
                )
        if eco.get("node") and shutil.which("npm"):
            steps.append(
                ("npm install", f'"{npm_prefix()}" install --no-audit --no-fund', True, root)
            )
            pkg = _read_json(root / "package.json") or {}
            if "build" in (pkg.get("scripts") or {}):
                steps.append(("npm run build", f'"{npm_prefix()}" run --silent build', True, root))
    if cfg.custom.get("test"):
        argv = custom_argv(cfg.custom["test"]) if allow_custom else None
        steps.append(("custom test", argv if argv is not None else ["false"], False, root))
        return steps
    if eco.get("rust") and shutil.which("cargo"):
        for rel_dir in manifests.get("rust") or []:
            cwd = root if rel_dir == "." else root / rel_dir
            steps.append(
                (f"cargo test ({rel_dir})", ["cargo", "test", *_cargo_lock_args(cwd)], False, cwd)
            )
    if eco.get("go") and shutil.which("go"):
        for rel_dir in manifests.get("go") or []:
            cwd = root if rel_dir == "." else root / rel_dir
            steps.append((f"go test ({rel_dir})", ["go", "test", "./..."], False, cwd))
    if eco.get("node") and shutil.which("npm"):
        pkg = _read_json(root / "package.json") or {}
        if "test" in (pkg.get("scripts") or {}):
            steps.append(("npm test", f'"{npm_prefix()}" test --silent', True, root))
    if eco.get("python"):
        py_targets = [rel for p, rel in iter_files(root, cfg) if p.suffix.lower() == ".py"]
        for k in range(0, len(py_targets), 100):
            steps.append(
                (
                    "python py_compile",
                    [sys.executable, "-m", "py_compile", *py_targets[k : k + 100]],
                    False,
                    root,
                )
            )
        if (root / "tests").is_dir():
            if _module_available("pytest"):
                steps.append(("pytest", [sys.executable, "-m", "pytest", "-q"], False, root))
            else:
                steps.append(
                    (
                        "unittest discover",
                        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                        False,
                        root,
                    )
                )
    return steps


def cmd_build(root: Path, cfg: Config, as_json: bool, no_progress: bool) -> int:
    manifests = _manifest_dirs(root, cfg)
    eco = {k: bool(v) for k, v in manifests.items()}
    steps = build_steps(root, cfg, eco, release=False, manifests=manifests)
    if not steps:
        if as_json:
            print(json.dumps({"ok": True, "steps": [], "note": "nothing to build"}, indent=2))
        else:
            print(
                "slopshield build: nothing to build (no recognised ecosystem, "
                "no custom.build) - skipping as success"
            )
        return 0
    rc_all = 0
    for i, (label, cmd, shell, cwd) in enumerate(steps, 1):
        step_header(i, len(steps), label, " ".join(cmd) if isinstance(cmd, list) else cmd)
        rc, out = run_cmd(cmd, cwd, shell=shell)
        if out.strip():
            sys.stderr.write(out[-3000:] + "\n")
        if rc != 0:
            if as_json:
                print(json.dumps({"ok": False, "failed_step": label, "exit": rc}, indent=2))
            else:
                print(f"BUILD FAILED at step {label} (exit {rc})")
            return 1
    if as_json:
        print(json.dumps({"ok": True, "steps": [s[0] for s in steps]}, indent=2))
    else:
        print(f"slopshield build: all {len(steps)} step(s) passed on this OS")
    return rc_all


def _project_name(root: Path, cfg: Config) -> str:
    name = str(cfg.raw.get("project_name") or root.name or "project")
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "project"


def _valid_bin_name(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name)) and ".." not in name


def _rust_bin_name(root: Path) -> str | None:
    try:
        import tomllib
    except ImportError:
        return None
    try:
        data = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    bins = data.get("bin")
    if isinstance(bins, dict) and bins.get("name"):
        name = str(bins["name"])
        return name if _valid_bin_name(name) else None
    if isinstance(bins, list) and bins:
        first = bins[0]
        if isinstance(first, dict) and first.get("name"):
            name = str(first["name"])
            return name if _valid_bin_name(name) else None
        if isinstance(first, str) and _valid_bin_name(first):
            return first
    pkg = data.get("package") or {}
    name = str(pkg["name"]) if isinstance(pkg, dict) and pkg.get("name") else None
    return name if name and _valid_bin_name(name) else None


def cmd_package(
    root: Path, cfg: Config, out_dir: Path, os_label: str, arch: str, as_json: bool
) -> int:
    eco = detect_ecosystems(root, cfg)
    os_label = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(os_label)).strip("-") or "linux"
    arch = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(arch or "")).strip("-") or "unknown"
    out_dir.mkdir(parents=True, exist_ok=True)
    # Fresh owned staging dir - never delete a pre-existing user directory.
    staging = Path(tempfile.mkdtemp(prefix=".slopshield-staging-", dir=str(out_dir)))

    def fail(msg: str) -> int:
        shutil.rmtree(staging, ignore_errors=True)
        if as_json:
            print(json.dumps({"ok": False, "error": msg}, indent=2))
        else:
            print(f"package FAILED: {msg}")
        return 2

    binaries: list[Path] = []
    project = _project_name(root, cfg)
    if eco.get("rust"):
        name = _rust_bin_name(root)
        if name:
            exe = name + (".exe" if os.name == "nt" else "")
            cand = root / "target" / "release" / exe
            if shutil.which("cargo"):
                rc, _out = run_cmd(["cargo", "build", "--release", *_cargo_lock_args(root)], root)
                if rc != 0:
                    return fail("cargo build --release failed (see log above)")
            # No cargo here (e.g. a GitLab release job in a Python image):
            # a prebuilt binary from an earlier build job may be used.
            if cand.exists():
                dest = staging / exe
                shutil.copy2(cand, dest)
                binaries.append(dest)
    if eco.get("go") and shutil.which("go") and (root / "go.mod").exists():
        rc, _ = run_cmd(["go", "build", "-o", str(staging / "app"), "."], root)
        if rc != 0:
            return fail("go build failed (see log above)")
        if (staging / "app").exists() and (staging / "app").is_file():
            rename = staging / f"{project}{'.exe' if os.name == 'nt' else ''}"
            (staging / "app").rename(rename)
            binaries.append(rename)
    if eco.get("cpp") and (root / "CMakeLists.txt").exists():
        if shutil.which("cmake"):
            rc1, _ = run_cmd(
                ["cmake", "-S", ".", "-B", ".slopshield-build", "-DCMAKE_BUILD_TYPE=Release"], root
            )
            rc2 = rc1
            if rc1 == 0:
                rc2, _ = run_cmd(
                    ["cmake", "--build", ".slopshield-build", "--config", "Release"], root
                )
            if rc1 != 0 or rc2 != 0:
                return fail("cmake build failed (see log above)")
        # Collect from the build dir if present - either built just now or
        # produced by an earlier job (e.g. GitLab release in a Python image).
        if (root / ".slopshield-build").exists():
            for cand in sorted((root / ".slopshield-build").rglob("*")):
                if not cand.is_file() or cand.suffix.lower() in (
                    ".a",
                    ".lib",
                    ".o",
                    ".obj",
                    ".pdb",
                    ".d",
                ):
                    continue
                if os.access(cand, os.X_OK) or cand.suffix.lower() == ".exe":
                    shutil.copy2(cand, staging / cand.name)
                    binaries.append(staging / cand.name)
    if not binaries:
        # No compiled artefact (e.g. pure Python): package the source tree.
        # Secret-bearing files and anything under the output dir are NEVER
        # copied into a release archive.
        out_resolved = out_dir.resolve()
        for path, rel in iter_files(root, cfg):
            if path.suffix.lower() in (".pyc",) or path.is_symlink():
                continue
            if is_secret_filename(path.name):
                continue
            try:
                if path.resolve().is_relative_to(out_resolved):
                    continue
            except (OSError, ValueError):
                pass
            dest = staging / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with suppress(OSError):
                shutil.copy2(path, dest)
        leaked = [p.name for p in staging.rglob("*") if p.is_file() and is_secret_filename(p.name)]
        if leaked:
            return fail(f"secret-bearing files present in staging: {leaked[:5]}")
    for extra in ("LICENSE", "README.md"):
        src = root / extra
        if src.exists() and not (staging / extra).exists():
            shutil.copy2(src, staging / extra)
    is_windows = os_label.lower().startswith("win")
    arch_name = arch or platform.machine() or "unknown"
    base = f"{project}-{os_label}-{arch_name}"
    archive = out_dir / (base + (".zip" if is_windows else ".tar.gz"))
    if archive.exists():
        archive.unlink()
    if is_windows:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(staging.rglob("*")):
                if p.is_file():
                    zf.write(p, p.relative_to(staging).as_posix())
    else:
        with tarfile.open(archive, "w:gz") as tf:
            for p in sorted(staging.rglob("*")):
                if p.is_file():
                    tf.add(p, arcname=p.relative_to(staging).as_posix())
    digest = _sha256_file(archive)
    # Per-OS sums file: merging artifacts from a matrix must not collide.
    sums = out_dir / f"SHA256SUMS-{os_label}-{arch_name}"
    line = f"{digest}  {archive.name}"
    existing = (
        sums.read_text(encoding="utf-8", errors="replace").splitlines() if sums.exists() else []
    )
    existing = [ln for ln in existing if not ln.endswith("  " + archive.name)]
    existing.append(line)
    sums.write_text("\n".join(existing) + "\n", encoding="utf-8")
    shutil.rmtree(staging, ignore_errors=True)
    if as_json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "archive": archive.name,
                    "sha256": digest,
                    "binaries": [b.name for b in binaries],
                },
                indent=2,
            )
        )
    else:
        kind = "binaries" if binaries else "source (no compiled artefact detected)"
        print(f"packaged {archive.name} ({kind}, sha256 {digest[:16]}...)")
        print(f"checksums: {sums}")
    return 0


def cmd_detect(root: Path, fmt: str, cfg: Config | None = None) -> int:
    eco = detect_ecosystems(root, cfg)
    if fmt == "json":
        print(json.dumps({"ecosystems": eco, "codeql_languages": codeql_languages(eco)}, indent=2))
    elif fmt == "github-output":
        for k, v in eco.items():
            print(f"{k}={'true' if v else 'false'}")
        print("codeql_languages=" + json.dumps(codeql_languages(eco)))
        include = [{"language": lang} for lang in codeql_languages(eco)]
        print("codeql_matrix=" + json.dumps({"include": include}))
    elif fmt == "gitlab-dotenv":
        for k, v in eco.items():
            print(f"SLOP_{k.upper()}={'true' if v else 'false'}")
        print("SLOP_CODEQL_LANGUAGES='" + " ".join(codeql_languages(eco)) + "'")
    else:
        names = [k for k, v in eco.items() if v]
        print("detected ecosystems: " + (", ".join(names) or "none (generic checks only)"))
        if codeql_languages(eco):
            print("codeql languages: " + ", ".join(codeql_languages(eco)))
    return 0


GITHUB_OS_MAP = {"linux": "ubuntu-latest", "windows": "windows-latest", "macos": "macos-latest"}


def cmd_matrix(root: Path, cfg: Config, platform_name: str, override: str) -> int:
    if override.strip():
        try:
            parsed = json.loads(override)
            os_list = [str(x) for x in parsed] if isinstance(parsed, list) else []
        except ValueError:
            os_list = [x.strip() for x in override.split(",") if x.strip()]
    elif cfg.os_list:
        os_list = cfg.os_list
    else:
        os_list = ["linux", "windows", "macos"] if platform_name == "github" else ["linux"]
    if platform_name == "github":
        mapped = [GITHUB_OS_MAP.get(x, x) for x in os_list]
    else:
        mapped = [
            x
            if x in ("linux", "windows", "macos")
            else next((k for k, v in GITHUB_OS_MAP.items() if v == x), x)
            for x in os_list
        ]
    if not mapped:
        mapped = ["ubuntu-latest"] if platform_name == "github" else ["linux"]
    print(json.dumps({"os": mapped}))
    return 0


# --------------------------------------------------------------------------
# Weak-model contribution workflow (brief + review-patch)
#
# Lets weaker models contribute without any of their code being executed:
# `brief` generates a constrained task packet, `review-patch` applies a
# model's unified diff to a temp tree and STATICALLY scans it (no tool
# subprocesses, no custom commands, nothing from the patch ever runs),
# rejects gate-weakening edits, and returns a concrete correction prompt
# the model can act on in the next round.
# --------------------------------------------------------------------------

RULE_HINTS = {
    "secrets": (
        "remove the literal secret; read it from the environment at runtime "
        "(e.g. os.environ.get(...) in Python, process.env.X in JS) or a secret "
        "manager; never commit a real key - if one leaked, it must be rotated"
    ),
    "conflict-markers": (
        "resolve the conflict: keep the correct code and delete all conflict marker lines"
    ),
    "syntax": (
        "fix the syntax error so the file compiles; re-check brackets, "
        "indentation and quotes on this line"
    ),
    "debug-print": (
        "delete the debug call (print / console.log / dbg! / breakpoint) entirely; "
        "use the project's logger at debug level if you truly need the output"
    ),
    "todo": (
        "implement the noted work now or delete the marker - do not leave "
        "TODO/FIXME/XXX/HACK debt in the code"
    ),
    "large-file": (
        "remove or shrink this file: move large binaries out of git, or split "
        "the file; never commit generated artefacts"
    ),
    "action-pinning": (
        "pin the action by full 40-character commit SHA with a version comment: "
        "uses: owner/action@<40-char-sha> # vX.Y.Z"
    ),
    "lint": (
        "fix the lint problem the way the project's configured linter requires; do not silence it"
    ),
    "format": "reformat the code with the project's formatter (see its config) and resend",
    "config": "fix the configuration problem itself; do not work around the gate",
    "unsafe-exec": (
        "never execute strings as code: no eval/exec/Function, no os.system, no "
        "subprocess shell=True, no pickle.loads on untrusted data, no yaml.load "
        "without SafeLoader (use yaml.safe_load), no innerHTML injection. Call the "
        "real function; for literals use ast.literal_eval / json; for commands pass "
        "an argv list with shell=False"
    ),
    "injection": (
        "use bound parameters (placeholders such as %s or ? passed separately from "
        "the SQL string) and argv lists for commands - never build queries/commands "
        "by concatenation, % formatting, .format() or f-strings"
    ),
    "buggy-code": (
        "fix the bug pattern: mutable defaults -> use None and create inside the "
        "function; 'is' with a literal -> use ==; == None -> use is None; wildcard "
        "imports -> import the names you actually use; Rust unwrap() -> propagate "
        "with ?; md5/sha1/math-rand -> sha256+ / crypto-secure randomness"
    ),
    "error-swallowing": (
        "handle the failure: catch the specific exception, log it with context and "
        "re-raise or return a proper error - never bare-except, except:pass, or an "
        "empty catch block"
    ),
}
DEFAULT_HINT = "fix this issue directly; do not silence it with comments or config changes"

FORBIDDEN_PATCH_PATHS = {
    ".slopshield.yml",
    ".gitignore",
    ".gitleaks.toml",
    "action.yml",
}
# Tool-owned workflow state for the weak-model loop (queue / ledger /
# handoff snapshot). The weak AI reads these; only SlopShield writes them.
MODEL_STATE_FILES = {
    ".slopshield-model-state.json",
    ".slopshield-handoff.md",
}
DEFAULT_QUEUE_NAME = "FEATURES.md"
MODEL_LEDGER_NAME = ".slopshield-model-state.json"
MODEL_SNAPSHOT_NAME = ".slopshield-handoff.md"


def _forbidden_reason(rel: str, queue_name: str = DEFAULT_QUEUE_NAME) -> str | None:
    """Why a model patch may not touch this path (gate-weakening guard)."""
    parts = Path(rel).parts
    if parts and parts[0] == ".github":
        return (
            "CI workflow files are maintainer-only; models must not change "
            "the gate that reviews them"
        )
    if rel in FORBIDDEN_PATCH_PATHS or (parts and parts[-1] in MODEL_STATE_FILES):
        return (
            f"{rel} controls the gate itself; editing it would weaken the "
            "review, so it is maintainer-only"
        )
    if parts and parts[-1] == queue_name:
        return (
            "the feature queue is written by the maintainer/strong model and "
            "checked off by SlopShield on ACCEPT; models must not edit it"
        )
    if parts and parts[-1] == "slopshield.py":
        return "the SlopShield engine itself is maintainer-only"
    if rel.startswith("../") or rel == ".." or os.path.isabs(rel):
        return "patch path escapes the repository root"
    return None


def _extract_diff(text: str) -> str:
    """Tolerantly extract a unified diff from raw model output (prose and
    code fences around the diff are stripped)."""
    lines = [ln for ln in text.splitlines() if not ln.strip().startswith("```")]
    for i, ln in enumerate(lines):
        if ln.startswith("diff --git ") or ln.startswith("--- "):
            return "\n".join(lines[i:]) + "\n"
    return ""


def _parse_patch(text: str) -> tuple[list, list]:
    """Parse a unified diff into per-file hunks. Returns (files, errors);
    each file: {old, new, hunks: [(old_start, [(kind, content), ...])]}."""
    files: list = []
    errors: list = []
    cur = None
    hunk = None
    for ln in text.splitlines():
        if ln.startswith("diff --git "):
            cur = {"old": None, "new": None, "hunks": [], "binary": False}
            files.append(cur)
            hunk = None
            continue
        if ln.startswith("Binary files ") or ln.startswith("GIT binary patch"):
            if cur is not None:
                cur["binary"] = True
            continue
        if ln.startswith("--- "):
            if cur is None or (cur["hunks"] or cur["old"] is not None):
                cur = {"old": None, "new": None, "hunks": [], "binary": False}
                files.append(cur)
            path = ln[4:].strip().split("\t")[0]
            cur["old"] = None if path == "/dev/null" else path
            hunk = None
            continue
        if ln.startswith("+++ "):
            if cur is None:
                errors.append("patch has a +++ header without a file header")
                continue
            path = ln[4:].strip().split("\t")[0]
            cur["new"] = None if path == "/dev/null" else path
            continue
        m = re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", ln)
        if m:
            if cur is None:
                errors.append("patch has a hunk without a file header")
                continue
            hunk = (int(m.group(1)), [])
            cur["hunks"].append(hunk)
            continue
        if hunk is not None and cur is not None:
            if ln.startswith("\\"):
                continue  # "\ No newline at end of file"
            if ln[:1] in (" ", "+", "-"):
                hunk[1].append((ln[0], ln[1:]))
            elif ln == "":
                hunk[1].append((" ", ""))
    for f in files:
        for key in ("old", "new"):
            p = f[key]
            if p and (p.startswith("a/") or p.startswith("b/")):
                f[key] = p[2:]
    if not files:
        errors.append("no unified diff found in the model output")
    return files, errors


def _apply_hunks(old_lines: list, hunks: list) -> tuple[list | None, str | None]:
    """Apply hunks tolerantly: context is matched exactly, but a wrong
    @@ line number (common from weak models) is searched for nearby."""
    out: list = []
    cursor = 0  # index into old_lines already emitted
    for old_start, body in hunks:
        expected = [c for kind, c in body if kind in (" ", "-")]
        replacement = [c for kind, c in body if kind in (" ", "+")]
        start_idx = None
        stated = max(old_start - 1, 0)
        candidates = [stated] + list(range(cursor, len(old_lines)))
        seen = set()
        for cand in candidates:
            if cand < cursor or cand in seen:
                continue
            seen.add(cand)
            if old_lines[cand : cand + len(expected)] == expected:
                start_idx = cand
                break
        if start_idx is None:
            return (
                None,
                f"hunk context not found near line {old_start} "
                "(patch does not match the current file)",
            )
        out.extend(old_lines[cursor:start_idx])
        out.extend(replacement)
        cursor = start_idx + len(expected)
    out.extend(old_lines[cursor:])
    return out, None


def _static_scan(root: Path, cfg: Config, files: list) -> list:
    """Static-only scan (no subprocess tools, no custom commands, nothing
    from the scanned tree is executed)."""
    prog = Progress(len(files), "scanning", False)
    issues = scan_slop(root, cfg, prog, files=files)
    issues += check_python_syntax(root, cfg, files=files)
    return issues


def _issue_score(issues: list) -> int:
    return sum(10 if i.level == "block" else 3 for i in issues)


def _correction_prompt(issues: list, extra_notes: list) -> str:
    lines = [
        "Fix these SlopShield issues. Output ONLY a corrected unified diff "
        "(no prose, no explanation).",
        "Change nothing else. Do not edit gate files, do not silence issues "
        "with comments or config.",
        "",
    ]
    for n, i in enumerate(issues[:15], 1):
        loc = f"{i.path}:{i.line}" if i.line else i.path
        hint = RULE_HINTS.get(i.rule, DEFAULT_HINT)
        if i.rule == "secrets":
            hint = RULE_HINTS["secrets"]
        lines.append(f"{n}. {loc} [{i.rule}] {i.message}. Fix: {hint}")
    if len(issues) > 15:
        lines.append(
            f"...and {len(issues) - 15} more issue(s) of the same kinds - "
            "fix the patterns above everywhere"
        )
    for note in extra_notes:
        lines.append(f"Note: {note}")
    return "\n".join(lines) + "\n"


def _git(root: Path, *args: str) -> tuple[int, str]:
    """Run a maintainer-invoked git command (never on model code paths
    other than applying an already-accepted patch as text)."""
    try:
        proc = subprocess.run(
            ["git", *args], cwd=str(root), capture_output=True, text=True, timeout=120
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


def _parse_queue(text: str) -> list:
    items = []
    for ln in text.splitlines():
        m = re.match(r"^-\s*\[([ xX])\]\s+(.*\S)\s*$", ln)
        if m:
            items.append({"done": m.group(1).lower() == "x", "title": m.group(2).strip()})
    return items


def _check_off_queue(text: str, title: str) -> str:
    out = []
    done = False
    for ln in text.splitlines():
        m = re.match(r"^-\s*\[([ xX])\]\s+(.*\S)\s*$", ln)
        if not done and m and m.group(1).lower() != "x" and m.group(2).strip() == title:
            ln = re.sub(r"-\s*\[[ xX]\]", "- [x]", ln, count=1)
            done = True
        out.append(ln)
    return "\n".join(out) + "\n"


def _load_ledger(root: Path) -> dict:
    path = root / MODEL_LEDGER_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_ledger(root: Path, ledger: dict) -> None:
    (root / MODEL_LEDGER_NAME).write_text(
        json.dumps(ledger, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def _ledger_features(ledger: dict) -> list:
    feats = ledger.get("features")
    return feats if isinstance(feats, list) else []


def _now_iso() -> str:
    import datetime

    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def _gate_status_line(ledger: dict, root: Path) -> str:
    gate = ledger.get("last_full_gate") or {}
    if not gate:
        return (
            "NOT RUN - no full-gate result recorded (maintainer: run check "
            "on the branch, then record-gate)"
        )
    rc, head = _git(root, "rev-parse", "--short", "HEAD")
    head = head.strip() if rc == 0 else "?"
    stale = gate.get("head") and head != "?" and not str(gate.get("head")).startswith(head)
    status = (
        f"{str(gate.get('result', '?')).upper()} at {gate.get('head', '?')} "
        f"({gate.get('ts', 'unknown time')})"
    )
    if stale:
        status += " - STALE (branch moved since; re-run the full gate)"
    return status


def _snapshot_text(root: Path, queue_rel: str, branch: str) -> str:
    qpath = root / queue_rel
    queue = (
        _parse_queue(qpath.read_text(encoding="utf-8-sig", errors="replace"))
        if qpath.is_file()
        else []
    )
    ledger = _load_ledger(root)
    lines = [
        "# Handoff snapshot (generated by SlopShield - do not hand-edit)",
        "",
        f"Generated: {_now_iso()}",
        f"Branch: {branch}",
        "",
        "## Resume in a fresh weak-AI session",
        "",
        f"1. `git checkout {branch}`",
        f"2. `python scripts/slopshield.py --root . next-feature --branch {branch}`",
        "3. Build ONLY the current feature, reply with ONE unified diff.",
        "   SlopShield statically reviews it (your code is never executed) "
        "and, on ACCEPT, commits it to this branch for you.",
        "",
        "## Feature queue",
        "",
    ]
    if queue:
        for it in queue:
            lines.append(f"- [{'x' if it['done'] else ' '}] {it['title']}")
    else:
        lines.append(f"(no queue found at {queue_rel})")
    lines += ["", "## Accepted-feature ledger (static scores)", ""]
    feats = _ledger_features(ledger)
    if feats:
        for f in feats:
            lines.append(
                f"- {f.get('title', '?')}: score {f.get('score_before', '?')} -> "
                f"{f.get('score_after', '?')}, files: {', '.join(f.get('files') or [])}"
            )
    else:
        lines.append("(nothing accepted yet)")
    lines += [
        "",
        "## Full-gate status (this is what makes accepted work trustworthy)",
        "",
        _gate_status_line(ledger, root),
        "",
        "## Hard rules (short version)",
        "",
        "- Only this branch. Never commit yourself; never touch main.",
        "- Never edit gate/queue/state files. Never add slopshield:allow markers.",
        "- No secrets, no debug prints, no TODO debt. Output diffs only.",
        "",
    ]
    return "\n".join(lines) + "\n"


def _write_snapshot(root: Path, queue_rel: str, branch: str) -> Path:
    path = root / MODEL_SNAPSHOT_NAME
    path.write_text(_snapshot_text(root, queue_rel, branch), encoding="utf-8", newline="\n")
    return path


def cmd_snapshot(root: Path, queue_rel: str, branch: str) -> int:
    path = _write_snapshot(root, queue_rel, branch)
    print(f"snapshot written to {path}")
    return 0


def cmd_record_gate(root: Path, branch: str, result: str, note: str) -> int:
    rc, head = _git(root, "rev-parse", "--short", "HEAD")
    ledger = _load_ledger(root)
    ledger["last_full_gate"] = {
        "result": result,
        "branch": branch,
        "head": head.strip() if rc == 0 else "?",
        "ts": _now_iso(),
        "note": note,
    }
    _save_ledger(root, ledger)
    print(
        f"recorded full-gate result {result.upper()} in ledger "
        f"at HEAD {ledger['last_full_gate']['head']}"
    )
    return 0


def cmd_next_feature(root: Path, cfg: Config, queue_rel: str, branch: str, out: Path | None) -> int:
    qpath = root / queue_rel
    if not qpath.is_file():
        sys.stderr.write(
            f"next-feature: queue file {queue_rel} not found - create it "
            "with '- [ ] feature title' lines\n"
        )
        return 2
    queue = _parse_queue(qpath.read_text(encoding="utf-8-sig", errors="replace"))
    current = next((it for it in queue if not it["done"]), None)
    ledger = _load_ledger(root)
    feats = _ledger_features(ledger)
    if current is None:
        print("queue complete: every feature is checked off.")
        print(
            f"Next: python scripts/slopshield.py strong-review --branch {branch}  "
            "(token-cheap digest for the strong model)"
        )
        _write_snapshot(root, queue_rel, branch)
        return 0
    # Base brief (task packet) via the existing generator, then inject the
    # continuity context (queue, ledger, branch workflow) before the contract.
    import io as _io
    from contextlib import redirect_stdout as _redir

    buf = _io.StringIO()
    with _redir(buf):
        cmd_brief(root, cfg, current["title"], [], None)
    brief = buf.getvalue()
    done_titles = [it["title"] for it in queue if it["done"]]
    remaining = [it["title"] for it in queue if not it["done"]]
    ctx = [
        "## Where you are (continuation state - trust this, not your memory)",
        "",
        f"- You are ONE long-lived weak coding AI. A strong model/maintainer "
        f"queued the work; you build it feature by feature, in order, on branch `{branch}` only.",
        f"- Current feature (build ONLY this): {current['title']}",
        f"- Already accepted ({len(done_titles)}): "
        f"{'; '.join(done_titles) if done_titles else 'none yet'}",
        f"- Still queued after this ({len(remaining) - 1}): "
        f"{'; '.join(remaining[1:]) if len(remaining) > 1 else 'none'}",
        f"- Accepted-feature ledger entries: {len(feats)}",
    ]
    for f in feats[-5:]:
        ctx.append(
            f"  - {f.get('title', '?')}: score {f.get('score_before', '?')} "
            f"-> {f.get('score_after', '?')}"
        )
    ctx += [
        f"- Full gate (tools, run by maintainer/CI): {_gate_status_line(ledger, root)}",
        "- Only ledger-ACCEPTED features are known-good statically. If full "
        "gate is NOT RUN/STALE, keep the change minimal - do not redo "
        "accepted features.",
        "",
        "## Your loop (agentic rules)",
        "",
        f"1. Work only on branch `{branch}`. Do NOT commit yourself and "
        "never touch main - SlopShield commits ACCEPTED patches to the "
        "branch for you (one commit per feature).",
        "2. You may read any repo file and run your own tests in your "
        "sandbox, but acceptance is SlopShield static review + the "
        "maintainer full gate. Your own test results do not skip review.",
        "3. Reply with ONE unified diff for the current feature only. If "
        "REVISE, follow the correction prompt and resend the whole "
        "corrected diff.",
        "4. If your session/context resets, read .slopshield-handoff.md / "
        "re-run next-feature - that is the source of truth, not memory.",
        "",
    ]
    anchor = "\n## Output contract"
    extra = "\n".join(ctx) + "\n"
    if anchor in brief:
        text = brief.replace(anchor, "\n" + extra + anchor, 1)
    else:
        text = brief + "\n" + extra
    if out is not None:
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"brief for next feature written to {out}")
    else:
        print(text, end="")
    _write_snapshot(root, queue_rel, branch)
    return 0


def cmd_strong_review(root: Path, base: str, branch: str, max_lines: int, out: Path | None) -> int:
    """Token-cheap digest for the STRONG model: commit titles + per-feature
    scores + full-gate status + diffs for FLAGGED files only. The strong
    model never re-reads clean code line by line."""
    rc, mb = _git(root, "merge-base", base, branch)
    base_ref = mb.strip() if rc == 0 else base
    rc, log = _git(root, "log", "--oneline", "--no-decorate", f"{base_ref}..{branch}")
    commits = [ln for ln in log.splitlines() if ln.strip()] if rc == 0 else []
    rc, numstat = _git(root, "diff", "--numstat", f"{base_ref}..{branch}")
    sizes: dict = {}
    new_files: set = set()
    for ln in numstat.splitlines():
        parts = ln.split("\t")
        if len(parts) >= 3:
            adds = 0 if parts[0] == "-" else int(parts[0] or 0)
            dels = 0 if parts[1] == "-" else int(parts[1] or 0)
            sizes[parts[2]] = adds + dels
            if parts[0] == "-":
                new_files.add(parts[2])
    ledger = _load_ledger(root)
    feats = _ledger_features(ledger)
    sensitive = (
        "auth",
        "secret",
        "token",
        "password",
        "credential",
        "config",
        ".env",
        "workflow",
        "permission",
    )
    flagged: list = []
    for rel, changed in sorted(sizes.items()):
        reasons = []
        low = rel.lower()
        if any(s in low for s in sensitive):
            reasons.append("sensitive path")
        if changed > 120:
            reasons.append(f"large change ({changed} lines)")
        if rel in new_files:
            reasons.append("new file")
        feat = next((f for f in feats if rel in (f.get("files") or [])), None)
        if feat is None:
            reasons.append("not covered by any accepted-feature ledger entry (unreviewed commit?)")
        elif int(feat.get("score_after", 0)) > int(feat.get("score_before", 0)):
            reasons.append("static score worsened for its feature")
        if reasons:
            flagged.append((rel, reasons))
    flagged_text = ""
    if flagged:
        files_list = [rel for rel, _ in flagged]
        _rc, diff = _git(root, "diff", "--unified=3", f"{base_ref}..{branch}", "--", *files_list)
        dlines = diff.splitlines()
        flagged_text = "\n".join(dlines[:max_lines])
        if len(dlines) > max_lines:
            flagged_text += (
                f"\n... (diff truncated at {max_lines} lines for token budget; "
                "re-run with --max-lines to see more)"
            )
    _rc2, full_diff = _git(root, "diff", f"{base_ref}..{branch}")
    est_full = max(len(full_diff) // 4, 1)
    gate_line = _gate_status_line(ledger, root)
    lines = [
        "# Strong-AI review digest (token-cheap - read THIS, not the whole branch)",
        "",
        f"Base `{base}` (merge-base {base_ref[:7]}) -> branch `{branch}`: "
        f"{len(commits)} commit(s), {len(sizes)} file(s) changed.",
        f"Estimated tokens: full diff ~{est_full}; this digest is a small "
        f"fraction (flagged hunks only, capped at {max_lines} lines).",
        "",
        "## Verification status (do not re-derive this by reading code)",
        "",
        f"- Full gate (tools): {gate_line}",
        "- Static SlopShield review already passed per feature (see ledger scores below).",
        "",
        "## Commits (titles only - skim these)",
        "",
    ]
    lines += [f"- {c}" for c in commits] or ["(none)"]
    lines += ["", "## Accepted-feature ledger", ""]
    if feats:
        for f in feats:
            lines.append(
                f"- {f.get('title', '?')}: static score "
                f"{f.get('score_before', '?')} -> {f.get('score_after', '?')} "
                f"| files: {', '.join(f.get('files') or [])}"
            )
    else:
        lines.append("(no ledger entries - branch work is UNREVIEWED by the static gate)")
    lines += ["", "## Flagged for your eyes (ONLY these diffs are included)", ""]
    if flagged:
        for rel, reasons in flagged:
            lines.append(f"- `{rel}` - {'; '.join(reasons)}")
        lines += ["", "```diff", flagged_text, "```"]
    else:
        lines.append(
            "(nothing flagged: no sensitive paths, no large/new/unreviewed "
            "files, no worsened scores)"
        )
    lines += [
        "",
        "## Your job (token budget respected)",
        "",
        "1. Per commit: APPROVE or REQUEST CHANGES, citing only flagged hunks / status above.",
        "2. Spot-check at most ONE unflagged feature. Do NOT re-read clean "
        "code line by line - the static gate + full gate already covered it.",
        "3. If full gate is NOT RUN/STALE, say so and name the exact command "
        "the maintainer must run; do not verdict as fully verified.",
        "",
    ]
    text = "\n".join(lines) + "\n"
    est = max(len(text) // 4, 1)
    text += f"<!-- digest ~{est} tokens vs full diff ~{est_full} tokens -->\n"
    if out is not None:
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"strong-review digest written to {out} (~{est} tokens; full diff ~{est_full})")
    else:
        print(text, end="")
        sys.stderr.write(f"strong-review digest ~{est} tokens (full diff ~{est_full})\n")
    return 0


def _git_show(root: Path, ref: str, rel: str) -> str | None:
    """Pristine file content at a git ref (git show never executes code
    from the tree). Returns None when git/ref/path is unavailable."""
    try:
        proc = subprocess.run(
            ["git", "show", f"{ref}:{rel}"],
            cwd=str(root),
            capture_output=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8-sig", errors="replace")


def _normalized_patch(rel: str, old_text: str, new_text: str | None) -> str:
    import difflib

    old_lines = old_text.splitlines(keepends=True)
    if new_text is None:
        new_lines: list = []
        to = "/dev/null"
    else:
        new_lines = new_text.splitlines(keepends=True)
        to = f"b/{rel}"
    frm = f"a/{rel}" if old_text else "/dev/null"
    diff = difflib.unified_diff(old_lines, new_lines, fromfile=frm, tofile=to)
    return "".join(diff)


def _auto_apply_commit(
    root: Path,
    branch: str,
    queue_rel: str,
    touched: list,
    normalized: list,
    score_before: int,
    score_after: int,
) -> tuple[bool, list]:
    """Apply an ACCEPTED patch on the weak branch and commit it as one
    feat(model) commit (patch + queue check-off + ledger + snapshot).
    The patch is applied as TEXT (git apply); its code is never executed.
    Returns (ok, notes)."""
    notes: list = []
    qpath = root / queue_rel
    queue = _parse_queue(qpath.read_text(encoding="utf-8-sig", errors="replace"))
    current = next((it for it in queue if not it["done"]), None)
    title = current["title"] if current else ("model patch: " + ", ".join(touched))
    patch_text = "".join(normalized)
    fd, tmp_name = tempfile.mkstemp(prefix="slopshield-apply-", suffix=".patch")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(patch_text)
        rc, out = _git(root, "apply", "--check", tmp_name)
        if rc != 0:
            notes.append(f"auto-apply failed (git apply --check): {out.strip()[:300]}")
            return False, notes
        rc, out = _git(root, "apply", tmp_name)
        if rc != 0:
            _git(root, "checkout", "--", *[t for t in touched if t])
            notes.append(f"auto-apply failed (git apply): {out.strip()[:300]}")
            return False, notes
    finally:
        with suppress(OSError):
            os.unlink(tmp_name)
    if current:
        qpath.write_text(
            _check_off_queue(qpath.read_text(encoding="utf-8-sig"), title),
            encoding="utf-8",
            newline="\n",
        )
    ledger = _load_ledger(root)
    feats_list = ledger.get("features")
    if not isinstance(feats_list, list):
        feats_list = []
        ledger["features"] = feats_list
    feats_list.append(
        {
            "title": title,
            "files": touched,
            "score_before": score_before,
            "score_after": score_after,
            "patch_sha256": hashlib.sha256(patch_text.encode()).hexdigest(),
            "verdict": "accept",
            "ts": _now_iso(),
        }
    )
    ledger["branch"] = branch
    _save_ledger(root, ledger)
    _write_snapshot(root, queue_rel, branch)
    stage = [t for t in touched if t] + [queue_rel, MODEL_LEDGER_NAME, MODEL_SNAPSHOT_NAME]
    rc, out = _git(
        root, "add", "-A", "--", *[s for s in stage if (root / s).exists() or s in touched]
    )
    if rc != 0:
        notes.append(f"git add failed: {out.strip()[:300]}")
        return False, notes
    body = (
        f"Static SlopShield review: ACCEPT (score {score_before} -> {score_after}). "
        "Full gate with tools: not yet run - run check on this branch before merging."
    )
    rc, out = _git(root, "commit", "-m", f"feat(model): {title}", "-m", body)
    if rc != 0:
        # Nothing to commit (patch was a no-op) or commit hooks refused.
        rc2, _o = _git(root, "status", "--porcelain")
        if rc2 != 0 or _o.strip():
            notes.append(
                f"git commit failed: {out.strip()[:300]} (changes left staged for the maintainer)"
            )
        else:
            notes.append("patch was a no-op; nothing committed")
        return False, notes
    rc, sha = _git(root, "rev-parse", "--short", "HEAD")
    notes.append(f"committed on {branch}: {sha.strip()} feat(model): {title}")
    return True, notes


def cmd_review_patch(
    root: Path,
    cfg: Config,
    patch_text: str,
    as_json: bool,
    base_ref: str | None = None,
    write_patch: Path | None = None,
    apply_branch: str | None = None,
    queue_rel: str = DEFAULT_QUEUE_NAME,
) -> int:
    patches, parse_errors = _parse_patch(_extract_diff(patch_text))
    notes: list = []
    touched: list = []
    for f in patches:
        rel = f["new"] or f["old"] or ""
        touched.append(rel)
        if f["binary"]:
            notes.append(f"{rel}: binary patches are not accepted from model contributions")
    forbidden = [
        (rel, reason)
        for rel in touched
        if rel and (reason := _forbidden_reason(rel, Path(queue_rel).name))
    ]

    def emit(
        verdict: str, code: int, extra_issues: list, score_before=0, score_after=0, applied=None
    ):
        issues_out = [
            {
                "rule": i.rule,
                "level": i.level,
                "path": i.path,
                "line": i.line,
                "message": i.message,
                "hint": RULE_HINTS.get(i.rule, DEFAULT_HINT),
            }
            for i in extra_issues
        ]
        prompt = ""
        if verdict == "revise":
            prompt = _correction_prompt(extra_issues, notes)
        next_steps: list = []
        if verdict == "accept":
            slug = "-".join(touched[0].replace("/", "-").split()[:4]) if touched else "change"
            next_steps = [
                f"git checkout -b model/{slug}",
                "git apply <approved.patch>   # generated with --write-patch; "
                "or apply the model diff you reviewed",
                "python scripts/slopshield.py check   # full gate WITH tools runs "
                "only now, in CI/on maintainer machine - never on unreviewed model code",
                "git add -A && git commit -m '<describe the change>'   "
                "# human review of the diff before committing",
            ]
        report = {
            "verdict": verdict,
            "applied_cleanly": verdict != "reject",
            "files_touched": touched,
            "forbidden": [{"path": p, "reason": r} for p, r in forbidden],
            "parse_errors": parse_errors,
            "notes": notes,
            "score_before": score_before,
            "score_after": score_after,
            "issues": issues_out,
            "correction_prompt": prompt,
            "next_steps": next_steps,
        }
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"verdict: {verdict.upper()}")
            if touched:
                print("files touched: " + ", ".join(touched))
            for p, r in forbidden:
                print(f"REJECTED PATH {p}: {r}")
            for e in parse_errors:
                print(f"PATCH ERROR: {e}")
            for n in notes:
                print(f"NOTE: {n}")
            print(f"score (static, touched files): before={score_before} after={score_after}")
            for i in extra_issues:
                loc = f"{i.path}:{i.line}" if i.line else i.path
                print(f"[{i.level.upper()}] {i.rule} {loc} - {i.message}")
                print(f"  hint: {RULE_HINTS.get(i.rule, DEFAULT_HINT)}")
            if prompt:
                print("\n--- send this back to the model ---\n" + prompt)
            if next_steps:
                print("\n--- maintainer next steps (proper git flow) ---")
                for s in next_steps:
                    print(f"  {s}")
        return code

    if parse_errors or not patches:
        return emit("reject", 2, [])
    if forbidden or any(f["binary"] for f in patches):
        return emit("reject", 2, [])

    if apply_branch:
        # Auto-apply safety: the operator must already be ON the weak
        # branch with a clean tree (tool-owned snapshot/ledger churn is
        # exempt - it is staged into the feature commit anyway).
        rc_cur, cur_branch = _git(root, "branch", "--show-current")
        rc_user, _u = _git(root, "config", "user.name")
        rc_status, status = _git(root, "status", "--porcelain")
        exempt_names = MODEL_STATE_FILES | {"model.patch", "approved.patch"}
        dirty = [
            ln
            for ln in status.splitlines()
            if ln.strip() and Path(ln[3:].strip().strip('"')).name not in exempt_names
        ]
        if rc_cur != 0 or cur_branch.strip() != apply_branch:
            notes.append(
                f"auto-apply refused: not on branch {apply_branch} "
                f"(currently: {cur_branch.strip() or '?'}); run: git checkout {apply_branch}"
            )
            return emit("reject", 2, [])
        if rc_user != 0:
            notes.append(
                "auto-apply refused: git user.name not configured (needed for the feature commit)"
            )
            return emit("reject", 2, [])
        if dirty:
            notes.append(
                "auto-apply refused: working tree is dirty (commit/stash first): "
                + "; ".join(dirty[:5])
            )
            return emit("reject", 2, [])
        if not (root / queue_rel).is_file():
            notes.append(f"auto-apply refused: queue file {queue_rel} not found")
            return emit("reject", 2, [])

    # Build before/after versions of touched files in a temp tree and scan
    # both statically. Nothing is executed: no subprocess tools at all.
    with tempfile.TemporaryDirectory(prefix="slopshield-review-") as td:
        tmp = Path(td)
        before_files: list = []
        after_files: list = []
        apply_errors: list = []
        added_allow_lines = 0
        normalized: list = []
        for f in patches:
            rel = f["new"] or f["old"]
            old_text = ""
            loaded_from_ref = False
            if f["old"] and base_ref:
                from_ref = _git_show(root, base_ref, rel)
                if from_ref is not None:
                    old_text = from_ref
                    loaded_from_ref = True
                else:
                    notes.append(
                        f"{rel}: not found at --base-ref {base_ref}; fell back to working tree"
                    )
            if not loaded_from_ref:
                src = root / rel if f["old"] else None
                if src is not None and src.is_file() and not src.is_symlink():
                    try:
                        old_text = src.read_text(encoding="utf-8-sig", errors="replace")
                    except OSError:
                        old_text = ""
            old_lines = old_text.splitlines()
            new_lines, err = _apply_hunks(old_lines, f["hunks"])
            if err:
                apply_errors.append(f"{rel}: {err}")
                continue
            for _start, body in f["hunks"]:
                for kind, content in body:
                    if kind == "+" and "slopshield:allow" in content:
                        added_allow_lines += 1
            before_path = tmp / "before" / rel
            before_path.parent.mkdir(parents=True, exist_ok=True)
            before_path.write_text(old_text, encoding="utf-8", newline="\n")
            before_files.append((before_path, rel))
            after_text = "\n".join(new_lines) + (
                "\n" if old_text.endswith("\n") or new_lines else ""
            )
            if f["new"] is not None:  # not a deletion
                after_path = tmp / "after" / rel
                after_path.parent.mkdir(parents=True, exist_ok=True)
                after_path.write_text(after_text, encoding="utf-8", newline="\n")
                after_files.append((after_path, rel))
            if after_text != old_text or f["new"] is None:
                normalized.append(
                    _normalized_patch(rel, old_text, None if f["new"] is None else after_text)
                )
        if apply_errors:
            notes.extend(apply_errors)
            return emit("reject", 2, [])
        if added_allow_lines:
            notes.append(
                f"patch adds {added_allow_lines} slopshield:allow marker(s) - "
                "fix the code instead of silencing the gate"
            )
        before_issues = _static_scan(tmp / "before", cfg, before_files)
        after_issues = _static_scan(tmp / "after", cfg, after_files)
        score_before = _issue_score(before_issues)
        score_after = _issue_score(after_issues)
        blocking_after = [i for i in after_issues if i.level == "block"]
        if blocking_after or added_allow_lines:
            return emit("revise", 1, blocking_after or after_issues, score_before, score_after)
        if write_patch is not None:
            write_patch.parent.mkdir(parents=True, exist_ok=True)
            write_patch.write_text("".join(normalized), encoding="utf-8", newline="\n")
            notes.append(
                f"approved patch written to {write_patch} (apply with: git apply {write_patch})"
            )
        if apply_branch:
            ok, apply_notes = _auto_apply_commit(
                root, apply_branch, queue_rel, touched, normalized, score_before, score_after
            )
            notes.extend(apply_notes)
            if not ok:
                return emit("reject", 2, [])
        return emit("accept", 0, [], score_before, score_after)


def cmd_brief(root: Path, cfg: Config, task: str, scope: list, out: Path | None) -> int:
    manifests = _manifest_dirs(root, cfg)
    eco_names = [k for k, v in manifests.items() if v] or ["none detected (generic checks only)"]
    lines = [
        "# Task",
        "",
        task.strip() or "(describe the change you want)",
        "",
        "## Output contract (strict)",
        "",
        "Reply with ONLY a unified diff (git-style: diff --git / --- / +++ / @@ hunks).",
        "No prose, no explanation, no markdown fences, no full-file rewrites.",
        "Make the smallest diff that does the job. Match the existing code style.",
        "",
        "## Repository context",
        "",
        f"- Detected ecosystems: {', '.join(eco_names)}",
        "- Rules in force: " + ", ".join(f"{k}={cfg.level(k)}" for k in DEFAULT_RULES),
        "",
        "## Hard constraints (violating any of these rejects the patch)",
        "",
        "- Your code will NOT be executed or even run through project tools. "
        "It is applied to a temp copy and statically scanned only - it must "
        "be correct by construction.",
        "- NEVER edit: .slopshield.yml, .gitignore, .gitleaks.toml, anything "
        "under .github/, action.yml, or the slopshield.py engine. Those "
        "control the gate that reviews you.",
        "- NEVER add slopshield:allow markers, never weaken/disable a rule, "
        "never hide a file via ignore config.",
        "- No literal secrets, tokens or keys anywhere (read them from the "
        "environment at runtime).",
        "- No debug output (print/console.log/dbg!/breakpoint), no "
        "TODO/FIXME markers, no merge-conflict markers.",
        "- Pin every CI action by full 40-char commit SHA with a version "
        "comment; never use @main or a bare tag.",
        "- Python/code you add must compile as-is; JSON/YAML must be valid; "
        "match surrounding formatting.",
        "",
        "## Self-check before you answer",
        "",
        "1. Does every hunk's context match the current files exactly?",
        "2. Did you avoid every hard constraint above?",
        "3. Would the change still work if read by a reviewer who only sees the diff?",
        "",
    ]
    scoped = [s.strip() for s in scope if s.strip()]
    if scoped:
        lines.append("## Files in scope (current contents)")
        lines.append("")
        for rel in scoped:
            p = root / rel
            if p.is_symlink() or not p.is_file():
                lines.append(f"### {rel} (not found - skipping)")
                lines.append("")
                continue
            try:
                content = p.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            lines.append(f"### {rel}")
            lines.append("```")
            lines.append(content[:4000])
            lines.append("```")
            lines.append("")
    slug = re.sub(r"[^a-z0-9]+", "-", task.lower()).strip("-")[:40] or "change"
    lines += [
        "## Maintainer workflow after the model replies (for the human, not the model)",
        "",
        "1. Save the model's reply to model.patch.",
        "2. `python scripts/slopshield.py review-patch --patch model.patch "
        "--base-ref HEAD --write-patch approved.patch`",
        "   (static-only review: the model's code is applied to a temp tree "
        "and scanned; nothing from it is executed).",
        "3. If REVISE: paste the printed correction prompt back to the model "
        "and repeat from step 1 with its new reply.",
        f"4. If ACCEPT: `git checkout -b model/{slug}`, "
        "`git apply approved.patch`, read the diff yourself,",
        "   then run the full gate (`check`, with tools) and commit. "
        "Model patches never merge unreviewed.",
        "",
    ]
    text = "\n".join(lines).rstrip() + "\n"
    if out is not None:
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"brief written to {out}")
    else:
        print(text, end="")
    return 0


INSTALL_GITHUB_WORKFLOW = (
    """# SlopShield - vendored engine (tools/slopshield.py).
# Static rules run for every language; ruff/pytest below unlock Python lint.
# For Rust/Go/Node/C++ lint+builds, add their setup steps (see README) or
# use the reusable workflow: thisisforlearn/slopshield (pin by full SHA).
name: SlopShield
on:
  push:
  pull_request:
  workflow_dispatch:
jobs:
  slopshield:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - name: Install pinned Python tools
        run: python -m pip install "ruff==0.15.16" "pytest==8.3.2"
      - name: Run SlopShield
        id: slop
        run: |
          set +e
          python tools/slopshield.py check --sarif-output slopshield-results.sarif
          echo "rc=$?" >> "$GITHUB_OUTPUT"
      - name: Upload SARIF to Security tab
        if: ${{ always() && hashFiles('slopshield-results.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@"""
    + ("85fbd84f16fa50e45d9220231f4d97196476e3bf")
    + """ # codeql-bundle-v2.27.7
        with:
          sarif_file: slopshield-results.sarif
          category: slopshield
      - name: Fail if SlopShield failed
        if: ${{ steps.slop.outputs.rc != '0' }}
        env:
          RC: ${{ steps.slop.outputs.rc }}
        run: exit "$RC"
"""
)

INSTALL_GITLAB_SNIPPET = """# --- slopshield vendored engine (added by `slopshield.py install`) ---
slopshield:check:
  stage: test
  image: python:3.12.16-bookworm
  timeout: 30m
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH
    - if: $CI_COMMIT_TAG
  script:
    - python3 -m pip install --no-cache-dir "ruff==0.15.16" "pytest==8.3.2"
    - python3 tools/slopshield.py check
"""


INSTALL_GITHUB_REUSABLE = """# SlopShield reusable workflow (full gate, all OSes).
# PIN: replace @v1 below with @<40-char-release-commit-sha> # v1.0.0 -
# SlopShield's own action-pinning rule will (intentionally) flag @v1.
name: SlopShield
on: [push, pull_request, workflow_dispatch]
jobs:
  slopshield:
    if: ${{ github.ref_type != 'tag' }}
    uses: thisisforlearn/slopshield/.github/workflows/slopshield.yml@v1
    permissions:
      contents: read
      security-events: write
      pull-requests: read
  slopshield-release:
    if: ${{ github.ref_type == 'tag' }}
    uses: thisisforlearn/slopshield/.github/workflows/slopshield.yml@v1
    permissions:
      contents: write
      security-events: write
      pull-requests: read
      id-token: write
      attestations: write
"""

INSTALL_GITHUB_COMPOSITE = """# SlopShield composite action (lightweight in-workflow gate).
# PIN: replace @v1 below with @<40-char-release-commit-sha> # v1.0.0 -
# SlopShield's own action-pinning rule will (intentionally) flag @v1.
name: SlopShield
on: [push, pull_request, workflow_dispatch]
jobs:
  slopshield:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: thisisforlearn/slopshield@v1
"""

INSTALL_HOOK = """#!/bin/sh
# SlopShield pre-commit hook (added by `slopshield.py install`).
# Bypass once with: SLOPSHIELD_SKIP_HOOK=1 git commit ...
if [ "${SLOPSHIELD_SKIP_HOOK:-}" = "1" ]; then
  exit 0
fi
PY=$(command -v python3 || command -v python)
exec "$PY" tools/slopshield.py check --quiet
"""


def _github_workflow_for(mode: str) -> str:
    if mode == "reusable":
        return INSTALL_GITHUB_REUSABLE
    if mode == "composite":
        return INSTALL_GITHUB_COMPOSITE
    return INSTALL_GITHUB_WORKFLOW


def cmd_install(
    root: Path,
    github: bool,
    gitlab: bool,
    force: bool,
    print_only: bool,
    hooks: bool = True,
    github_mode: str = "vendored",
    master: bool = False,
) -> int:
    workflow_text = _github_workflow_for(github_mode)
    if print_only:
        if github:
            print("# --- .github/workflows/slopshield.yml ---")
            print(workflow_text)
        if gitlab:
            print("# --- append to .gitlab-ci.yml ---")
            print(INSTALL_GITLAB_SNIPPET)
        if hooks:
            print("# --- .githooks/pre-commit (chmod +x; git config core.hooksPath .githooks) ---")
            print(INSTALL_HOOK)
        print("# Engine (vendored copy, no download needed at CI time):")
        print("#   cp slopshield.py tools/slopshield.py   # from this repo's scripts/")
        return 0
    notes: list = []
    dst = root / "tools" / "slopshield.py"
    src = Path(__file__).resolve()
    if dst.resolve() == src:
        notes.append(f"engine already vendored here ({dst})")
    elif dst.exists() and not force:
        notes.append(f"kept existing {dst} (use --force to overwrite with this version)")
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        notes.append(f"vendored engine -> {dst}")
    if github:
        wf = root / ".github" / "workflows" / "slopshield.yml"
        if wf.exists() and not force:
            notes.append(f"kept existing {wf}")
        else:
            wf.parent.mkdir(parents=True, exist_ok=True)
            wf.write_text(workflow_text, encoding="utf-8", newline="\n")
            notes.append(f"wrote {wf} (mode: {github_mode})")
    if gitlab:
        ci = root / ".gitlab-ci.yml"
        if ci.exists():
            text = ci.read_text(encoding="utf-8-sig", errors="replace")
            if "slopshield:check:" in text:
                notes.append(f"{ci} already has a slopshield:check job")
            else:
                with ci.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write("\n" + INSTALL_GITLAB_SNIPPET)
                notes.append(f"appended slopshield:check to {ci}")
        else:
            ci.write_text(INSTALL_GITLAB_SNIPPET, encoding="utf-8", newline="\n")
            notes.append(f"wrote {ci}")
    if hooks:
        hook = root / ".githooks" / "pre-commit"
        if hook.exists() and not force:
            notes.append(f"kept existing {hook}")
        else:
            hook.parent.mkdir(parents=True, exist_ok=True)
            hook.write_text(INSTALL_HOOK, encoding="utf-8", newline="\n")
            with suppress(OSError):
                hook.chmod(0o755)
            notes.append(f"wrote {hook}")
        if (root / ".git").exists():
            _git(root, "config", "core.hooksPath", ".githooks")
            notes.append("git config core.hooksPath .githooks (pre-commit gate active)")
    for n in notes:
        print(n)
    print("Done. Verify locally: python tools/slopshield.py check")
    print("No .slopshield.yml needed (strict defaults); add one only to tune rules.")
    if master:
        print("Master install complete: engine + GitHub + GitLab + pre-commit hook.")
        print("Update later: python tools/slopshield.py install --force")
        print("Remove: delete the workflow/job/hook files listed above (nothing else was changed).")
    return 0


def cmd_ai_rules(root: Path, target: str) -> int:
    path = (root / target) if not os.path.isabs(target) else Path(target)
    start = "<!-- slopshield:ai-rules:start -->"
    end = "<!-- slopshield:ai-rules:end -->"
    existing = None
    if path.exists():
        try:
            existing = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"ai-rules: cannot read {path}: {exc}\n")
            return 2
        if start in existing and end in existing and existing.index(start) < existing.index(end):
            pre, rest = existing.split(start, 1)
            _, post = rest.split(end, 1)
            new = pre + AI_RULES_BLOCK + post
        elif start in existing and end in existing:
            # Reversed markers: file is pre + END + stale body + START + post.
            # Drop the stale span, keep pre and post, insert a fresh block -
            # idempotent instead of duplicating forever.
            e_idx = existing.index(end)
            s_idx = existing.index(start)
            pre = existing[:e_idx].rstrip()
            post = existing[s_idx + len(start) :].strip()
            new = (pre + "\n\n" if pre else "") + AI_RULES_BLOCK + "\n"
            if post:
                new += "\n" + post + "\n"
        else:
            new = existing.rstrip() + "\n\n" + AI_RULES_BLOCK + "\n"
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        new = "# Agent rules\n\n" + AI_RULES_BLOCK + "\n"
    if existing != new:
        try:
            path.write_text(new, encoding="utf-8", newline="\n")
        except OSError as exc:
            sys.stderr.write(f"ai-rules: cannot write {path}: {exc}\n")
            return 2
        print(f"ai-rules written to {path}")
    else:
        print(f"ai-rules already up to date in {path}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="slopshield",
        description=__doc__.splitlines()[0],
        epilog="Exit codes: 0 = pass / fixed / built, 1 = blocking slop or a "
        "fixer/build step failed, 2 = config or usage error. Global flags "
        "(--root/--config/--allow-custom) must precede the subcommand.\n"
        "Examples:\n"
        "  python scripts/slopshield.py check\n"
        "  python scripts/slopshield.py --allow-custom check --format sarif --output report.sarif\n"
        "  python scripts/slopshield.py check --write-baseline baseline.json",
    )
    parser.add_argument("--root", default=".", help="project root (default: cwd)")
    parser.add_argument(
        "--config", default=None, help="config path (default: <root>/.slopshield.yml)"
    )
    parser.add_argument(
        "--config-required",
        action="store_true",
        help="treat a missing --config file as an error (default: strict defaults)",
    )
    parser.add_argument(
        "--allow-custom",
        action="store_true",
        help="trust and execute custom.* commands from .slopshield.yml "
        "(default: refused - a cloned repo must not run shell code on check)",
    )
    parser.add_argument("--version", action="version", version=f"slopshield {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="run the slop/security gate")
    p.add_argument(
        "--json", action="store_true", help="emit the JSON report (alias for --format json)"
    )
    p.add_argument(
        "--format", default="text", choices=["text", "json", "sarif"], help="output format"
    )
    p.add_argument(
        "--output", default=None, help="write json/sarif report to this file instead of stdout"
    )
    p.add_argument(
        "--sarif-output",
        default=None,
        help="also write a SARIF report to this file (text/json output unchanged)",
    )
    p.add_argument(
        "--quiet", "-q", action="store_true", help="verdict only: suppress tool logs and progress"
    )
    p.add_argument("--no-progress", action="store_true", help="disable the progress bar")
    p.add_argument(
        "--baseline", default=None, help="suppress known issues listed in this baseline file"
    )
    p.add_argument("--write-baseline", default=None, help="write current issues as a baseline file")

    p = sub.add_parser("fix", help="apply safe auto-fixes")
    p.add_argument("--json", action="store_true", help="emit a JSON summary")
    p.add_argument("--no-progress", action="store_true", help="disable the progress bar")

    p = sub.add_parser("build", help="build + test on this OS")
    p.add_argument("--json", action="store_true", help="emit a JSON summary")
    p.add_argument(
        "--no-progress", action="store_true", help="accepted for symmetry (build has no bar)"
    )

    p = sub.add_parser("package", help="build a release archive + SHA256SUMS")
    p.add_argument("--out", default=".slopshield-dist")
    p.add_argument("--os-label", default=None)
    p.add_argument("--arch", default=None)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("detect", help="detect ecosystems in the repo")
    p.add_argument(
        "--format", default="text", choices=["text", "json", "github-output", "gitlab-dotenv"]
    )

    p = sub.add_parser("matrix", help="resolve the OS matrix (config or defaults)")
    p.add_argument("--platform", default="github", choices=["github", "gitlab"])
    p.add_argument("--os", default="", help="JSON list or comma list override")

    p = sub.add_parser(
        "install",
        help="ultra-easy setup: vendor the engine + write GitHub/GitLab CI "
        "(copy-paste with --print-only)",
    )
    p.add_argument("--no-github", action="store_true", help="skip the GitHub workflow")
    p.add_argument("--no-gitlab", action="store_true", help="skip the GitLab job")
    p.add_argument("--no-hooks", action="store_true", help="skip the pre-commit hook")
    p.add_argument(
        "--master",
        action="store_true",
        help="everything: vendored engine + GitHub + GitLab + pre-commit hook, with summary",
    )
    p.add_argument(
        "--github-mode",
        default="vendored",
        choices=["vendored", "reusable", "composite"],
        help="vendored (default, pinned, works offline) | reusable workflow "
        "caller | composite action",
    )
    p.add_argument(
        "--force", action="store_true", help="overwrite existing vendored engine/workflow"
    )
    p.add_argument(
        "--print-only", action="store_true", help="print snippets instead of writing files"
    )

    p = sub.add_parser("ai-rules", help="install/refresh the AI-agent rules block")
    p.add_argument("--file", default="AGENTS.md")

    p = sub.add_parser(
        "brief",
        help="generate a constrained task brief for a weaker model (its code is never run)",
    )
    p.add_argument("--task", default="", help="what the model should change")
    p.add_argument(
        "--scope", action="append", default=[], help="file to include in the brief (repeatable)"
    )
    p.add_argument("--out", default=None, help="write the brief to this file instead of stdout")

    p = sub.add_parser(
        "review-patch",
        help="statically review a model's unified diff (no code from the patch is ever executed)",
    )
    p.add_argument("--patch", default="-", help="patch/response file (default: stdin via '-')")
    p.add_argument("--json", action="store_true", help="emit the verdict as JSON")
    p.add_argument(
        "--base-ref",
        default=None,
        help="review against this git ref's versions of touched files "
        "(via git show) instead of the working tree",
    )
    p.add_argument(
        "--write-patch",
        default=None,
        help="on ACCEPT, write a clean approved.patch here ready for: git apply <file>",
    )
    p.add_argument(
        "--apply-branch",
        default=None,
        help="on ACCEPT, git-apply the patch and commit it (one feat(model) "
        "commit) on this branch - you must already be on that branch with a "
        "clean tree; never commits itself on REVISE/REJECT",
    )
    p.add_argument(
        "--queue", default="FEATURES.md", help="feature queue file (for --apply-branch check-off)"
    )

    p = sub.add_parser(
        "next-feature",
        help="brief for the next unchecked feature in the queue "
        "(continuation state for ONE weak AI)",
    )
    p.add_argument("--queue", default="FEATURES.md", help="feature queue file")
    p.add_argument("--branch", default="weak-ai", help="weak AI's dedicated branch")
    p.add_argument("--out", default=None, help="write the brief to this file instead of stdout")

    p = sub.add_parser(
        "snapshot",
        help="regenerate the weak-AI handoff snapshot (.slopshield-handoff.md)",
    )
    p.add_argument("--queue", default="FEATURES.md", help="feature queue file")
    p.add_argument("--branch", default="weak-ai", help="weak AI's dedicated branch")

    p = sub.add_parser(
        "record-gate", help="record a full-gate (with tools) result in the model ledger"
    )
    p.add_argument("--result", required=True, choices=["pass", "fail"], help="full gate outcome")
    p.add_argument("--branch", default="weak-ai", help="branch the gate ran on")
    p.add_argument("--note", default="", help="optional note (e.g. CI run URL)")

    p = sub.add_parser(
        "strong-review",
        help="token-cheap digest for the STRONG model: titles + scores + flagged hunks only",
    )
    p.add_argument("--base", default="main", help="base branch/ref to diff from")
    p.add_argument("--branch", default="weak-ai", help="weak AI branch to review")
    p.add_argument(
        "--max-lines", type=int, default=400, help="cap for flagged diffs (token budget)"
    )
    p.add_argument("--out", default=None, help="write the digest to this file instead of stdout")

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    if not root.is_dir():
        sys.stderr.write(f"root {root} is not a directory\n")
        return 2
    cfg_path = Path(args.config) if args.config else None
    if cfg_path and not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    cfg = load_config(root, cfg_path)
    cfg.allow_custom = bool(args.allow_custom)
    if args.config_required:
        required_path = cfg_path or (root / ".slopshield.yml")
        if not required_path.exists():
            cfg.errors.append(f"required config {required_path} not found")
    exec_commands = ("check", "fix", "build", "package")
    if args.command in exec_commands:
        if cfg.custom and not cfg.allow_custom:
            cfg.errors.append(
                "custom.* commands in config require --allow-custom "
                "(refusing to execute commands from a repo file by default)"
            )
        if cfg.errors:
            for e in cfg.errors:
                sys.stderr.write(f"CONFIG ERROR: {e}\n")
            want_json = getattr(args, "json", False) or getattr(args, "format", None) == "json"
            want_sarif = getattr(args, "format", None) == "sarif"
            if want_sarif:
                empty = {
                    "issues": [],
                    "summary": {"block": 0, "warn": 0, "files_scanned": 0},
                }
                print(json.dumps(_sarif_report(empty, cfg), indent=2))
            elif want_json:
                if args.command == "check":
                    # Same full schema as a normal run (empty issues), so
                    # JSON consumers need no exit-2 special case.
                    print(
                        json.dumps(
                            {
                                "ok": False,
                                "tool": "slopshield",
                                "version": VERSION,
                                "ecosystems": {},
                                "tools_used": {},
                                "downgrades": cfg.downgrades,
                                "config_errors": cfg.errors,
                                "stats": {},
                                "summary": {"block": 0, "warn": 0, "files_scanned": 0},
                                "issues": [],
                            },
                            indent=2,
                        )
                    )
                else:
                    print(json.dumps({"ok": False, "config_errors": cfg.errors}, indent=2))
            return 2
    elif (
        args.command
        in ("matrix", "brief", "review-patch", "next-feature", "snapshot", "record-gate")
        and cfg.errors
    ):
        # detect/ai-rules do not consume the rules config: a broken config
        # must not break the CI matrix job that runs detect first.
        for e in cfg.errors:
            sys.stderr.write(f"CONFIG ERROR: {e}\n")
        return 2

    def _rel(p):
        if not p:
            return None
        return Path(p) if os.path.isabs(p) else root / p

    if args.command == "check":
        return cmd_check(
            root,
            cfg,
            args.json,
            args.no_progress,
            fmt=args.format,
            quiet=args.quiet,
            baseline=_rel(args.baseline),
            write_baseline=_rel(args.write_baseline),
            output=_rel(args.output),
            sarif_output=_rel(args.sarif_output),
        )
    if args.command == "fix":
        return cmd_fix(root, cfg, args.json, args.no_progress)
    if args.command == "build":
        return cmd_build(root, cfg, args.json, args.no_progress)
    if args.command == "package":
        os_label = args.os_label or (
            "windows" if os.name == "nt" else "macos" if sys.platform == "darwin" else "linux"
        )
        return cmd_package(
            root,
            cfg,
            (root / args.out) if not os.path.isabs(args.out) else Path(args.out),
            os_label,
            args.arch or platform.machine(),
            args.json,
        )
    if args.command == "detect":
        return cmd_detect(root, args.format, cfg)
    if args.command == "matrix":
        return cmd_matrix(root, cfg, args.platform, args.os)
    if args.command == "install":
        return cmd_install(
            root,
            not args.no_github,
            not args.no_gitlab,
            args.force,
            args.print_only,
            hooks=not args.no_hooks,
            github_mode=args.github_mode,
            master=args.master,
        )
    if args.command == "ai-rules":
        return cmd_ai_rules(root, args.file)
    if args.command == "brief":
        return cmd_brief(root, cfg, args.task, args.scope, _rel(args.out))
    if args.command == "review-patch":
        if args.patch == "-":
            patch_text = sys.stdin.read()
        else:
            patch_path = _rel(args.patch)
            try:
                patch_text = patch_path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                sys.stderr.write(f"review-patch: cannot read {patch_path}: {exc}\n")
                return 2
        return cmd_review_patch(
            root,
            cfg,
            patch_text,
            args.json,
            base_ref=args.base_ref,
            write_patch=_rel(args.write_patch),
            apply_branch=args.apply_branch,
            queue_rel=args.queue,
        )
    if args.command == "next-feature":
        return cmd_next_feature(root, cfg, args.queue, args.branch, _rel(args.out))
    if args.command == "snapshot":
        return cmd_snapshot(root, args.queue, args.branch)
    if args.command == "record-gate":
        return cmd_record_gate(root, args.branch, args.result, args.note)
    if args.command == "strong-review":
        return cmd_strong_review(root, args.base, args.branch, args.max_lines, _rel(args.out))
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(1)
