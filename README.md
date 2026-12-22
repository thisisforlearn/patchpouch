<div align="center">

### 🌐 [patchpouch website →](https://thisisforlearn.github.io/patchpouch/) — the easy, interactive guide for your system

</div>

# 📦 PatchPouch

**Share code without git.** Edit a project like a normal folder, send the changes back as one small zip, and the developer merges them safely — with a backup and an undo button. No accounts, no git, no developer tools.

## Install — one copy-paste

**Windows** (PowerShell):

```powershell
winget install --id Vaibhav.PatchPouch
```

```powershell
irm https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.ps1 | iex
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.sh | sh
```

Want the newest (nightly) build instead? See the [website](https://thisisforlearn.github.io/patchpouch/#install) — it switches the command for your OS in one click.

## How it works

**Sending changes (no git needed):**

1. Unzip the share file you were sent and edit the files normally.
2. Run `patchpouch` (a friendly menu) or `patchpouch pack` in that folder.
3. Send the one small `.patchpouch.zip` it makes back to the developer.

**On the developer's side:**

```bash
patchpouch snapshot      # once: share the project + baseline
patchpouch check pkg.patchpouch.zip --into .   # dry run: see exactly what would happen
patchpouch merge pkg.patchpouch.zip --into .   # checked merge, backed up
patchpouch undo          # changed your mind? put it back
```

Conflicts never guess: by default a conflicted merge changes nothing, and `--on-conflict review` saves copies of both versions for you.

## More

- 🌐 [Website](https://thisisforlearn.github.io/patchpouch/) — interactive guide for your OS
- 🧑‍💻 [Developer README](README-DEV.md) — full command reference, safety model, building from source
- 📐 [Design doc](docs/DESIGN.md) — how packages, 3-way merge and undo work

Author: **Vaibhav** · License: [GPL-3.0-or-later](LICENSE) · Code: [GitHub](https://github.com/thisisforlearn/patchpouch)
