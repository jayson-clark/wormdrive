# 02 — Ignore rules

## Goals

1. Zero config for typical projects: build dirs and dependency folders never sync.
2. Respect the `.gitignore` files developers already maintain.
3. Let users sync things git ignores on purpose (`.env`, local config) because they move between *your own* E2E-encrypted machines.
4. Ignored trees cost nothing: no watching, no scanning, no hashing.

## Rule sources

Rules are evaluated per path. The sources, from **highest to lowest precedence**:

| # | Source | Location | Synced? |
| --- | --- | --- | --- |
| 1 | **Hard excludes** | built in, not overridable | — |
| 2 | **`.wormignore`** | any directory in the folder (hierarchical, like `.gitignore`) | yes |
| 3 | **Folder config** | `config.toml` → `[folder.ignore]` | no (per device) |
| 4 | **Global user rules** | `$XDG_CONFIG_HOME/wormdrive/ignore` | no (per device) |
| 5 | **Rescue list** | built-in re-includes, e.g. `!.env*` (can be disabled) | — |
| 6 | **Git rules** | `.gitignore` files, `.git/info/exclude`, `core.excludesFile` | yes / no |
| 7 | **Built-in defaults** | curated list (below) | — |

**Precedence by source:** for a path, take the highest-precedence source that has *any* matching rule (ignore or `!negate`). Within that source, normal gitignore semantics apply (the last matching line wins, and deeper files override shallower ones). If no source matches, the path is synced.

A folder's own rules on one device:

```toml
[[folder]]
# id, root and path, as `worm` wrote them

[folder.ignore]
rules = ["*.iso"]       # gitignore syntax
rescue = false          # don't sync .env and the like if git ignores them
use_gitignore = false
```

This is easier to reason about than interleaving all rules into one list. "`.wormignore` beats `.gitignore`" is the whole mental model.

### 1. Hard excludes

Never synced, whatever the rules say:

- wormdrive's own temp files (`.~wd-*.tmp`)
- OS junk: `.DS_Store`, `Thumbs.db`, `desktop.ini`, `._*` (AppleDouble files)
- Nested wormdrive folders: a subdirectory that is itself the root of another wormdrive folder
- `.git/` contents covered by the git sync rules in [07](07-git.md). `.git` follows its own rules, not the user's ignore rules.

### 5. Rescue list

`.gitignore` often excludes exactly the files you can't get back from a remote. Because v1 syncs only between your own encrypted devices, wormdrive re-includes a short list of these by default:

```gitignore
!.env
!.env.*
!*.local          # e.g. .env.local, settings.local.json
!.envrc
!.tool-versions
!.vscode/         # editor workspace settings
!.idea/           # (minus caches, see defaults)
```

These sit *below* user sources, so a `.wormignore` can still say `.env.production` to keep one out. The whole list can be turned off with `rescue = false` in `[folder.ignore]`.

**Decision: on by default, with a notice.** The first time a folder syncs rescued files, wormdrive shows a notice for a day (in `worm status` and the app) listing them (*"Syncing 4 files your .gitignore excludes: .env, .env.local, … — these stay end-to-end encrypted. Change with `worm ignore`."*). `worm ls-rescued` lists them at any time.

### 6. Git rules

As in git, they don't apply to files that are committed (or staged): what's in a repository's index syncs whatever the git rules and built-in defaults say, so `git status` is clean on every device. `.wormignore` and the other user sources still apply.

Read wherever they apply, even outside a git repo, since a `.gitignore` in a non-repo directory still expresses intent. Can be turned off per folder with `use_gitignore = false` in `[folder.ignore]`.

### 7. Built-in defaults

A curated, versioned list of regenerable artifacts:

```gitignore
# JS/TS
node_modules/
.next/
.nuxt/
.turbo/
.parcel-cache/
# Rust
target/
# Python
__pycache__/
*.pyc
.venv/
venv/
.mypy_cache/
.pytest_cache/
.ruff_cache/
.tox/
# JVM
.gradle/
build/
out/
# Go
# (vendor/ is often committed: NOT in defaults)
# .NET
bin/
obj/
# Apple
DerivedData/
*.xcuserstate
.build/
# Misc
.cache/
coverage/
.terraform/
.idea/caches/
.idea/shelf/
*.swp
*~
```

Generic names like `build/`, `out/` and `bin/` can be real source directories. **Decision:** to limit surprises, the defaults have **marker conditions**: `bin/` and `obj/` are ignored only next to a `*.csproj`/`*.fsproj`, `build/` only next to a `build.gradle*` / `CMakeLists.txt` / `package.json`, `target/` only next to `Cargo.toml` or `pom.xml`, and so on. Unconditional entries are reserved for names that are never source (`node_modules/`, `__pycache__/`).

## `.wormignore` syntax

Exactly gitignore syntax, so there's nothing new to learn. Example:

```gitignore
# Sync my local secrets but not prod ones
.env.production

# Keep this one local config even though .gitignore excludes config/
!config/
config/*
!config/local.yml

# Big datasets I regenerate with a script
data/raw/
```

### Gotcha: re-including inside an ignored directory

As in git, a file can't be re-included if a parent directory is excluded, because the walker never descends into that directory. `!config/local.yml` alone has no effect if `.gitignore` says `config/`. You must un-ignore the directory and re-ignore its contents, as shown above. `worm check-ignore` explains this when it happens (see below).

## Evaluation and performance

- Matching uses `ignore::gitignore::Gitignore` matchers, one per (source, directory). They're compiled once and cached per directory.
- **Ignored directories are pruned**: never walked, never watched. This matters most for performance: a JS monorepo can have hundreds of thousands of files in `node_modules`.
- When a rule file (`.wormignore`, `.gitignore`, `.git/info/exclude`) changes, only the subtree it governs is re-evaluated:
  - Paths that are now ignored stop being tracked (see below).
  - Directories that are now un-ignored get scanned and watched.

## Semantics of rule changes

- **Newly ignored path:** stop tracking. The local file is **not** deleted, and **no deletion is sent** to peers. Peers keep their copies, which become "unmanaged" there too once the rule file syncs.
- **Newly un-ignored path:** scanned and synced like a new file.
- **Rule files are ordinary synced files** (unless ignored themselves), so all devices converge on the same rules. Device-local sources (3, 4) can differ between devices on purpose.
- **Incoming record for a path this device ignores** (for example a device-local rule differs, or the rule file hasn't arrived yet): the record is kept but not written to disk. Once the path is no longer ignored, it's applied.

## Big-directory guard

The most common failure is a new tool creating a huge build directory that no rule covers. The scanner tracks how fast new, unignored files appear per directory. If one directory gains more than **5,000 files or 500 MB within 60 s** (configurable):

1. Uploading that subtree is paused (local indexing continues).
2. The user gets a notification: *"`android/app/.cxx/` gained 12,408 files (1.3 GB). Sync it, or ignore it?"*, with a one-click action that appends the path to the nearest `.wormignore`.

## CLI

```
worm check-ignore <path>...     # show the verdict and the deciding rule (source, file, line)
worm ls-ignored [dir]           # list ignored top-level entries with sizes
worm ignore <path>              # add it to the .wormignore in the folder's root
```

Example output:

```
$ worm check-ignore .env config/local.yml target/debug/app
.env                 SYNCED   rescue list      !.env
config/local.yml     IGNORED  .gitignore:4     config/
                     hint: parent directory is excluded; add `!config/` to .wormignore first
target/debug/app     IGNORED  defaults         target/ (marker: Cargo.toml)
```
