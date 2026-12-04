# Ignoring files

Build output, dependency folders and other junk you can regenerate never sync, with no setup. Your `.gitignore` files are respected. On top of that, wormdrive syncs a few things git leaves out on purpose, like `.env`, because they only travel between your own machines.

To stop syncing something:

```sh
worm ignore data/raw                  # adds it to .wormignore in the folder's root
```

To find out why a file does or doesn't sync:

```
$ worm check-ignore .env config/local.yml target/debug/app
.env                 SYNCED   rescue list      !.env
config/local.yml     IGNORED  .gitignore:4     config/
                     hint: parent directory is excluded; add `!config/` to .wormignore first
target/debug/app     IGNORED  defaults         target/ (marker: Cargo.toml)
```

`worm ls-ignored` lists what's left out, with sizes. `worm ls-rescued` lists what syncs although git ignores it.

## Where rules come from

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

In short: `.wormignore` beats `.gitignore`.

### Hard excludes

Never synced, whatever the rules say:

- wormdrive's own temp files (`.~wd-*.tmp`)
- OS junk: `.DS_Store`, `Thumbs.db`, `desktop.ini`, `._*` (AppleDouble files)
- Nested wormdrive folders: a subdirectory that is itself the root of another wormdrive folder
- `.git/` contents covered by the git sync rules in [git](../internals/git.md). `.git` follows its own rules, not the user's ignore rules.

### Rescue list

`.gitignore` often excludes exactly the files you can't get back from a remote. Since it only syncs between your own devices, wormdrive re-includes a short list of these by default:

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

The first time a folder syncs rescued files, wormdrive shows a notice for a day (in `worm status` and the app) listing them (*"Syncing 4 files your .gitignore excludes: .env, .env.local, … — these stay end-to-end encrypted. Change with `worm ignore`."*). `worm ls-rescued` lists them at any time.

### Git rules

As in git, they don't apply to files that are committed (or staged): what's in a repository's index syncs whatever the git rules and built-in defaults say, so `git status` is clean on every device. `.wormignore` and the other user sources still apply.

Read wherever they apply, even outside a git repo, since a `.gitignore` in a non-repo directory still expresses intent. Can be turned off per folder with `use_gitignore = false` in `[folder.ignore]`.

### Built-in defaults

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

Generic names like `build/`, `out/` and `bin/` can be real source directories. So these count only next to a file that shows what they are: `bin/` and `obj/` are ignored only next to a `*.csproj`/`*.fsproj`, `build/` only next to a `build.gradle*` / `CMakeLists.txt` / `package.json`, `target/` only next to `Cargo.toml` or `pom.xml`, and so on. Unconditional entries are reserved for names that are never source (`node_modules/`, `__pycache__/`).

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

As in git, a file can't be re-included if a parent directory is excluded, because the walker never descends into that directory. `!config/local.yml` alone has no effect if `.gitignore` says `config/`. You must un-ignore the directory and re-ignore its contents, as shown above. `worm check-ignore` points it out.

## Big-directory guard

A new tool can create a huge build directory that no rule covers. If one directory gains more than **5,000 files or 500 MB within 60 s** ([configurable](../reference/configuration.md)):

1. It isn't sent to your other devices.
2. You get a notification. `worm allow <dir>` syncs it, `worm ignore <dir>` leaves it out for good.

## When rules change

- **A path becomes ignored:** it stops syncing. No device deletes its copy.
- **A path is no longer ignored:** it syncs like a new file.
- **Rule files sync too**, so your devices agree on them. Rules in `config.toml` and the global `ignore` file stay on their device.
