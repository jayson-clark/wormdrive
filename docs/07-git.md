# 07 — Git handling

## Why this is hard

`.git` is a small database written by many processes, without any notion of being replicated:

- Writes are protected by **lock files** (`index.lock`, `HEAD.lock`, `refs/heads/main.lock`, `packed-refs.lock`, …) and made atomic by rename.
- **Refs must never point to objects that don't exist.** If `refs/heads/main` arrives before its commit object, the repo is broken until the object arrives.
- `git gc` / `git repack` rewrite large packfiles and delete loose objects in bursts.
- The `index` file contains stat data (mtime, inode, dev) for working-tree files, which is only meaningful on the machine that wrote it.

Generic sync tools copy files one at a time, in arbitrary order, while git is mid-operation. That's how repos get corrupted. wormdrive treats each repository's `.git` as a **transactional unit**.

## Modes

Per folder (or per repo through `.wormignore` directives):

| Mode | Behavior |
| --- | --- |
| `git = "sync"` (**default**, a headline feature) | `.git` is synced with the transactional rules below |
| `git = "ignore"` | `.git/` is not synced at all. Each machine manages its own repo state. |

## Detecting repositories

During scanning, a directory containing a `.git` **directory** is a repo root. Everything under it (except the exclusions below) is handled by the git sync path, not the normal per-file path.

- A `.git` **file** (worktrees, some submodule layouts) is synced as a normal file. See limitations.
- Submodules using `.git/modules/<name>` (the modern layout) work automatically as part of the parent `.git`.

## Excluded inside `.git`

Never synced, because they're machine-local, transient or regenerable:

```
*.lock
gc.pid
gc.log
objects/pack/tmp_*
objects/incoming-*
objects/pack/*.keep     (transient keeps from fetch/receive)
fsmonitor--daemon/
fsmonitor--daemon.ipc
rr-cache/                (optional; kept by default)
```

## Publishing changes (sending side)

All events under `.git/` go into a per-repo **pending set**, *not* the normal settle pipeline.

The pending set is published as a single **batch** only when the repo is **quiescent**:

1. **No lock files** exist anywhere in `.git` (we track `*.lock` creation/removal through watcher events, and double-check with a quick scan of known lock locations before publishing), **and**
2. **No `.git` events for 150 ms.**

Then scan every pending path and write all the records with one `BatchId` and a `git` flag. A typical `git commit` publishes ~50–200 ms after the command finishes.

A long operation (an interactive rebase sitting at an editor, a `git bisect` session) holds lock files only briefly between steps. Every quiet gap between steps publishes a consistent intermediate state, which is fine: each one is a valid repo state.

## Applying changes (receiving side)

A git batch is applied only when:

1. **All chunks for the batch are local** (fetched first; see [05](05-networking.md#prioritization)), **and**
2. **The local repo is quiescent** (no lock files), **and**
3. **The local repo has no unpublished pending changes.** If it does, this is a concurrent git change → see conflicts below.

Then:

1. **Take `.git/index.lock` ourselves.** That's git's own mutual exclusion, so any git command run during the apply fails fast with git's usual "another git process seems to be running" message instead of racing us. A stale lock we left behind (crash) is detected at startup by a `wormdrive` marker in the file and removed.
2. Stage every file to temp files, then rename them in **dependency order**:
   1. `objects/` (loose objects, then `.pack` before its `.idx`, then `.rev`/`.bitmap`)
   2. `packed-refs`, `refs/**`
   3. `logs/**` (reflogs)
   4. `config`, `info/*`, `hooks/*`, other files
   5. `HEAD`, `ORIG_HEAD`, `FETCH_HEAD`, `MERGE_HEAD`, …
   6. `index`, last: write the new content into the `index.lock` we hold, then rename `index.lock` → `index`. That's exactly how git commits an index update, and the rename also releases our lock.
3. Deletions of objects and packs (after a remote `gc`) are applied **last**, after refs no longer point at them.
4. If the batch didn't include `index`, release the lock by deleting our `index.lock`.

With this ordering, a reader at any moment sees refs that point only to objects that exist.

### Working tree vs `.git` ordering

A `git checkout` changes both the working tree and `.git` (HEAD, index). The sender publishes both, normally as two batches very close together. The receiver applies the working-tree batch first and the `.git` batch right after, so `git status` on the receiving machine briefly looks dirty and then settles. That's harmless and lasts milliseconds.

### The `index` file and stat data

The synced `index` contains the *sender's* stat data. On the receiver, the first `git status` sees mismatched stat info and re-hashes the affected files, then rewrites the index with correct local stat data. The result is correct, just a one-time slower `git status` after big changes. (The rewritten index is a local change and syncs back. That's harmless but noisy, so a later optimization is to skip publishing index rewrites where only stat data changed.)

## Conflicts

Both machines changed the same repo while unable to reach each other, for example a commit on the laptop on a plane and a commit on the desktop at home.

Git data mostly merges itself, and we take advantage of that:

| Part | Merge strategy |
| --- | --- |
| `objects/` | **Union.** Objects are content-addressed and immutable, so both sides' objects are simply kept. |
| `refs/**`, `packed-refs` | Deterministic winner (same rule as [04](04-sync-model.md#conflicts)). The **loser's refs are preserved** as `refs/wormdrive/conflicts/<device>/<original-ref>`, so no commits are lost. |
| `HEAD`, `index`, `*_HEAD`, `config` | Winner's version. Loser's saved to trash. |
| reflogs | Union (append both, sorted by timestamp). |

The user gets a notification:

> `wormdrive/` had diverging git history. The desktop's `main` is current. The laptop's `main` is saved as `refs/wormdrive/conflicts/laptop/heads/main`. Merge or rebase it when ready: `git merge wormdrive/conflicts/laptop/heads/main`.

That's the same experience as a diverged remote branch, which developers already know how to handle.

The working tree goes through normal per-file conflict handling (conflict copies). `worm status` groups them under the repo.

## `git gc` and large repos

- `gc`/`repack` produce big new packfiles. Content-defined chunking recovers some dedup between old and new packs (unchanged delta chains often survive), but expect some re-transfer after a repack.
- Background (auto-detached) gc needs no special handling: it holds `gc.pid` and lock files while running, so we simply wait for quiescence.
- A future optimization: since both sides have git, instead of syncing pack bytes we could run the equivalent of `git fetch` between the two repos (pack negotiation over our QUIC channel). That would be dramatically more efficient for large histories. Deferred until we have usage data.

## Limitations (v1)

- **Worktrees** (`git worktree add`) store absolute paths in `.git/worktrees/*/gitdir` and in the worktree's `.git` file. They only work if the folder is at the **same absolute path** on every machine. wormdrive detects worktrees and warns when the paths differ.
- **Bare repos and `--separate-git-dir`** aren't detected as repos in v1. They sync as plain files with normal rules. Don't do this while git is running.
- **core.fsmonitor / untracked cache** are machine-local optimizations. Their data files are excluded, and git rebuilds them.
- **Git LFS:** `.git/lfs/objects` is synced like any other objects (content-addressed, merged by union). That works but can be large. Consider `git = "sync"` with `lfs = false` to exclude it.
