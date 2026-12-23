# Git handling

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
- **Names that some disks take for `.git`** (`.GIT`, `git~1`, `.git` with invisible characters in it) are never synced. On a Mac their files would land in `.git` without any of the care below. git refuses such names too.

## Excluded inside `.git`

Never synced, because they're machine-local, transient or regenerable:

```
*.lock
gc.pid
gc.log
objects/pack/tmp_*       (git's temp files: written without a lock,
objects/pack/.tmp-*       renamed into place when done)
objects/*/tmp_obj_*
objects/info/commit-graphs/tmp_*
objects/incoming-*
objects/pack/*.keep     (transient keeps from fetch/receive)
fsmonitor--daemon/
fsmonitor--daemon.ipc
rr-cache/                (optional; kept by default)
```

## Publishing changes (sending side)

Changes under `.git/` are scanned as they happen (so the index knows them), but they're left out of the normal publish. Each repo has a **quiet window**: every change under its `.git` restarts it.

The repo's changes are published as a single **batch** only when the repo is **quiescent**:

1. **No `.git` changes for 150 ms**, **and**
2. **No lock files** anywhere git takes them (`index.lock`, `HEAD.lock`, `config.lock`, `packed-refs.lock`, `refs/**/*.lock`, commit-graph and multi-pack-index locks, the same in submodules). Lock files are excluded from sync, so the watcher drops their events; they're looked for directly, without walking the loose objects. **and**
3. **A stability scan finds nothing new:** the whole `.git` is rescanned, then `objects/` once more. If either scan finds a change, the window starts again.

The third step is what makes the batch consistent. Git writes an object before any ref that names it. A ref the first scan saw was written before that scan read it, so the object was written even earlier, which is before the second scan read `objects/`. If the second scan found nothing new, the index already had that object. So every ref in a published batch points at an object in the batch or already published.

Then all of the repo's changed paths are published with one batch id, in **apply order** (below). The last record of the batch is marked as its end and carries the author's frontier: everything that had been **applied** to the repo there when it published, which the batch may depend on (a commit's parents can come from any device). What the author had received but not applied yet doesn't count: its changes were made without it. A typical `git commit` is published ~150–200 ms after the command finishes.

A long operation (an interactive rebase sitting at an editor, a `git bisect` session) holds lock files only briefly between steps. Every quiet gap between steps publishes a consistent intermediate state, which is fine: each one is a valid repo state. If a lock file stays for 10 minutes (a crashed git), the daemon says so; the repo isn't synced until it's gone, just as git itself refuses to run.

## Applying changes (receiving side)

All of a repo's pending records are applied together, and only when:

1. **Every batch involved is complete** here (its log is held up to the record that ends it), **and everything its author held is held here too** (the frontier the batch carries). Records from different devices, and a conflict resolution pointing at another device's commit, are covered the same way. If its author was [removed](./security.md#membership) and the batch goes past what is still accepted of its log, it ends there. The frontier also names the device behind each log, so logs of a removed device aren't waited for, even if this device never saw them. **and**
2. **All chunks are local** (staged into temp files first, in the folder's root, so no directory inside `.git` appears early), **and**
3. **The local repo is quiescent** (no lock files), **and**
4. **The local repo has no unpublished changes.** If it does, they're published first, and the two sides are then concurrent → see conflicts below.

Then:

1. **Take `.git/index.lock` ourselves.** That's git's own mutual exclusion, so any git command run during the apply fails fast with git's usual "another git process seems to be running" message instead of racing us. A stale lock we left behind (crash) is detected at startup by a `wormdrive` marker in the file and removed.
2. Stage every file to temp files, then rename them in **dependency order**:
   1. `objects/` (loose objects; then each pack as git writes one: `.pack`, then `.rev`/`.bitmap`/`.mtimes`, then the `.idx` that makes it visible; then the caches that name packs and commits, `multi-pack-index` and `objects/info/*`)
   2. `shallow`, then `packed-refs`, `refs/**`
   3. `logs/**` (reflogs)
   4. `config`, `info/*`, `hooks/*`, other files
   5. `HEAD`, `ORIG_HEAD`, `FETCH_HEAD`, `MERGE_HEAD`, …
   6. The `index`, last. It's renamed into place from its own temp file, so `index.lock` stays held through the deletions.
3. Deletions of objects and packs (after a remote `gc`) are applied **last**, after refs no longer point at them: the caches naming them first, then loose objects, then each pack with its `.idx` first, as git does.
4. Release the lock by deleting our `index.lock`.

With this ordering, a reader at any moment sees refs that point only to objects that exist. Every path is checked against the index just before it's written; if anything in the repo changed meanwhile, nothing is written, the repo is rescanned, and the changes are planned again. If a write fails partway, the rest waits: what was written is a prefix in apply order, which is a valid repo.

### Working tree vs `.git` ordering

A `git checkout` changes both the working tree and `.git` (HEAD, index). The sender publishes both, normally as two batches very close together. The receiver applies the working-tree batch first and the `.git` batch right after, so `git status` on the receiving machine briefly looks dirty and then settles. That's harmless and lasts milliseconds.

### The `index` file and stat data

The synced `index` contains the *sender's* stat data. On the receiver, the first `git status` sees mismatched stat info and re-hashes the affected files, then rewrites the index with correct local stat data. The result is correct, just a one-time slower `git status` after big changes.

That rewrite is **not published** (nor is that of a submodule's or a worktree's `index`). Otherwise two machines that both run `git status` on their own (editors do, every few seconds) would send the index back and forth forever. Each repo keeps a digest of its last synced index that leaves out each entry's stat data and the extensions git rebuilds (cache tree, untracked cache, fsmonitor). Index versions 2–4 are understood, SHA-1 and SHA-256. A local index with the same digest is taken as in sync without being published. An index whose entries changed (`git add`, a checkout) is published as usual.

### Files that differ per device

`core.filemode`, `core.ignorecase`, `core.precomposeunicode` and `core.symlinks` in `.git/config` describe the filesystem the repository is on. When another device's `config` is applied, this device's values of those four stay (a new repository gets what `git init` would choose). The rest of the file syncs.

The `config` and `index` on disk can therefore differ from the published ones. Each device keeps the published content in its index database, so it can still send it to others.

## Conflicts

Both machines changed the same repo while unable to reach each other, for example a commit on the laptop on a plane and a commit on the desktop at home.

Git data mostly merges itself, and we take advantage of that:

| Part | Merge strategy |
| --- | --- |
| `objects/` | **Union.** Objects are content-addressed and immutable: the same path always has the same content. A deletion (a `gc` or `repack` dropping what *its* device's refs no longer reach) loses whenever the repo has changes the deleting device didn't hold, since those can still need the object: the file stays and is published again. The same goes the other way: when a device applies changes whose author held an object and not its deletion here, it fetches the object back first, in the same unit, unless git can still read it (usually its own `gc` moved it into a pack). If one can't be had and the incoming refs, reflogs or index need it (git's own connectivity check, as for a push), the repo waits up to 30 s: often a `gc` on the other side is about to send it in a new pack. Derived files that differ (`commit-graph`) take the winner's. |
| `refs/**` | Deterministic winner (same rule as [the sync model](./sync-model.md#conflicts)). The **loser's ref is preserved** as `refs/wormdrive/conflicts/<device>/<original-ref>`, so no commits are lost. Not if the winner contains it (two devices that both pulled, one a bit later), and not for `refs/remotes/**`, which is one `git fetch` away. If one kept earlier is still there with another value, or is in the way of the name, a short suffix is added (`main-3fa91c`). When one side has a branch `feature` and the other `feature/x`, which can't both exist, `feature/x` stays and `feature` is kept this way. |
| A branch that's gone here, but only because it was packed | `git gc` or `git pack-refs` right after a commit moves the branch into `packed-refs`, which looks like a deletion of its file. If the branch checked out here disappears that way, it's written back at the value `packed-refs` has. A ref that's only in the winning `packed-refs` keeps its own name. |
| `packed-refs` | Winner's file. Each ref only the losing file had, or had with a value the winner's ref doesn't contain (`git merge-base --is-ancestor`), is kept as a conflict ref. Lines that aren't valid ref names (`git check-ref-format`) are skipped: names become paths. The same goes for a loose ref whose deletion lost to an edit: if the deletion was `git pack-refs` moving it into `packed-refs`, its packed value is checked the same way. |
| The checked-out branch | A deletion from another device (`git branch -D` there) of the branch `HEAD` names here loses, as git refuses to delete a branch a worktree has checked out; otherwise the next commit here would start a new root commit. |
| `HEAD`, `index`, `*_HEAD`, a merge or rebase going on | All from the same device: see [One checkout](#one-checkout). |
| `config` and other files | Winner's version. The device whose version lost keeps it in its trash. |
| `shallow` | Union: what either side's history is cut off at still is. |
| A repository deleted on one device | Stays, all of it, if anything in it changed that the deleting device hadn't seen (a commit, a switch to another branch). Path by path, only what changed would stay, which isn't a repository. |
| Worktrees (`.git/worktrees/<name>`) | `git worktree prune` on a device where the worktree isn't deletes its files. Where the worktree is, they stay and are published again. |
| Branches that differ only in case (`Fix`, `fix`) | On a disk that can't have both, the second is shown as a [name collision](./sync-model.md#case-collisions), and the rest of the repo goes on. |
| reflogs | Union (both sides' entries, sorted by timestamp, each once). An entry from the other side naming an object that isn't here is left out. |

### One checkout

`HEAD`, the branch it names, the `index` and the files of a merge, rebase or bisect going on (`MERGE_HEAD`, `rebase-merge/`, …) only make sense together. Taken file by file from two devices, the `index` of one with the commit of the other means that the next `git commit` undoes the other's changes, and half of a rebase can neither go on nor be aborted. So if two devices changed these **while apart**, all of them are taken from one device:

- *Apart* means that neither change was made on a device that had the other one. That can be told from the version of a record (who made it, and the number of its log entry) and the frontier of the batch it was in.
- The side with the newest file wins. An `index` only counts if nothing else is in dispute (staging a file isn't worth another device's commit), and `packed-refs` only after that (`git gc` runs on its own). If only `packed-refs` is in dispute, the side that also changed something else of these wins: deleting some branch on one device doesn't take back a commit made on another. Changes that both sides have don't count, however new.
- The loser takes over the winner's files and publishes them with the winner still named as their author, so no one takes that for another change. What only the loser changed is put back by a device that has the winner's state. A branch that loses becomes a conflict ref, as above.
- Different branches don't get in each other's way, so each stays as it was changed. A branch only one side changed is put back only if the winner has it checked out.
- For one file, a version made by a device that had seen the other one wins, even if it's a deletion. (A directory with files left in it stays, as everywhere.)
- With several devices, conflicts and removed devices at once, rules like these could overrule each other without end. So a device counts how often it settled the same file of a repository. After 8 times in a day with no commit, checkout or staging of its own in between, it goes by the versions alone there, as for ordinary files, which always comes to an end.

Submodules and worktrees have a checkout each. If the batch a change was in is cut short by a removal, there's no telling what its author had seen, and the files are settled one by one.

### Damaged objects

An object never changes, so when a change to one arrives, a power cut or a failing disk damaged it there, or it's another compression of the same content. Before it's applied, git checks it. If it's damaged and the one here isn't, the one here stays and is published again, which repairs it on the other device.

Changes that are each fine can add up to a broken cache: a `git gc` here deletes packs while a `multi-pack-index` written there still names them (an edit beats a delete, so it comes back). git then can't read the objects through it (`failed to load pack`). After every apply, a `multi-pack-index` or `commit-graph-chain` that names a file that isn't there is moved to trash, as a local change. So is a commit-graph that lists a commit the apply deleted. All are caches; git works without them and the next `git gc` writes them again.

Conflict refs made from a ref file are part of the resolution itself. The ones that need the losing content (`packed-refs`, reflogs) are written once it's here, as local changes, and published like any other. Every device that resolves the same conflict writes the same files, so duplicate resolutions merge. A conflict ref that loses a conflict itself just loses: no conflict refs of conflict refs.

The user gets a notification:

> `wormdrive/` had diverging git history. The desktop's `main` is current. The laptop's `main` is saved as `refs/wormdrive/conflicts/laptop/heads/main`. Merge or rebase it when ready: `git merge wormdrive/conflicts/laptop/heads/main`.

That's the same experience as a diverged remote branch, which developers already know how to handle.

The working tree goes through normal per-file conflict handling (conflict copies). `worm status` groups them under the repo.

## `git gc` and large repos

- `gc`/`repack` produce big new packfiles. Content-defined chunking recovers some dedup between old and new packs (unchanged delta chains often survive), but expect some re-transfer after a repack.
- Background maintenance (`git commit` and others start it, detached) holds no lock file we could wait for (git drops `objects/maintenance.lock` when the parent process exits). Its changes are published once the repo is quiet and the stability scan finds nothing new, like any others; see Limitations for a repack running while a batch is applied.
- A future optimization: since both sides have git, instead of syncing pack bytes we could run the equivalent of `git fetch` between the two repos (pack negotiation over our QUIC channel). That would be dramatically more efficient for large histories. Deferred until we have usage data.

## Limitations (v1)

- **Three or more devices that change one checkout at the same time** can still end up with a mix: they settle it two by two, as they hear from each other. In simulations made to provoke this, about 4 % of the repositories did (24 to 34 % without the rule above), and under 1 % with two devices. With two, what's left is a file one of them deletes while the other is still publishing how a conflict about it was settled: it comes back.
- **A losing side that moved a branch only inside `packed-refs`** keeps that value: the file is merged, not put back.
- **Worktrees** (`git worktree add`) store absolute paths in `.git/worktrees/*/gitdir` and in the worktree's `.git` file. They only work if the folder is at the **same absolute path** on every machine. wormdrive detects worktrees and warns when the paths differ.
- **Bare repos and `--separate-git-dir`** aren't detected as repos in v1. They sync as plain files with normal rules. Don't do this while git is running.
- **core.fsmonitor / untracked cache** are machine-local optimizations. Their data files are excluded, and git rebuilds them. The daemon's own git commands run with `core.fsmonitor` and hooks turned off: the config comes from other devices, and nothing in it gets to run there.
- **Git LFS:** `.git/lfs/objects` is synced like any other objects (content-addressed, merged by union). That works but can be large. Consider `git = "sync"` with `lfs = false` to exclude it.
- **Git commands that don't take `index.lock`** (`git branch`, `git update-ref`, `git fetch`, `git gc`, background maintenance) can still run while a batch is being applied. Every path is checked just before it's replaced, so the window is a few microseconds per file, but it isn't zero. A replaced file is in trash. `git repack -a -d` and `git gc --prune=now` also delete at once whatever nothing names yet: run while a batch is being applied, they can drop commits that just arrived (as beside a `git fetch`; see NOTES in `git help gc`). The other device then has them in its trash. A plain `git gc` keeps what's less than two weeks old.
- **A daemon killed while applying** (a crash, `kill -9`, power loss) leaves our `index.lock`, and git refuses to write in that repo until the daemon is started again, which removes it. To go on without the daemon, delete `.git/index.lock` if it says `wormdrive: applying synced changes`.
- **Objects that can't be had:** when incoming changes need an object that was deleted here and no reachable device has it, the repo waits 30 s, then applies without it. `git fsck` then reports it missing until some device sends it.
- **Content nobody has any more:** a repo applies as a unit, so a record whose content no reachable device has (its author lost it before anyone fetched it) holds back the rest of that repo's changes too, and so does a batch whose author held log entries nobody has any more (a device that lost its index before they spread). `worm status` shows them as pending.
- **Borrowed objects** (`git clone --shared`, `--reference`): `objects/info/alternates` names a directory on one device, and other devices can't read the repository without it. The daemon's log says so.
- **reftable** (`git init --ref-format=reftable`) isn't understood; the daemon's log says so. Its files sync like any other `.git` files, and concurrent changes to them don't merge. Use the default `files` ref format.
- **A repo on another filesystem:** a repo on a different filesystem than the folder's root (a mount point inside the folder) can't be applied: its files are staged in the root and renamed into place.
