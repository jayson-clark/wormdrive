# Git repositories

Repositories sync whole, `.git` included: commits, branches, stashes, staged changes.

Wormdrive waits until git is done before it sends a repository's changes, and applies them in an order that always leaves a valid repository.

## When history diverges

If you commit on two machines while they can't reach each other, one machine's branch wins and the other is kept as a ref. Nothing is lost. `worm status` lists these refs; merge yours like any other branch:

```sh
git merge wormdrive/conflicts/laptop/heads/main
```

## Keep `.git` separate

To sync files but let each machine have its own repository:

```sh
worm folder create ~/code --git ignore
```

## Good to know

- **Worktrees** hold absolute paths, so they only work if the folder is at the same path on every machine.
- **"Another git process seems to be running"** right after a change arrives: wormdrive is updating the repository. Try again. If it stays, the daemon was killed midway; `worm start` clears it.
- **Bare repositories** sync as ordinary files. Don't use them from two machines at once.

How it works, and the other limits, are in [git handling](../internals/git.md).
