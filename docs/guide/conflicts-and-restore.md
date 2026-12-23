# Conflicts and old versions

## Conflicts

If the same file changes on two devices that can't reach each other, the newer version keeps the name. The other is saved next to it:

```
main.rs
main.rs.conflict-laptop-20261201-2204-3fa91c
```

The name ends that way so compilers and tests don't pick it up. Copy over what you need, then delete it. `worm status` lists the ones that are left.

If one device edits a file and another deletes it, the edit wins.

Diverged git history is [handled separately](./git.md#when-history-diverges).

## Get an old version back

Whatever sync replaces or deletes goes to the trash on that device for 30 days:

```sh
worm restore notes.md --list          # what's there
worm restore notes.md                 # bring back the version before this one
worm restore notes.md --at 2h         # as it was two hours ago
worm restore notes.md --to /tmp/old   # put it somewhere else
worm restore src                      # what's missing from a directory
worm restore src --at 2h              # the whole directory as it was two hours ago
```

If the file is still there, it goes to the trash and the old version takes its place, on your other devices too. Run the same command again to undo it. With `--at` on a directory, files that are newer than that time stay. If the trash doesn't have what was there then, the file is left alone.

Files inside `.git` are never replaced this way: use git, or `--to`.

Your own edits and deletions on a device aren't in that device's trash, only the changes that came from others. If you delete a file here by mistake, look on another device.
