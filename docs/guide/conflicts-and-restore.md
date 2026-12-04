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
worm restore notes.md                 # the newest version
worm restore notes.md --at 2h         # as it was two hours ago
worm restore src --to /tmp/old        # a whole directory, somewhere else
```

Your own edits and deletions on a device aren't in that device's trash, only the changes that came from others. If you delete a file here by mistake, look on another device.
