# Lost devices and recovery

## Remove a device

On any other device:

```sh
worm device list
worm device remove old-laptop
```

It's cut off from your folders and new changes use a new key. Files it already has stay on it, so keep disk encryption (FileVault, LUKS) on for laptops.

If two devices have the same name, use the id that `worm device list` shows (the first 8 digits are enough).

You'll be asked about each device the removed one had added. Keep only those you recognize.

A removal can't be undone. To use that device again, run `worm device reset` on it and pair it as new.

## Make a recovery kit

The kit holds your folders' keys, locked with a 24-word phrase:

```sh
worm recovery-kit
```

Write the phrase on paper; it's shown only once. Keep the kit file somewhere other than your devices. It refuses to replace an existing file.

Make a new kit after you add a folder or remove a device: the old one doesn't have the new keys. The daemon's log says so at each start.

To restore the keys on a new device:

```sh
worm recover <kit>
```

::: warning
This restores keys, not files. Files come from a device you still have. Getting them back from a blind peer with only the kit [isn't possible yet](../development/roadmap.md).
:::
