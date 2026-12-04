# Commands

`worm <command> --help` lists every option.

## Folders

| Command | What it does |
| --- | --- |
| `worm folder create <dir>` | Start syncing a directory. `--git ignore` leaves `.git` out |
| `worm folder list` | List folders |
| `worm folder remove <dir>` | Stop syncing it on this device. Files stay; `--purge` also deletes its keys, index and trash |
| `worm status` | What's waiting, conflicts and trash in each folder. `-v` lists every path |

## Devices

| Command | What it does |
| --- | --- |
| `worm pair` | Show a one-time code to add a device. `--qr` shows it as a QR code too, `--folder <dir>` shares only that folder |
| `worm join <code>` | Join with that code. `--to <dir>` picks the place, `--from <host>` says where the other device is, `--blind` joins as a [blind peer](../guide/blind-peers.md) |
| `worm peers` | Other devices: connected or not, over what path, and how fast |
| `worm device list` | Members of each folder, and removed devices |
| `worm device remove <name>` | Remove a [lost or retired device](../guide/lost-devices.md) |
| `worm device reset` | On a removed device: a new identity, to pair it again |
| `worm peer add <name> <id> --addr <host:port>` | Add an address to try for a paired device |
| `worm id` | This device's id |

## Running

| Command | What it does |
| --- | --- |
| `worm start` | Run in the background, now and at every login |
| `worm stop` | Stop until `worm start` or the next login. `--uninstall` also removes the service |
| `worm restart` | Restart, after a config change |
| `worm update` | Install the newest release |

## Files

| Command | What it does |
| --- | --- |
| `worm restore <path>` | Bring back what sync replaced or deleted. `--list` shows the versions, `--at 2h` picks one, `--to <dir>` puts it elsewhere |
| `worm ignore <path>` | Stop syncing a path |
| `worm allow <dir>` | Sync a directory the [big-directory guard](../guide/ignoring-files.md#big-directory-guard) held back |
| `worm check-ignore <path>...` | Whether paths sync, and the rule that decides |
| `worm ls-ignored` | What's left out, with sizes |
| `worm ls-rescued` | Files that sync although git ignores them |

## Recovery

| Command | What it does |
| --- | --- |
| `worm recovery-kit` | Save every folder's keys, locked with a 24-word phrase |
| `worm recover <kit>` | Restore them on a new device |

## Looking inside

These sync nothing.

| Command | What it does |
| --- | --- |
| `worm scan <dir>` | Show what would sync, and how fast a scan is |
| `worm watch <dir>` | Log changes as they're noticed |
| `worm status --json --watch` | Status for scripts: a line of JSON whenever something changes |
