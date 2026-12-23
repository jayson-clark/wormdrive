# App and background service

## Installing

`scripts/install.sh` installs the latest release when run through `curl`, and what it builds (`scripts/build.sh`) when run from a checkout. Run it again to update: it first tries whether the new programs run, and puts the old version back if the new daemon doesn't start. Run it with `--uninstall` to remove everything but folders, keys and settings. (`scripts/test-install.sh` tries all that with stand-ins.)

- **macOS:** `Wormdrive.app` holds the menu bar app, `wormdrived` and `worm`, and goes in `/Applications`; `worm` is linked onto the PATH. Built from a checkout, it's signed with the first code signing identity there is, so macOS remembers the permissions given to it across updates. Downloads aren't signed with an identity, so it asks again after each update ([releases](../development/releases.md)).
- **Linux:** `worm` and `wormdrived` go in `~/.local/bin`.

## The service

`worm start` installs the service and runs it: a launchd agent (`~/Library/LaunchAgents/dev.wormdrive.daemon.plist`) or a systemd user unit (`wormdrive.service`).

| What happened | Then |
| --- | --- |
| Login | It starts |
| Crash, `kill`, `kill -9`, Quit in Activity Monitor | It's started again |
| `worm stop`, or "Quit and Stop Syncing" in the app | It stays stopped until `worm start`, opening the app, or the next login |

This rests on the exit status: 0 only for a requested stop. With `--service`, SIGTERM exits with 143, which both service managers treat as a reason to restart unless they sent it.

One daemon runs per data directory (`daemon.lock`). With no folders it waits for one. A folder that can't be read at startup (an unmounted disk, a permission macOS hasn't been given) is reported and looked at again every 15 s; the others sync meanwhile. So is one whose index or keys can't be opened or whose files can't be watched, every 30 s. The same goes for a folder whose root is another directory than before (see [change detection](./change-detection.md#a-root-that-isnt-the-folder)), also when that happens while it runs: the daemon reloads itself. It raises its own limit on open files to what the system allows, up to 10,240. The log is `~/Library/Logs/wormdrive.log` (10 MB, one old file kept) or the journal. A log that can't be written (a full disk) loses lines, and nothing else. The error that ended the last run is in `last-error` in the data directory.

With `WORMDRIVE_DATA_DIR` set, `worm start` makes a separate service with its own name, for trying things out.

## The control socket

`control.sock` in the data directory (mode 0600). One JSON request per connection, answered with JSON lines: `{"cmd":"status"}`, `watch` (again whenever something changes), `stop`, `reload`. Types: `wormdrive_core::control`.

`reload` finishes what's being applied, then the process replaces itself, with the current config and binary. `worm folder create`, `worm folder remove` and `worm join` do it by themselves. `started_ns` in the status tells one run from the next: `worm restart` waits for another one, of its own version, and fails if there's none.

Commands that change `config.toml` lock its directory meanwhile, so none undoes what another one changed.

`worm status --json --watch` is the same for scripts and front ends; it also reports when there's no daemon. The menu bar app is built on it, and does everything else by running `worm`.

## Alerts and notifications

The status lists what needs attention, each with an id that stays the same while the problem lasts: directories the big-directory guard holds, conflict copies, diverged git history, case collisions, folders that don't sync. Each is notified once; more than three at once become one notification.

- **macOS:** the app notifies, with Sync It / Ignore It for held directories. Alerts wait until notifications are allowed. macOS refuses notifications from apps in `/tmp`.
- **Linux:** the daemon runs `notify-send`, if there's a desktop session.

## Updates

Once a day the daemon asks GitHub for the newest release, and raises an alert if it's newer. It sends nothing about the device. `update_check = false` turns it off, and it's off in `tailnet-only` and `lan-only` mode. Nothing is installed until you run `worm update`, which runs that release's `install.sh`: the downloads aren't signed, and these programs hold your folder keys.
