# Configuration

Settings are in `~/.config/wormdrive/config.toml`, on both macOS and Linux. All are optional. A misspelled one is an error. Run `worm restart` after a change.

```toml
[device]
name = "laptop"         # default: the host name
port = 7464             # UDP port to listen on
trash_days = 30         # how long replaced and deleted files are kept (a huge number: forever, 0: up to an hour)
update_check = true     # look for a new release once a day (only in network mode "default")
mdns = true             # find other devices on the local network
blind_only = false      # on a blind peer: refuse to run if it ever holds a folder key

[network]
mode = "default"        # "default", "tailnet-only" or "lan-only"
relays = ["https://relay.example.com"]   # your own iroh-relay servers, in default mode

[guard]                 # hold back a directory that gains this much in window_secs
files = 5000
mb = 500
window_secs = 60
```

`worm` writes the `[[folder]]` and `[[peer]]` sections. In a folder you can change:

```toml
[[folder]]
# id, root and path, as `worm` wrote them
git = "sync"            # "ignore": each machine keeps its own .git

[folder.ignore]         # on this device only
rules = ["*.iso"]       # gitignore syntax
rescue = true           # sync .env and the like even if git ignores them
use_gitignore = true
```

Ignore rules for every folder on this device go in `~/.config/wormdrive/ignore`, in gitignore syntax. See [ignoring files](../guide/ignoring-files.md).

## Environment variables

| Variable | What it does |
| --- | --- |
| `WORMDRIVE_CONFIG_DIR` | Use this directory for settings |
| `WORMDRIVE_DATA_DIR` | Use this directory for keys, indexes and trash. `worm start` then runs a separate service |
| `WORMDRIVE_TAILSCALE` | Path to the `tailscale` command, or `off` to not use it |

The installer has a few of its own, listed at the top of [`install.sh`](https://github.com/jayson-clark/wormdrive/blob/main/scripts/install.sh).
