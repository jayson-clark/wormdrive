# Networks and Tailscale

Your devices connect directly: over the local network if they can, otherwise over the internet. If no direct connection is possible, traffic goes through a relay, which can't read it. `worm peers` shows the path in use.

## Choose which networks to use

In [`config.toml`](../reference/configuration.md):

```toml
[network]
mode = "tailnet-only"
```

| Mode | Connects over |
| --- | --- |
| `default` | Local network, tailnet and internet, with public relays as the fallback |
| `tailnet-only` | Only your tailnet. Nothing about the device is published outside it |
| `lan-only` | Local network, and addresses you add yourself. No relays |

Run `worm restart` after changing it.

## Tailscale

If Tailscale is running, your devices find each other on it with no setup. Being on your tailnet doesn't give a machine access to your files; only pairing does.

## Firewalls

Wormdrive listens on UDP port 7464. Pairing uses TCP port 7464 while `worm pair` is running.

## If a device isn't found

When joining, say where the other device is:

```sh
worm join <code> --from 192.168.1.20
```

For a device that's already paired, add an address to try. `worm id` on that device shows its id:

```sh
worm peer add desktop <id> --addr desktop.example.com:7464
```
