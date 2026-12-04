# Blind peers

Two devices only sync while both are on. A blind peer fills the gap: an always-on machine, like a VPS or a NAS, that holds your changes until the other device is back. It never gets the keys, so it can't read your files or even their names.

## Set one up

On one of your devices:

```sh
worm pair
```

On the always-on machine, after [installing](./getting-started.md#install):

```sh
worm join <code> --blind
worm start
loginctl enable-linger        # Linux: keep running while logged out
```

To make sure it never holds a key, add this to its `config.toml`. It then refuses to start if it has one:

```toml
[device]
blind_only = true
```

## What it can see

How much data there is, when it changes, and which devices it belongs to. The [threat model](../internals/security.md#threat-model) has the details.
