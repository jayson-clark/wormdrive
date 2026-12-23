# CI and releases

`.github/workflows/ci.yml` tests, builds and releases. (`docs.yml` publishes this site from `main`.)

| On | It runs |
| --- | --- |
| Pull request | Formatting, clippy, shellcheck, `cargo check` of `fuzz/`, known vulnerabilities (`deny.toml`); the tests and `scripts/test-install.sh` on Linux and macOS; the macOS app is built |
| Push to `main` | The same, and builds all downloads |
| Tag `v*` | The same, then publishes the downloads as a release |

Actions are pinned to commits. A release is built without caches, and has only the four downloads and `install.sh`.

`main` is protected: changes go in through pull requests that pass the lint and test jobs. Version tags can't be moved or deleted.

## Making a release

1. Set `version` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and merge that into `main`. The tag has to match it.
2. Tag it: `git switch main && git pull && git tag v0.2.0 && git push origin v0.2.0`

The release appears once the tests pass, with notes made from the merged pull requests. `install.sh` is part of it, and installs the release it came with.

A tag like `v0.2.0-rc.1` makes a prerelease: the usual install command doesn't pick it up, but its own does:

```sh
curl -fsSL https://github.com/jayson-clark/wormdrive/releases/download/v0.2.0-rc.1/install.sh | sh
```

## The downloads

- **macOS** (`aarch64`, `x86_64`): `Wormdrive.app`, without a code signing identity. Files that `curl` downloads aren't quarantined, so it opens; one downloaded with a browser doesn't. A Developer ID and notarization would fix that, and would let macOS remember permissions across updates.
- **Linux** (`aarch64`, `x86_64`): static musl binaries, which run on any distribution, NixOS and Alpine included. They use mimalloc: with musl's own allocator a first scan took four times as long.
