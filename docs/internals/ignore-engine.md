# Ignore engine

How the rules in [ignoring files](../guide/ignoring-files.md) are evaluated. Ignored trees must cost nothing: no watching, no scanning, no hashing.

- Matching uses `ignore::gitignore::Gitignore` matchers, one per (source, directory). They're compiled once and cached per directory.
- **Ignored directories are pruned**: never walked, never watched. This matters most for performance: a JS monorepo can have hundreds of thousands of files in `node_modules`.
- When a rule file (`.wormignore`, `.gitignore`, `.git/info/exclude`) changes, only the subtree it governs is re-evaluated:
  - Paths that are now ignored stop being tracked (see below).
  - Directories that are now un-ignored get scanned and watched.
- **Never part of a folder**, whatever the rules say: other folders inside it, and wormdrive's own data and config directories (a folder can be a home directory). The keys are in there. A folder can't be inside one of those directories either.
- **A rule file that can't be read** isn't the same as none: what it's about could be meant to stay here. Nothing it governs is scanned until it can be read, and the status names it. The same goes for the device's global rules and git's `excludesFile`, for all of the folder.

## When rules change

- **Newly ignored path:** stop tracking. The local file is **not** deleted, and **no deletion is sent** to peers. Peers keep their copies, which become "unmanaged" there too once the rule file syncs.
- **Newly un-ignored path:** scanned and synced like a new file.
- **Rule files are ordinary synced files** (unless ignored themselves), so all devices converge on the same rules. Device-local sources (3, 4) can differ between devices on purpose.
- **Incoming record for a path this device ignores** (for example a device-local rule differs, or the rule file hasn't arrived yet): the record is kept but not written to disk. Once the path is no longer ignored, it's applied.
