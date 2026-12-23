//! The big-directory guard: what it holds back.

use super::*;

impl FolderActor {
    /// Hold directories that just gained too many new files (docs/guide/ignoring-files.md, "Big-directory
    /// guard").
    pub(super) fn run_guard(&mut self, r: &ScanReport) {
        let added: Vec<(String, bool, u64)> = {
            let idx = self.scanner.index();
            r.changes
                .iter()
                // (A repository is synced as a whole, whatever its size.)
                .filter(|c| c.kind == ChangeKind::Added && !wormdrive_git::is_git_path(&c.path))
                .filter_map(|c| {
                    let row = idx.get_file(&c.path).ok()??;
                    Some((c.path.clone(), row.kind == FileKind::Dir, row.size))
                })
                .collect()
        };
        if added.is_empty() {
            return;
        }
        let held = self.held.clone();
        let tripped = self
            .guard
            .observe(Instant::now(), &added, &|d| held.iter().any(|h| under(d, &h.path) || under(&h.path, d)));
        if tripped.is_empty() {
            return;
        }
        let now = now_ns();
        let res = self.scanner.index_mut().write(|w| {
            for t in &tripped {
                w.held_upsert(&Held {
                    path: t.path.clone(),
                    files: t.files,
                    bytes: t.bytes,
                    since_ns: now,
                    allowed: false,
                })?;
            }
            Ok(())
        });
        if let Err(e) = res {
            return self.log.line(&format!("{}: holding directories failed: {e}", self.label));
        }
        for t in &tripped {
            self.log.line(&format!(
                "{}: holding {}/: it gained {} files ({}) in under {} s. Not syncing it until you run \
                 `worm ignore {}` or `worm allow {}`",
                self.label,
                t.path,
                t.files,
                bytes(t.bytes),
                self.opts.guard.window.as_secs(),
                self.abs_display(&t.path),
                self.abs_display(&t.path),
            ));
        }
        self.held = self.scanner.index().held().unwrap_or_default();
    }

    pub(super) fn abs_display(&self, rel: &str) -> String {
        self.ctx.root.join(rel).display().to_string()
    }

    /// Pick up changes the CLI made to held directories; drop holds on directories
    /// that are gone or now ignored.
    pub(super) fn reload_held(&mut self) {
        let Ok(mut now) = self.scanner.index().held() else { return };
        let mut gone = Vec::new();
        for h in &now {
            if h.allowed {
                continue;
            }
            let abs = self.ctx.root.join(&h.path);
            let ignored = RelPath::new(&h.path).is_ok_and(|r| self.applier_tree_ignored(&r));
            if ignored || std::fs::symlink_metadata(&abs).map(|m| !m.is_dir()).unwrap_or(true) {
                gone.push(h.path.clone());
            }
        }
        if !gone.is_empty() {
            let _ = self.scanner.index_mut().write(|w| {
                for p in &gone {
                    w.held_remove(p)?;
                }
                Ok(())
            });
            now.retain(|h| !gone.contains(&h.path));
        }
        let was_holding: Vec<&str> = self.held.iter().filter(|h| !h.allowed).map(|h| h.path.as_str()).collect();
        let holding: Vec<&str> = now.iter().filter(|h| !h.allowed).map(|h| h.path.as_str()).collect();
        let released: Vec<String> =
            was_holding.iter().filter(|p| !holding.contains(p)).map(|p| p.to_string()).collect();
        self.status_due |= self.held != now;
        self.held = now;
        for p in &released {
            let why = if self.held.iter().any(|h| &h.path == p) { "allowed" } else { "no longer held" };
            self.log.line(&format!("{}: {p}/ {why}: syncing it", self.label));
        }
        if !released.is_empty() {
            self.publish(false);
        }
    }

    pub(super) fn applier_tree_ignored(&self, rel: &RelPath) -> bool {
        self.scanner.tree().lookup(rel, true).is_ignored()
    }
}
