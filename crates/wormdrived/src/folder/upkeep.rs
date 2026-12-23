//! What runs now and then: the log, the trash, name collisions, memory.

use super::*;

/// Log entries looked at each time when compacting.
pub(super) const COMPACT_PAGE: usize = 500;

/// A version this old replaces earlier ones even if some member never got it.
pub(super) const COMPACT_ALONE: Duration = Duration::from_secs(30 * 86_400);

/// Give freed memory back to the system: glibc keeps what a big scan or sync used.
pub(super) fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim has no preconditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

impl FolderActor {
    /// Retry paths blocked by a case collision once the other name is gone.
    pub(super) fn check_collisions(&mut self) {
        let Ok(paths) = self.scanner.index().collisions() else { return };
        let clear: Vec<String> = paths.into_iter().filter(|p| !self.applier.still_collides(p)).collect();
        if clear.is_empty() {
            return;
        }
        let _ = self.scanner.index_mut().write(|w| {
            for p in &clear {
                w.collision_remove(p)?;
            }
            Ok(())
        });
        for p in &clear {
            self.log.line(&format!("{}: {p}: no longer collides; syncing it", self.label));
        }
        self.status_due = true;
    }

    /// Look at a part of the log, and tell blind peers what was dropped.
    pub(super) fn compact(&mut self) {
        let idx = self.scanner.index_mut();
        let res = (|| {
            if let Some(at) = self.compact_at {
                let recent = now_ns() - COMPACT_ALONE.as_nanos() as i64;
                self.compact_at = self.folder.replica.compact(idx, at, COMPACT_PAGE, recent)?;
            }
            let mut out = Vec::new();
            let blind = self.folder.replica.members().entries().filter(|m| m.role == Role::Blind);
            let blind: Vec<DeviceId> = blind.map(|m| m.device).collect();
            for d in blind {
                let key = format!("dropped_told:{}", d.to_hex());
                let told = idx.meta(&key)?.and_then(|b| b.try_into().ok()).map_or(0, i64::from_le_bytes);
                let (msgs, now) = self.folder.tell_dropped(idx, d, told)?;
                if now != told {
                    idx.set_meta(&key, &now.to_le_bytes())?;
                }
                out.extend(msgs);
            }
            Ok::<_, wormdrive_sync::Error>(out)
        })();
        match res {
            Ok(out) => self.send(out),
            Err(e) => self.log.line(&format!("{}: compacting the log failed: {e}", self.label)),
        }
    }

    /// Start over with the log, and forget deleted git objects everyone knows are gone.
    pub(super) fn start_compacting(&mut self) {
        // A long log takes more than one round.
        self.compact_at.get_or_insert((ShortId(0), 0));
        for gd in self.scanner.index().git_dirs().unwrap_or_default() {
            if let Err(e) = self.folder.replica.forget_deleted_objects(self.scanner.index_mut(), &gd) {
                self.log.line(&format!("{}: forgetting objects deleted from {gd} failed: {e}", self.label));
            }
        }
    }

    pub(super) fn expire_trash(&mut self) {
        let cutoff = wormdrive_sync::trash::cutoff_ns(now_ns(), self.opts.trash_days);
        let trash = self.ctx.trash.clone();
        match wormdrive_sync::trash::expire(self.scanner.index_mut(), &trash, cutoff) {
            Ok(e) if e.entries > 0 => self.log.line(&format!(
                "{}: trash: removed {} entries ({}) older than {} days",
                self.label,
                e.entries,
                bytes(e.bytes),
                self.opts.trash_days
            )),
            Ok(_) => {}
            Err(e) => self.log.line(&format!("{}: expiring trash failed: {e}", self.label)),
        }
    }
}
