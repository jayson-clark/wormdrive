//! Members and keys that changed, here or elsewhere.

use super::*;

impl FolderActor {
    /// Pick up members `worm pair` added to the index, and removals and key grants
    /// `worm device remove` added.
    pub(super) fn reload_members(&mut self) {
        let idx = self.scanner.index();
        let (Ok(stored), Ok(removals), Ok(grants)) = (idx.members(), idx.removals(), idx.grants()) else { return };
        let m = self.folder.replica.members();
        let new: Vec<_> = stored.into_iter().filter(|e| !m.all().any(|k| k.signature == e.signature)).collect();
        let new_removals: Vec<_> =
            removals.into_iter().filter(|r| !m.all_removals().any(|k| k.signature == r.signature)).collect();
        let known = self.folder.replica.grants();
        let new_grants: Vec<_> =
            grants.into_iter().filter(|g| !known.iter().any(|k| k.signature == g.signature)).collect();
        if new.is_empty() && new_removals.is_empty() && new_grants.is_empty() {
            return;
        }
        let idx = self.scanner.index_mut();
        let res = (|| {
            let (mut out, added) = self.folder.add_members(idx, new, None)?;
            let (o, removed) = self.folder.add_removals(idx, new_removals, None)?;
            out.extend(o);
            let (o, keys) = self.folder.add_grants(idx, new_grants, None)?;
            out.extend(o);
            Ok::<_, wormdrive_sync::Error>((out, !added.is_empty() || !removed.is_empty(), keys))
        })();
        match res {
            Ok((out, changed, keys)) => {
                // Keys first: what we send from now on uses them.
                self.keys_changed(keys);
                self.send(out);
                if changed {
                    self.members_changed();
                }
            }
            Err(e) => self.log.line(&format!("{}: reading members failed: {e}", self.label)),
        }
    }

    /// A device paired while another was rotating the key may have been left without the
    /// new one. Or a removed device has every key there is, because another device rotated
    /// before it heard of the removal. The members take turns, so usually one of them
    /// makes the grant, or a new key.
    pub(super) fn grant_missing(&mut self) {
        let grants = self.folder.replica.missing_grants();
        // Not on our own: the others may have a new key for us.
        let new_key = self.folder.replica.needs_new_key() && self.folder.peers().next().is_some();
        if grants.is_empty() && !new_key {
            self.ungranted = None;
            return;
        }
        let me = self.folder.replica.me();
        let turn = self.folder.replica.members().entries().position(|e| e.device == me).unwrap_or(0);
        let wait = Duration::from_secs(10 + 10 * turn as u64);
        if self.ungranted.get_or_insert_with(Instant::now).elapsed() < wait {
            return;
        }
        self.ungranted = None;
        let made = if new_key {
            self.folder.replica.new_key()
        } else {
            grants.iter().map(|g| self.folder.replica.grant(g)).collect()
        };
        match made {
            Ok(g) => match self.folder.add_grants(self.scanner.index_mut(), g, None) {
                Ok((out, keys)) => {
                    self.keys_changed(keys);
                    self.send(out);
                }
                Err(e) => self.log.line(&format!("{}: granting keys failed: {e}", self.label)),
            },
            Err(e) => self.log.line(&format!("{}: granting keys failed: {e}", self.label)),
        }
    }

    /// Keys granted to us: use them, and keep them.
    pub(super) fn keys_changed(&mut self, epochs: Vec<u32>) {
        if epochs.is_empty() {
            return;
        }
        let k = self.folder.replica.keys().clone();
        *self.ctx.keys.write().expect("keys") = k.clone();
        let folder = self.folder.replica.folder();
        if let Err(e) = wormdrive_crypto::keystore::save_folder_keys(&folder, &k.export()) {
            self.log.line(&format!("{}: saving the new folder key failed: {e}", self.label));
        }
        for epoch in epochs {
            let used = if epoch == k.current_epoch() { "; new changes use it" } else { "" };
            self.log.line(&format!("{}: got the folder key for epoch {epoch}{used}", self.label));
        }
    }

    /// The membership list changed: update who may connect, dial new members, drop
    /// removed ones.
    pub(super) fn members_changed(&mut self) {
        let folder = self.folder.replica.folder();
        let me = self.folder.replica.me();
        // Which key we write with can depend on who was removed.
        *self.ctx.keys.write().expect("keys") = self.folder.replica.keys().clone();
        let m = self.folder.replica.members();
        if !m.is_trusted(&me) {
            let by = m.removed(&me).map(|r| r.by).and_then(|d| m.get(&d).map(|e| e.name.clone()));
            self.log.line(&format!(
                "{}: this device was removed from the folder{}. Not syncing it any more; the files stay",
                self.label,
                by.map(|n| format!(" by {n}")).unwrap_or_default()
            ));
            self.book.access.remove_folder(&folder);
            self.removed = true;
            for p in self.folder.peers().copied().collect::<Vec<_>>() {
                self.net.reconnect(&p);
            }
            self.book.refresh();
            return;
        }
        let before: HashSet<DeviceId> = self.book.access.devices().into_iter().map(|(d, _)| d).collect();
        self.book.access.set_folder(folder, m.entries());
        // Those no longer on the list, removed or only there through one that was: drop
        // their connections. They come back if they're in another folder.
        for d in self.folder.peers().copied().filter(|d| m.get(d).is_none()).collect::<Vec<_>>() {
            let name = self.peer_names.get(&d).cloned().unwrap_or_else(|| d.fmt_short());
            self.log.line(&format!("{}: {name} was removed from the folder; disconnecting", self.label));
            self.net.reconnect(&d);
        }
        self.net.drop_strangers();
        let added: Vec<(DeviceId, String)> =
            m.entries().filter(|e| !before.contains(&e.device)).map(|e| (e.device, e.name.clone())).collect();
        for (d, name) in &added {
            if *d != self.folder.replica.me() {
                self.log.line(&format!("{}: {name} ({}) is now a member", self.label, d.fmt_short()));
            }
        }
        // A member already connected for other folders: its connection doesn't
        // carry this one yet.
        for e in m.entries() {
            if e.device != self.folder.replica.me()
                && self.net.is_connected(&e.device)
                && !self.folder.is_connected(&e.device)
            {
                self.net.reconnect(&e.device);
            }
        }
        self.book.refresh();
        // What we have of a removed device that others refuse is ours to publish now.
        self.publish(false);
        self.git_housekeeping();
    }
}
