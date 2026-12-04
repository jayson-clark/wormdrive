//! Who may talk to us about which folder.

use super::*;

#[derive(Debug, Clone, Default)]
pub(super) struct FolderAccess {
    pub(super) members: HashMap<DeviceId, Member>,
}

#[derive(Debug, Clone)]
pub(super) struct Member {
    pub(super) role: Role,
    pub(super) name: String,
    /// Fingerprint of its post-quantum keys: a connection must prove it holds them.
    pub(super) keys: [u8; 32],
}

/// Our folders and their members, shared with the folder threads, which update it
/// as membership lists change.
#[derive(Debug)]
pub struct Access {
    pub(super) me: DeviceId,
    pub(super) folders: std::sync::RwLock<HashMap<FolderId, FolderAccess>>,
}

impl Access {
    pub fn new(me: DeviceId) -> Access {
        Access { me, folders: Default::default() }
    }

    /// Forget a folder (e.g. this device was removed from it).
    pub fn remove_folder(&self, folder: &FolderId) {
        self.folders.write().expect("access lock").remove(folder);
    }

    /// Set a folder's members.
    pub fn set_folder<'a>(&self, folder: FolderId, members: impl IntoIterator<Item = &'a MemberEntry>) {
        let members = members
            .into_iter()
            .map(|e| (e.device, Member { role: e.role, name: e.name.clone(), keys: e.keys.fingerprint() }))
            .collect();
        let a = FolderAccess { members };
        self.folders.write().expect("access lock").insert(folder, a);
    }

    pub fn role(&self, folder: &FolderId, device: &DeviceId) -> Option<Role> {
        self.folders.read().expect("access lock").get(folder).and_then(|f| f.members.get(device).map(|m| m.role))
    }

    /// Every device that's a member of one of our folders, with its name.
    pub fn devices(&self) -> Vec<(DeviceId, String)> {
        let f = self.folders.read().expect("access lock");
        let mut out: HashMap<DeviceId, String> = HashMap::new();
        for a in f.values() {
            for (d, m) in &a.members {
                out.entry(*d).or_insert_with(|| m.name.clone());
            }
        }
        let mut v: Vec<_> = out.into_iter().collect();
        v.sort();
        v
    }

    /// Is `device` a member of any of our folders?
    pub fn knows(&self, device: &DeviceId) -> bool {
        self.folders.read().expect("access lock").values().any(|f| f.members.contains_key(device))
    }

    /// Does any of our folders have `device` as a member, with these keys?
    pub(super) fn knows_keys(&self, device: &DeviceId, keys: &[u8; 32]) -> bool {
        let f = self.folders.read().expect("access lock");
        f.values().any(|f| f.members.get(device).is_some_and(|m| m.keys == *keys))
    }

    /// `device`'s role in a folder, if its keys there are the ones it proved to hold.
    pub(super) fn proven_role(&self, folder: &FolderId, device: &DeviceId, keys: &[u8; 32]) -> Option<Role> {
        let f = self.folders.read().expect("access lock");
        f.get(folder)?.members.get(device).filter(|m| m.keys == *keys).map(|m| m.role)
    }

    /// Our folders `peer` (which proved it holds `keys`) is a member of, with our role
    /// in each. It needn't learn the ids of the others.
    pub(super) fn hello_folders(&self, peer: &DeviceId, keys: &[u8; 32]) -> Vec<FolderHello> {
        let f = self.folders.read().expect("access lock");
        let mut v: Vec<FolderHello> = f
            .iter()
            .filter(|(_, a)| a.members.get(peer).is_some_and(|m| m.keys == *keys))
            .filter_map(|(id, a)| {
                let role = a.members.get(&self.me)?.role;
                Some(FolderHello { folder: *id, role })
            })
            .collect();
        v.sort_by_key(|h| h.folder);
        v
    }
}
