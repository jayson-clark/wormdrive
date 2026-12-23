//! Getting the content of changed files ready to put in place.

use super::*;

#[derive(Debug)]
pub enum StageFail {
    /// No connected peer had some chunk.
    Unavailable(String),
    /// A parent turned out to be a file, etc.
    Io(String),
    /// The local copy it was cloned from had changed.
    CloneChanged,
}

impl std::fmt::Display for StageFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StageFail::Unavailable(why) | StageFail::Io(why) => f.write_str(why),
            StageFail::CloneChanged => f.write_str("a local copy changed meanwhile"),
        }
    }
}

pub(super) type StagedFile = (Staged, Vec<Written>, TransferStats);

/// A file being assembled.
pub(super) struct Partial {
    pub(super) st: Staging,
    pub(super) created: Vec<Written>,
    /// Chunks still to get: offset, id, length.
    pub(super) missing: Vec<(u64, ChunkId, u32)>,
    pub(super) stats: TransferStats,
    /// Starts as a clone of a local file.
    pub(super) cloned: bool,
}

/// Staged content kept for the next attempt, because something else its job needs
/// couldn't be had.
pub(super) enum Kept {
    Part(Partial),
    Whole(StagedFile),
}

#[derive(Default)]
pub struct KeptStages(HashMap<String, (Instant, Kept)>);

impl KeptStages {
    /// The exact version of the file, and where it's staged.
    pub(super) fn key(r: &Record, at_root: bool) -> String {
        format!("{at_root}/{}\0{:?}{}{}", r.path, r.content_hash, r.mtime_ns, r.exec)
    }

    pub(super) fn put(&mut self, r: &Record, at_root: bool, mut k: Kept) {
        if let Kept::Part(p) = &mut k {
            if p.stats == TransferStats::default() && p.created.is_empty() {
                return; // nothing to lose
            }
            p.st.close();
        }
        self.0.insert(KeptStages::key(r, at_root), (Instant::now(), k));
    }

    pub(super) fn take(&mut self, r: &Record, at_root: bool) -> Option<Kept> {
        self.0.remove(&KeptStages::key(r, at_root)).map(|(_, k)| k)
    }

    /// Drop what no attempt came back for.
    pub(super) fn expire(&mut self) {
        self.0.retain(|_, (at, _)| at.elapsed() < 2 * RETRY_MAX);
    }
}

/// Small files' content that arrived inline with their records (FIFO, bounded).
#[derive(Default)]
pub struct InlineCache {
    pub(super) map: HashMap<ChunkId, Vec<u8>>,
    pub(super) order: VecDeque<ChunkId>,
    pub(super) bytes: usize,
}

impl InlineCache {
    pub fn insert(&mut self, id: ChunkId, data: Vec<u8>) {
        if self.map.contains_key(&id) {
            return;
        }
        self.bytes += data.len();
        self.map.insert(id, data);
        self.order.push_back(id);
        while self.bytes > INLINE_CACHE_BYTES
            && let Some(old) = self.order.pop_front()
        {
            if let Some(d) = self.map.remove(&old) {
                self.bytes -= d.len();
            }
        }
    }

    pub fn get(&self, id: &ChunkId) -> Option<&Vec<u8>> {
        self.map.get(id)
    }
}

/// Files at least this big are cloned from an identical local copy, if there is
/// one, instead of copied chunk by chunk.
pub(super) const CLONE_MIN: u64 = 1024 * 1024;

/// Blocking tasks at once, per folder.
pub const DISK_PARALLEL: usize = 8;
/// Files staged at once for a repository's changes (many small loose objects).
pub(super) const STAGE_PARALLEL: usize = 32;

/// Inline content kept for staging.
pub(super) const INLINE_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// Assemble each file into a temp file.
pub(super) async fn stage_files(ctx: &Arc<StageCtx>, files: Vec<Record>, origin: Option<DeviceId>) -> StageResult {
    let mut done = Vec::new();
    for r in files {
        match stage_verified(ctx, r.clone(), origin, false).await {
            Ok(s) => done.push((r.path.clone(), r, s)),
            Err(e) => return Err(keep_for_later(ctx, done, false, e)),
        }
    }
    Ok(gather(done))
}

/// [`stage_files`] for a repository's changes: several at a time, each under its
/// own key (losing versions share their path with the winner), in the folder's
/// root, so no directory inside `.git` appears before the changes are installed.
/// Losing versions are optional: their content may be gone everywhere (merged
/// into a newer version already), and the merge is then left to others.
pub(super) async fn stage_keyed(
    ctx: &Arc<StageCtx>,
    files: Vec<(String, Record)>,
    origin: Option<DeviceId>,
) -> StageResult {
    let mut done = Vec::new();
    let mut failed = None;
    let mut todo = files.into_iter();
    let mut set = tokio::task::JoinSet::new();
    loop {
        while failed.is_none()
            && set.len() < STAGE_PARALLEL
            && let Some((key, r)) = todo.next()
        {
            let ctx = ctx.clone();
            set.spawn(async move { (key, r.clone(), stage_verified(&ctx, r, origin, true).await) });
        }
        match set.join_next().await {
            None => break,
            Some(Ok((key, r, Ok(s)))) => done.push((key, r, s)),
            Some(Ok((key, _, Err(_)))) if key.contains('\0') => {}
            Some(Ok((_, _, Err(e)))) => failed = Some(e),
            Some(Err(e)) => failed = Some(StageFail::Io(e.to_string())),
        }
    }
    match failed {
        Some(e) => Err(keep_for_later(ctx, done, true, e)),
        None => Ok(gather(done)),
    }
}

pub(super) fn gather(
    done: Vec<(String, Record, StagedFile)>,
) -> (HashMap<String, Staged>, Vec<Written>, TransferStats) {
    let mut out = (HashMap::new(), Vec::new(), TransferStats::default());
    for (key, _, (s, created, stats)) in done {
        out.0.insert(key, s);
        out.1.extend(created);
        out.2.add(&stats);
    }
    out
}

pub(super) fn keep_for_later(
    ctx: &StageCtx,
    done: Vec<(String, Record, StagedFile)>,
    at_root: bool,
    why: StageFail,
) -> StageFail {
    let mut kept = ctx.kept.lock().expect("kept stages");
    done.into_iter().for_each(|(_, r, s)| kept.put(&r, at_root, Kept::Whole(s)));
    why
}

/// Stage one file; a clone that didn't verify (its source changed since it was
/// scanned) is assembled chunk by chunk instead.
pub(super) async fn stage_verified(
    ctx: &Arc<StageCtx>,
    r: Record,
    origin: Option<DeviceId>,
    at_root: bool,
) -> Result<StagedFile, StageFail> {
    match stage_one(ctx, r.clone(), origin, true, at_root).await {
        Err(StageFail::CloneChanged) => stage_one(ctx, r, origin, false, at_root).await,
        other => other,
    }
}

/// The local part of staging a file: create the temp file, clone a whole local copy,
/// or an older version, and fill in the chunks that are here.
pub(super) fn stage_local(ctx: &StageCtx, r: &Record, allow_clone: bool, at_root: bool) -> Result<Partial, StageFail> {
    let io = |e: std::io::Error| StageFail::Io(e.to_string());
    let mut created = Vec::new();
    let mut st = if at_root { ctx.applier.stage_at_root() } else { ctx.applier.stage(r, &mut created) }.map_err(io)?;
    let mut stats = TransferStats::default();
    let mut missing = Vec::new();
    let clone = allow_clone && r.size >= CLONE_MIN;
    if clone && let Some(hash) = &r.content_hash {
        let src = {
            let ro = ctx.ro.lock().expect("ro index");
            local_copy(&ctx.root, &ctx.trash, &ro, hash, r.size)
        };
        if let Some(src) = src
            && st.clone_from(&src).is_ok()
        {
            stats.cloned = r.size;
            return Ok(Partial { st, created, missing, stats, cloned: true });
        }
    }
    // An edit to a big file: start from a clone of the current version and write only
    // the chunks that differ (same id at the same offset is the same bytes; the final
    // hash check covers a base that changed meanwhile).
    let mut base: HashMap<u64, (ChunkId, u32)> = HashMap::new();
    if clone {
        let layout = {
            let ro = ctx.ro.lock().expect("ro index");
            match ro.get_file(&r.path).ok().flatten() {
                Some(row) if row.kind == FileKind::File && row.local_state != LocalState::Ignored => {
                    ro.chunks_of(&r.path).unwrap_or_default()
                }
                _ => Vec::new(),
            }
        };
        if !layout.is_empty()
            && let Ok(p) = RelPath::new(&r.path)
            && st.clone_from(&p.to_path(&ctx.root)).is_ok()
        {
            base = layout.into_iter().map(|c| (c.offset, (c.id, c.len))).collect();
        }
    }
    let mut off = 0u64;
    for (id, len) in &r.chunks {
        if base.get(&off) == Some(&(*id, *len)) {
            stats.cloned += *len as u64;
        } else {
            missing.push((off, *id, *len));
        }
        off += *len as u64;
    }
    let mut p = Partial { st, created, missing, stats, cloned: !base.is_empty() };
    fill_local(ctx, &mut p)?;
    Ok(p)
}

/// Write the missing chunks that are somewhere on this device.
pub(super) fn fill_local(ctx: &StageCtx, p: &mut Partial) -> Result<(), StageFail> {
    for (off, id, len) in std::mem::take(&mut p.missing) {
        let ok = |b: &Vec<u8>| b.len() == len as usize;
        let inline = ctx.inline.lock().expect("inline cache").get(&id).filter(|b| ok(b)).cloned();
        let (data, count) = match inline {
            Some(b) => (Some(b), &mut p.stats.inline),
            None => (read_chunk(&ctx.root, &ctx.trash, &ctx.ro, &ctx.key, &id).filter(ok), &mut p.stats.local),
        };
        match data {
            Some(b) => {
                p.st.write_at(off, &b).map_err(|e| StageFail::Io(e.to_string()))?;
                *count += len as u64;
            }
            None => p.missing.push((off, id, len)),
        }
    }
    Ok(())
}

pub(super) async fn stage_one(
    ctx: &Arc<StageCtx>,
    r: Record,
    origin: Option<DeviceId>,
    allow_clone: bool,
    at_root: bool,
) -> Result<StagedFile, StageFail> {
    let io = |e: std::io::Error| StageFail::Io(e.to_string());
    let join = |e: tokio::task::JoinError| StageFail::Io(e.to_string());
    let earlier = ctx.kept.lock().expect("kept stages").take(&r, at_root);
    let c2 = ctx.clone();
    let r2 = r.clone();
    let mut p = match earlier {
        Some(Kept::Whole(s)) if s.0.tmp.exists() => return Ok(s),
        Some(Kept::Part(mut p)) if p.st.tmp.exists() => {
            on_disk(ctx, move || fill_local(&c2, &mut p).map(|_| p)).await.map_err(join)??
        }
        _ => on_disk(ctx, move || stage_local(&c2, &r2, allow_clone, at_root)).await.map_err(join)??,
    };

    // Network part.
    if !p.missing.is_empty() {
        let mut at: HashMap<ChunkId, Vec<(u64, u32)>> = HashMap::new();
        let mut want: Vec<(ChunkId, u32)> = Vec::new();
        for (off, id, len) in &p.missing {
            let e = at.entry(*id).or_default();
            if e.is_empty() {
                want.push((*id, *len));
            }
            e.push((*off, *len));
        }
        let mut rx = ctx.fetcher.fetch(&want, r.size, origin);
        for _ in 0..want.len() {
            match rx.recv().await {
                Some(Got::Chunk(id, data)) => {
                    for (off, _) in at.remove(&id).unwrap_or_default() {
                        p.st.write_at(off, &data).map_err(io)?;
                        p.stats.fetched += data.len() as u64;
                    }
                }
                Some(Got::Missing) => {}
                None => break,
            }
        }
        p.missing.retain(|(_, id, _)| at.contains_key(id));
        if !p.missing.is_empty() {
            let why = format!("{} chunk(s) not found on any connected peer", p.missing.len());
            ctx.kept.lock().expect("kept stages").put(&r, at_root, Kept::Part(p));
            return Err(StageFail::Unavailable(why));
        }
    }
    let Partial { st, created, stats, cloned, .. } = p;
    let staged = on_disk(ctx, move || st.finish(&r)).await.map_err(join)?.map_err(|e| {
        if cloned && e.kind() == std::io::ErrorKind::InvalidData {
            StageFail::CloneChanged
        } else {
            StageFail::Unavailable(e.to_string())
        }
    })?;
    Ok((staged, created, stats))
}

/// Disk work for one folder in a blocking task, at most [`DISK_PARALLEL`] at a time: more
/// of them creating and renaming files only get in each other's way.
async fn on_disk<T: Send + 'static>(
    ctx: &StageCtx,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let _turn = ctx.disk.acquire().await;
    tokio::task::spawn_blocking(f).await
}
