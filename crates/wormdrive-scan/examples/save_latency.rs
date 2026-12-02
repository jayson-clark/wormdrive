//! Save → commit latency, end to end through the real OS watcher.
//!
//!     cargo run --release -p wormdrive-scan --example save_latency -- [saves] [dir]
//!
//! Times from the moment a write returns to the moment its change is committed to
//! the index, for in-place writes and for editor-style atomic renames. `dir` defaults
//! to a temp dir; pass a real project folder to measure under realistic conditions
//! (files are written into a `.wd-latency/` subfolder and removed afterwards).

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use wormdrive_chunk::ChunkKey;
use wormdrive_ignore::{IgnoreConfig, IgnoreEngine, IgnoreTree};
use wormdrive_index::Index;
use wormdrive_scan::{LiveScanner, LiveSink};
use wormdrive_watch::{WatchConfig, Watcher};

fn main() {
    let mut args = std::env::args().skip(1);
    let saves: usize = args.next().map(|s| s.parse().expect("saves")).unwrap_or(200);
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(args.next().map(Into::into).unwrap_or_else(|| tmp.path().to_path_buf())).unwrap();
    let work = root.join(".wd-latency");
    fs::create_dir_all(&work).unwrap();

    let index = Index::open(&tmp.path().join("index.db")).unwrap();
    let key = ChunkKey::derive(&index.dev_folder_key().unwrap());
    let tree = Arc::new(IgnoreTree::new(Arc::new(IgnoreEngine::new(&root, IgnoreConfig::default()))));
    let (tx, rx) = mpsc::channel::<(Vec<String>, Instant, Duration)>();
    let sink = LiveSink::new(
        LiveScanner::new(tree.clone(), index, key),
        Box::new(move |batch, res, done| {
            if let Ok(r) = res {
                let paths = r.changes.iter().map(|c| c.path.clone()).collect();
                let _ = tx.send((paths, done, batch.ready_at.saturating_duration_since(batch.last_event)));
            }
        }),
    );
    let t = Instant::now();
    let watcher = Watcher::start(tree, sink, WatchConfig::default()).unwrap();
    rx.recv().unwrap(); // startup scan
    println!("startup scan of {} took {:?}", root.display(), t.elapsed());
    std::thread::sleep(Duration::from_millis(200));
    while rx.try_recv().is_ok() {}

    let rel_work = work.strip_prefix(&root).unwrap().to_str().unwrap().to_string();
    for (label, atomic) in [("in-place write", false), ("atomic rename", true)] {
        let mut lat = Vec::new();
        let mut settle = Vec::new();
        for i in 0..saves {
            let name = format!("file{:03}.rs", i % 50);
            let path = work.join(&name);
            let rel = format!("{rel_work}/{name}");
            let body = format!("// save {i} {label}\nfn main() {{}}\n");
            let start = save(&path, &body, atomic);
            let deadline = start + Duration::from_secs(2);
            loop {
                match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok((paths, done, s)) if paths.contains(&rel) => {
                        lat.push(done - start);
                        settle.push(s);
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => {
                        eprintln!("save {i} ({rel}) not committed within 2 s");
                        break;
                    }
                }
            }
            // Space saves out like a person would, so each is settled on its own.
            std::thread::sleep(Duration::from_millis(40));
        }
        report(label, &mut lat, &mut settle);
    }
    drop(watcher);
    let _ = fs::remove_dir_all(&work);
}

fn save(path: &Path, body: &str, atomic: bool) -> Instant {
    if atomic {
        let tmp = path.with_extension("rs.tmp~");
        fs::write(&tmp, body).unwrap();
        fs::rename(&tmp, path).unwrap();
    } else {
        fs::write(path, body).unwrap();
    }
    Instant::now()
}

fn report(label: &str, lat: &mut [Duration], settle: &mut [Duration]) {
    if lat.is_empty() {
        println!("{label}: no samples");
        return;
    }
    lat.sort();
    settle.sort();
    let pct = |v: &[Duration], p: f64| v[((v.len() as f64 * p) as usize).min(v.len() - 1)];
    let ms = |d: Duration| format!("{:.1} ms", d.as_secs_f64() * 1000.0);
    println!(
        "{label:>15}: save→commit p50 {}  p90 {}  p99 {}  max {}  (settle wait p50 {}, n={})",
        ms(pct(lat, 0.5)),
        ms(pct(lat, 0.9)),
        ms(pct(lat, 0.99)),
        ms(*lat.last().unwrap()),
        ms(pct(settle, 0.5)),
        lat.len()
    );
}
