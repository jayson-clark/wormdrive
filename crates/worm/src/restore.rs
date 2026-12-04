//! `worm restore`.

use super::*;

/// `2h` / `3d` / `45m` / `30s` ago, or `YYYY-MM-DD[ HH:MM]` UTC → ns since the epoch.
pub(super) fn parse_when(s: &str) -> Result<i64> {
    let s = s.trim();
    let now = wormdrive_core::now_ns();
    if let Some(unit) = s.chars().last().filter(|c| c.is_ascii_alphabetic())
        && let Ok(n) = s[..s.len() - 1].trim().parse::<i64>()
    {
        let secs = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 7 * 86_400,
            _ => bail!("unknown unit in {s:?} (use s, m, h, d or w)"),
        };
        return Ok(now - n * secs * 1_000_000_000);
    }
    let (date, time) = s.split_once([' ', 'T']).unwrap_or((s, "23:59"));
    let d: Vec<i64> = date.split('-').map(|x| x.parse()).collect::<Result<_, _>>().context("date: YYYY-MM-DD")?;
    let t: Vec<i64> = time.split(':').map(|x| x.parse()).collect::<Result<_, _>>().context("time: HH:MM")?;
    let ([y, m, day], [hh, mm, ..]) = (d.as_slice(), t.as_slice()) else { bail!("expected YYYY-MM-DD HH:MM") };
    // Days from civil (Howard Hinnant).
    let (y, m) = if *m <= 2 { (y - 1, m + 9) } else { (*y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Ok(((days * 86_400) + hh * 3600 + mm * 60 + 59) * 1_000_000_000)
}

pub(super) fn cmd_restore(path: &Path, at: Option<&str>, list: bool, to: Option<&Path>) -> Result<()> {
    use wormdrive_sync::trash;
    let cfg = Config::load(&config::config_path()?)?;
    let (f, rel) = in_folder(&cfg, path)?;
    let (idx, dir) = folder_index(&f)?;
    let trash_dir = dir.join("trash");
    let at_ns = at.map(parse_when).transpose()?.unwrap_or(i64::MAX);
    let key = if rel.is_root() { String::new() } else { rel.to_string() };
    if list {
        let all = idx.trash_under(&key)?;
        if all.is_empty() {
            println!("Nothing in trash for {}.", display_rel(&rel));
        }
        for e in all.iter().filter(|e| e.at_ns <= at_ns) {
            println!(
                "{}  {:<7} {:>9}  {}",
                wormdrive_core::record::utc_minute(e.at_ns),
                trash::kind_label(e.kind),
                if e.kind == wormdrive_core::FileKind::File { bytes(e.size) } else { String::new() },
                e.path
            );
        }
        return Ok(());
    }
    let pick = trash::latest(&idx, &key, at_ns)?;
    if pick.is_empty() {
        bail!("nothing in trash for {}{}", display_rel(&rel), if at.is_some() { " at that time" } else { "" });
    }
    let dest_root = match to {
        Some(t) => {
            std::fs::create_dir_all(t)?;
            canonical_dir(t)?
        }
        None => f.path.clone(),
    };
    let (mut done, mut skipped) = (0, 0);
    for e in &pick {
        let Some(dest) = trash::original(&dest_root, e) else { continue };
        match trash::restore_entry(&trash_dir, e, &dest)? {
            trash::Restored::Done(p) => {
                done += 1;
                println!("restored {}  ({} version)", tilde(&p), wormdrive_core::record::utc_minute(e.at_ns));
            }
            trash::Restored::Exists(p) => {
                skipped += 1;
                println!("skipped  {}: something is already there (use --to <dir>)", tilde(&p));
            }
            trash::Restored::Missing => {
                skipped += 1;
                println!("skipped  {}: its trash copy is gone", e.path);
            }
        }
    }
    if done + skipped > 1 {
        println!("{done} restored, {skipped} skipped. Times are UTC.");
    }
    Ok(())
}
