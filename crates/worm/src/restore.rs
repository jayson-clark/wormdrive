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
        return Ok(now.saturating_sub(n.saturating_mul(secs * 1_000_000_000)));
    }
    let (date, time) = s.split_once([' ', 'T']).unwrap_or((s, "23:59"));
    let d: Vec<i64> = date.split('-').map(|x| x.parse()).collect::<Result<_, _>>().context("date: YYYY-MM-DD")?;
    let t: Vec<i64> = time.split(':').map(|x| x.parse()).collect::<Result<_, _>>().context("time: HH:MM")?;
    let ([y, m, day], [hh, mm, ..]) = (d.as_slice(), t.as_slice()) else { bail!("expected YYYY-MM-DD HH:MM") };
    // Also keeps what follows from overflowing.
    let ok = (1970..=2200).contains(y) && (1..=12).contains(m) && (1..=31).contains(day);
    if !ok || !(0..24).contains(hh) || !(0..60).contains(mm) {
        bail!("{s:?} isn't a date and time (YYYY-MM-DD HH:MM)");
    }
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
    let (mut idx, dir) = folder_index(&f)?;
    let trash_dir = dir.join("trash");
    let at_ns = at.map(parse_when).transpose()?;
    let key = if rel.is_root() { String::new() } else { rel.to_string() };
    // Trash knows until when a version was in place, not since when. One written after the
    // time asked for wasn't: the file didn't exist yet, or had been changed here.
    let later = |e: &wormdrive_index::TrashEntry| {
        at_ns.zip(trash::written_ns(&trash_dir, e)).is_some_and(|(at, written)| written > at)
    };
    if list {
        // With a time: what `--at` would bring back.
        let mut all = if at_ns.is_some() { trash::versions(&idx, &key, at_ns)? } else { idx.trash_under(&key)? };
        all.retain(|e| !later(e));
        if all.is_empty() {
            let since = if at.is_some() { " that was replaced or deleted since then" } else { "" };
            println!("Nothing in trash for {}{since}.", display_rel(&rel));
        }
        for e in &all {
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
    let pick = trash::versions(&idx, &key, at_ns)?;
    if pick.is_empty() {
        let what = display_rel(&rel);
        match at {
            Some(_) => bail!("sync hasn't replaced or deleted {what} since then: what's there now is that version"),
            None => bail!("nothing in trash for {what}"),
        }
    }
    let dest_root = match to {
        Some(t) => {
            std::fs::create_dir_all(t)?;
            canonical_dir(t)?
        }
        None => f.path.clone(),
    };
    let (mut done, mut skipped, mut replaced, mut same) = (0, 0, 0, 0);
    for e in &pick {
        // Not in a directory without a time: each file's newest version in trash can be from
        // another day, and nobody asked for those of files that are still there. Nor in a
        // repository: old files among new ones break it.
        let git = wormdrive_git::is_git_path(&e.path);
        let replace = to.is_none() && !git && (at.is_some() || e.path == key);
        let when = wormdrive_core::record::utc_minute(e.at_ns);
        if later(e) {
            skipped += 1;
            println!("skipped  {}: what was there then, if anything, isn't in trash", e.path);
            continue;
        }
        let skip = match trash::restore_entry(&trash_dir, e, &dest_root, replace)? {
            trash::Restored::Done(p) => {
                done += 1;
                println!("restored {}  (replaced {when})", tilde(&p));
                continue;
            }
            trash::Restored::Replaced(p, now) => {
                idx.write(|w| w.trash_add(&now, false))
                    .with_context(|| format!("what was there is {}", trash_dir.join(&now.trash_path).display()))?;
                done += 1;
                replaced += 1;
                println!("restored {}  (replaced {when}), and what was there is in trash", tilde(&p));
                continue;
            }
            trash::Restored::Same(p) => {
                same += 1;
                println!("skipped  {}: it's that version already", tilde(&p));
                continue;
            }
            trash::Restored::Exists(p) if to.is_some() => format!("{}: something is already there", tilde(&p)),
            trash::Restored::Exists(p) if git => {
                format!("{}: it's part of a repository (use --to <dir>)", tilde(&p))
            }
            trash::Restored::Exists(p) => {
                format!("{}: something is already there (name the file to replace it, or use --to <dir>)", tilde(&p))
            }
            trash::Restored::BelowLink(p) => format!("{}: a directory above it is a symlink now", tilde(&p)),
            trash::Restored::Missing => format!("{}: its trash copy is gone", e.path),
        };
        skipped += 1;
        println!("skipped  {skip}");
    }
    if done + skipped + same > 1 {
        println!("{done} restored, {} skipped. Times are UTC.", skipped + same);
    }
    if replaced == 1 && pick.len() == 1 {
        println!("To undo this: `worm restore {}`", path.display());
    }
    if done + same == 0 {
        bail!("nothing was restored");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_when;

    #[test]
    fn times() {
        assert_eq!(parse_when("1970-01-02 00:00").unwrap(), (86_400 + 59) * 1_000_000_000);
        assert_eq!(parse_when("2026-12-01 22:04").unwrap(), 1_796_162_699 * 1_000_000_000);
        // Long ago is before everything, not an overflow into the future.
        assert!(parse_when("99999999999w").unwrap() < 0);
        for bad in ["2026-13-01", "2026-12-01 25:00", "9999999999999-01-01", "2026-12", "3x", ""] {
            assert!(parse_when(bad).is_err(), "{bad}");
        }
    }
}
