//! What syncs and what doesn't: `worm check-ignore`, `ls-ignored`, `ls-rescued`, `ignore`.

use super::*;

pub(super) fn cmd_check_ignore(paths: &[PathBuf], rules: &RuleArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = rules.root(&cwd)?;
    let engine = IgnoreEngine::new(&root, rules.config(&root)?);
    let mut rows = Vec::new();
    for p in paths {
        let rel = rel_to_root(&root, &cwd, p)?;
        let trailing_slash = p.as_os_str().to_string_lossy().ends_with('/');
        let check = engine.check(&rel, trailing_slash);
        rows.push((p.display().to_string(), check));
    }
    let w_path = rows.iter().map(|(p, _)| p.len()).max().unwrap_or(0).max(4);
    let w_src = rows.iter().map(|(_, c)| source_label(&root, &c.decision).len()).max().unwrap_or(0).max(6);
    for (p, c) in &rows {
        println!(
            "{p:<w_path$}  {:<7}  {:<w_src$}  {}",
            if c.decision.ignored { "IGNORED" } else { "SYNCED" },
            source_label(&root, &c.decision),
            rule_label(&c.decision)
        );
        if let Some(h) = hint(c) {
            println!("{:<w_path$}  hint: {h}", "");
        }
    }
    for w in engine.take_warnings() {
        eprintln!("warning: {}: {}", tilde(&w.file), w.message);
    }
    Ok(())
}

pub(super) fn hint(c: &Check) -> Option<String> {
    let parent = c.ignored_parent.as_ref()?;
    if c.reinclude_blocked() {
        return Some(format!(
            "parent directory is excluded; add `!{parent}/` to .wormignore first (then re-ignore what you don't want)"
        ));
    }
    let rule = c.decision.rule.as_ref().map(|r| r.pattern.as_str()).unwrap_or("");
    let name = parent.file_name();
    (!rule.contains(name)).then(|| format!("ignored because its parent `{parent}/` is"))
}

pub(super) fn cmd_ls_ignored(dir: Option<&Path>, rules: &RuleArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = rules.root(&cwd)?;
    let under = dir.map(|d| rel_to_root(&root, &cwd, d)).transpose()?.unwrap_or_default();
    let engine = IgnoreEngine::new(&root, rules.config(&root)?);
    let walk = wormdrive_scan::walk(&engine);
    let mut items: Vec<_> = walk.ignored.into_iter().filter(|i| i.rel.starts_with(&under)).collect();
    let sizes: Vec<(u64, u64)> = items.par_iter().map(|i| wormdrive_scan::disk_usage(&i.rel.to_path(&root))).collect();
    let mut rows: Vec<_> = items.drain(..).zip(sizes).collect();
    rows.sort_by(|a, b| b.1.1.cmp(&a.1.1).then_with(|| a.0.rel.cmp(&b.0.rel)));

    let (files, total) = rows.iter().fold((0, 0), |acc, (_, (f, b))| (acc.0 + f, acc.1 + b));
    println!("{:>10}  {:>9}  {:<40}  RULE", "SIZE", "FILES", "PATH");
    for (i, (f, b)) in &rows {
        let path = format!("{}{}", i.rel, if i.is_dir { "/" } else { "" });
        println!(
            "{:>10}  {:>9}  {:<40}  {} {}",
            bytes(*b),
            num(*f),
            path,
            source_label(&root, &i.decision),
            rule_label(&i.decision)
        );
    }
    println!("{:>10}  {:>9}  {} ignored entries", bytes(total), num(files), num(rows.len() as u64));
    Ok(())
}

pub(super) fn cmd_ls_rescued(rules: &RuleArgs) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = rules.root(&cwd)?;
    if rules.no_rescue {
        bail!("--no-rescue turns the rescue list off, so nothing is rescued");
    }
    let engine = IgnoreEngine::new(&root, rules.config(&root)?);
    let mut walk = wormdrive_scan::walk(&engine);
    walk.rescued.sort();
    for p in &walk.rescued {
        let below = IgnoreEngine::new(&root, IgnoreConfig { rescue: false, ..rules.config(&root)? }).check(p, false);
        println!(
            "{p:<40}  would be ignored by {} {}",
            source_label(&root, &below.decision),
            rule_label(&below.decision)
        );
    }
    if walk.rescued.is_empty() {
        println!("No rescued files.");
    }
    Ok(())
}

/// "`.gitignore:4`", "`defaults`", ...
pub(super) fn source_label(root: &Path, d: &Decision) -> String {
    let Some(rule) = &d.rule else { return d.source.to_string() };
    match &rule.file {
        Some(f) => {
            let shown = match f.strip_prefix(root) {
                Ok(rel) => rel.display().to_string(),
                Err(_) => tilde(f),
            };
            match rule.line() {
                Some(l) => format!("{shown}:{l}"),
                None => shown,
            }
        }
        None => d.source.to_string(),
    }
}

pub(super) fn rule_label(d: &Decision) -> String {
    match &d.rule {
        None => String::new(),
        Some(r) => match &r.marker {
            Some(m) => format!("{} (marker: {m})", r.pattern),
            None => r.pattern.clone(),
        },
    }
}

pub(super) fn describe_source(root: &Path, d: &Decision) -> String {
    format!("{} {}", source_label(root, d), rule_label(d)).trim_end().to_string()
}

pub(super) fn display_rel(p: &RelPath) -> String {
    if p.is_root() { ".".into() } else { p.to_string() }
}

pub(super) fn cmd_ignore(path: &Path) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let (f, rel) = in_folder(&cfg, path)?;
    if rel.is_root() {
        bail!("that's the whole folder; use `worm folder remove`");
    }
    let file = f.path.join(wormdrive_ignore::WORMIGNORE);
    let (rule, new) =
        wormdrive_ignore::add_rule(&f.path, &rel).with_context(|| format!("adding to {}", tilde(&file)))?;
    if new {
        println!("Added {rule} to {}. Files already synced stay on other devices.", tilde(&file));
    } else {
        println!("{rule} is already in {}", tilde(&file));
    }
    Ok(())
}

pub(super) fn cmd_allow(path: &Path) -> Result<()> {
    let cfg = Config::load(&config::config_path()?)?;
    let (f, rel) = in_folder(&cfg, path)?;
    let (mut idx, _) = folder_index(&f)?;
    if rel.is_root() {
        if wormdrive_scan::root::trust(&std::fs::canonicalize(&f.path)?, &idx)? {
            println!(
                "Syncing {} as it is now. Files that aren't in it any more are deleted on your other devices (and \
                 kept in their trash).",
                tilde(&f.path)
            );
        } else {
            println!("Nothing is holding {} back.", tilde(&f.path));
        }
        return Ok(());
    }
    let key = rel.to_string();
    let existing = idx.held()?.into_iter().find(|h| h.path == key);
    let h = wormdrive_index::Held {
        path: key.clone(),
        files: existing.as_ref().map(|h| h.files).unwrap_or(0),
        bytes: existing.as_ref().map(|h| h.bytes).unwrap_or(0),
        since_ns: existing.as_ref().map(|h| h.since_ns).unwrap_or_else(wormdrive_core::now_ns),
        allowed: true,
    };
    idx.write(|w| w.held_upsert(&h))?;
    service::index_changed();
    if existing.is_some_and(|h| !h.allowed) {
        println!("Syncing {key}/ now.");
    } else {
        println!("The big-directory guard will leave {key}/ alone.");
    }
    Ok(())
}
