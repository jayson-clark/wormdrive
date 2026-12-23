//! `worm update`: install the newest release over this one.

use std::process::Command;

use anyhow::{Context, Result, bail};
use wormdrive_core::update;

pub fn cmd_update() -> Result<()> {
    let Some(latest) = update::latest() else {
        bail!("there's no release yet, or GitHub can't be reached");
    };
    if !update::newer(&latest, update::VERSION) {
        println!("Wormdrive {} is the newest.", update::VERSION);
        return Ok(());
    }
    println!("Updating from {} to {latest}.", update::VERSION);
    let script = update::installer(&latest).context("couldn't download the installer")?;
    // Replace this copy, wherever it is.
    let me = std::env::current_exe().and_then(std::fs::canonicalize).context("finding this program")?;
    let (var, up) = if cfg!(target_os = "macos") { ("WORMDRIVE_APPS", 4) } else { ("WORMDRIVE_BIN", 1) };
    let dir = me.ancestors().nth(up).context("finding this program's directory")?;
    if cfg!(target_os = "macos") && !me.ends_with("Wormdrive.app/Contents/MacOS/worm") {
        bail!("{} isn't in Wormdrive.app; update it the way you installed it", me.display());
    }
    // (Not in whatever directory this is: a checkout is built instead.)
    let mut sh = Command::new("sh");
    let st = sh.arg("-c").arg(script).current_dir("/").env(var, dir).env_remove("WORMDRIVE_FROM").status()?;
    if !st.success() {
        bail!("the installer failed");
    }
    Ok(())
}
